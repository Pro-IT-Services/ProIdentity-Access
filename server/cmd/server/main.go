package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/api"
	"proidentity/internal/auth"
	"proidentity/internal/config"
	"proidentity/internal/db"
	"proidentity/internal/denial"
	"proidentity/internal/firewall"
	"proidentity/internal/flowmeter"
	"proidentity/internal/owncert"
	"proidentity/internal/releasecheck"
	"proidentity/internal/retention"
	"proidentity/internal/session"
	"proidentity/internal/storagekey"
	"proidentity/internal/wireguard"
	"proidentity/relsig"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "storage-key" {
		os.Exit(storageKeyCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "release-check" {
		os.Exit(releasecheck.Command(os.Args[2:], relsig.Builtin(), releasecheck.KeysFile(), os.Stdout, os.Stderr))
	}
	if (len(os.Args) == 2 || len(os.Args) == 3) && os.Args[1] == "https-code" {
		os.Exit(httpsCode(os.Args[2:]...))
	}
	if code, known := remoteCommand(os.Args[1:]); known {
		os.Exit(code)
	}

	cfgPath := "config.yaml"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if err := migrate(cfg.Database.DSN); err != nil {
		log.Fatal(err)
	}
	log.Println("migrations applied")

	// Database
	database, err := db.Open(cfg.Database.DSN)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer database.Close()

	// The key that encrypts the secrets in the database, before anything reads one.
	keyDatabase, err := db.Open(cfg.Database.DSN)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer keyDatabase.Close()
	key, err := storagekey.Start(context.Background(), keyDatabase, cfg.Database.StorageKeyFile)
	if err != nil {
		log.Fatalf("can't start: %v", err)
	}
	defer key.Close()

	// settings helper
	settings := func(key string) string {
		var val string
		database.Get(&val, "SELECT `value` FROM settings WHERE `key`=?", key)
		return val
	}

	// Firewall (no subnet at init; subnets added per-server via EnsureSubnet)
	fwMgr, err := firewall.NewManager()
	if err != nil {
		log.Fatalf("firewall: %v", err)
	}
	// No session survives a restart (see ClearPrevious below), so no per-client
	// ACCEPT rule should either. Rules left by a crash or by an older version
	// would otherwise keep granting access to whoever gets that address next.
	if err := fwMgr.FlushAll(); err != nil {
		log.Fatalf("firewall: %v", err)
	}

	// WireGuard registry — starts all active servers from DB
	registry := wireguard.NewRegistry(database, fwMgr, key)
	if err := registry.Start(); err != nil {
		log.Fatalf("wireguard registry: %v", err)
	}

	// Auto-import existing wg0 from settings if no servers are in the DB yet
	if err := maybeImportLegacyServer(database, registry, settings); err != nil {
		log.Printf("warn: legacy server import: %v", err)
	}
	if err := fwMgr.EnsureCatchAll(); err != nil {
		log.Printf("warn: firewall: %v", err)
	}

	// Session manager + watchdog
	sessMgr := session.NewManager(database, registry, fwMgr, settings)
	// Sessions from a previous run can't continue: their preshared keys lived
	// only in that process. End them now; clients reconnect with a fresh config.
	sessMgr.ClearPrevious()
	sessMgr.StartWatchdog()
	// If the whole firewall was cleared, the rules of the sessions are gone too.
	fwMgr.WatchHooks(sessMgr.ResyncAll)
	retention.Start(context.Background(), database, settings)

	// WebAuthn
	wa, err := auth.NewWebAuthn(
		settings("webauthn_rp_id"),
		settings("webauthn_rp_name"),
		settings("webauthn_origin"),
	)
	if err != nil {
		log.Fatalf("webauthn: %v", err)
	}

	// Ensure at least one admin user exists
	if err := ensureAdmin(database); err != nil {
		log.Printf("warn: ensure admin: %v", err)
	}

	// Denial collector — subscribe to NFLOG group 100 for wg deny events.
	denialCtx, denialCancel := context.WithCancel(context.Background())
	defer denialCancel()
	dc := denial.New(database, 0) // default flush interval
	if err := dc.Start(denialCtx); err != nil {
		log.Printf("warn: denial collector not started: %v (denials won't be recorded)", err)
	} else {
		log.Printf("denial collector listening on NFLOG group %d", denial.NflogGroup)
	}

	// Flow meter — sample conntrack to attribute per-resource traffic.
	if err := flowmeter.EnableConntrackAccounting(); err != nil {
		log.Printf("warn: enable nf_conntrack_acct: %v (per-flow byte counters won't work)", err)
	}
	fmCtx, fmCancel := context.WithCancel(context.Background())
	defer fmCancel()
	fm := flowmeter.New(database, 0)
	if err := fm.Start(fmCtx); err != nil {
		log.Printf("warn: flow meter not started: %v (per-resource analytics disabled)", err)
	} else {
		log.Printf("flow meter sampling conntrack every 30s")
	}

	// HTTP server
	remote := remoteHook(cfgPath, owncert.File(cfg.Database.StorageKeyFile), database, key)
	srv := api.NewServer(cfg, database, sessMgr, registry, wa, key, remote)
	srv.StartBackground(context.Background())
	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	log.Printf("listening on http://%s", addr)

	go func() {
		if err := newHTTPServer(addr, srv).ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http: %v", err)
		}
	}()
	if port := cfg.Server.HTTPSPort; port != 0 {
		go serveHTTPS(newHTTPServer(fmt.Sprintf(":%d", port), srv), owncert.File(cfg.Database.StorageKeyFile))
	}
	remote.Start(vpn{registry, sessMgr}, srv.Tell, remoteCodes(srv))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	var gone error
	select {
	case <-sig:
	case gone = <-key.Gone():
		log.Printf("ERROR: %v", gone)
	}
	log.Println("shutting down, terminating all sessions...")
	sessMgr.TerminateAll()
	if gone != nil {
		log.Fatal("ended because of the storage key, see above. Started again, the server checks it")
	}
}

// vpn is what remote management sees of the VPN.
type vpn struct {
	*wireguard.Registry
	*session.Manager
}

// serveHTTPS is for a server without a web proxy. If it doesn't work, for example because a proxy has the port, the VPN goes on.
func serveHTTPS(s *http.Server, file string) {
	c, err := owncert.Open(file)
	if err == nil {
		log.Printf("listening on https://%s with this server's own certificate. Its code: %s", s.Addr, owncert.Code(c.Certificate[0]))
		s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{c}}
		err = s.ListenAndServeTLS("", "")
	}
	log.Printf("ERROR: no HTTPS at port %s (PROIDENTITY_HTTPS_PORT): %v", s.Addr, err)
}

// proxyCode is for whoever compares two codes and doesn't know why they differ. docs/reverse-proxy.md has the same line.
const proxyCode = `
This is the code of the server's own certificate, but its own HTTPS is switched off. If a web proxy has a
certificate that it made itself, the app shows the code of that one. On the machine of the proxy:

  openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256 -binary | head -c 10 | base32 | sed 's/..../&-/g; s/-$//'`

// httpsCode prints the code of the own certificate, for whoever signs in with the app for the first time. Before the first start it makes the
// certificate, so the installer can already say the code.
func httpsCode(cfgPath ...string) int {
	file := append(cfgPath, defaultConfig("/etc/proidentity/config.yaml"))[0]
	cfg, _, err := databaseSettings(file)
	if err == nil {
		var c tls.Certificate
		if c, err = owncert.Open(owncert.File(cfg.StorageKeyFile)); err == nil {
			fmt.Println(owncert.Code(c.Certificate[0]))
			// Not for the scripts, which take only the code.
			if all, err := config.Load(file); err == nil && all.Server.HTTPSPort == 0 {
				fmt.Fprintln(os.Stderr, proxyCode)
			}
			return 0
		}
	}
	fmt.Fprintln(os.Stderr, "https-code:", err)
	return 1
}

// newHTTPServer limits how long a connection may take to say what it wants, so
// slow or silent ones can't use up the server. Bodies are at most about 1 MB.
// There is no limit for the answer: app installers are big, and a slow line
// needs many minutes for one.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// migrate runs all migrations with a migration-only connection. The runtime
// connection keeps multiStatements disabled.
func migrate(dsn string) error {
	migrationDB, err := db.OpenForMigration(dsn)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer migrationDB.Close()
	if err := db.MigrateDir(migrationDB, migrationsDir()); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

func migrationsDir() string {
	if dir := os.Getenv("PROIDENTITY_MIGRATIONS_DIR"); dir != "" {
		return dir
	}
	if _, err := os.Stat("migrations"); err == nil {
		return "migrations"
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Join(filepath.Dir(exe), "..", "migrations")
		if _, statErr := os.Stat(dir); statErr == nil {
			return dir
		}
	}
	return "migrations"
}

// maybeImportLegacyServer imports the existing wg0 config from settings as an external
// server if no wg_servers rows exist yet (i.e., first run after migration).
func maybeImportLegacyServer(database *sqlx.DB, registry *wireguard.Registry, settings func(string) string) error {
	var count int
	if err := database.Get(&count, "SELECT COUNT(*) FROM wg_servers"); err != nil {
		return err
	}
	if count > 0 {
		return nil // servers already registered
	}

	iface := settings("wg_interface")
	if iface == "" {
		iface = "wg0"
	}
	endpoint := settings("wg_endpoint")
	if endpoint == "" {
		return nil // no endpoint configured, skip
	}
	subnet := settings("vpn_subnet")
	if subnet == "" {
		subnet = "10.8.0.0/24"
	}
	dns := settings("vpn_dns")

	// Try to get the public key from the running interface
	mgr, err := wireguard.NewManager(iface)
	if err != nil {
		log.Printf("legacy import: cannot open %s: %v (skipping)", iface, err)
		return nil
	}
	pubKey, err := mgr.ServerPublicKey()
	mgr.Close()
	if err != nil || pubKey == "" {
		log.Printf("legacy import: cannot read pubkey from %s: %v (skipping)", iface, err)
		return nil
	}

	_, err = registry.CreateExternal("Default (wg0)", endpoint, 51820, iface, pubKey, subnet, dns)
	if err != nil {
		return fmt.Errorf("import legacy server: %w", err)
	}
	log.Printf("imported legacy WireGuard server %s as external server", iface)
	return nil
}

// ensureAdmin creates an admin user from env vars WG_ADMIN_USER / WG_ADMIN_PASS
// if no admin user exists yet.
func ensureAdmin(database *sqlx.DB) error {
	var count int
	if err := database.Get(&count, "SELECT COUNT(*) FROM users WHERE is_admin=1"); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	username := os.Getenv("WG_ADMIN_USER")
	password := os.Getenv("WG_ADMIN_PASS")
	email := os.Getenv("WG_ADMIN_EMAIL")
	if username == "" {
		username = "admin"
	}
	if password == "" {
		if os.Getenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS") != "1" {
			return fmt.Errorf("WG_ADMIN_PASS must be set before bootstrapping the first admin user")
		}
		password = "changeme"
	}
	if config.IsPlaceholderSecret(password) && os.Getenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS") != "1" {
		return fmt.Errorf("WG_ADMIN_PASS still has the placeholder from .env.example")
	}
	if email == "" {
		email = "admin@localhost"
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}

	id := uuid.New().String()
	_, err = database.Exec(
		`INSERT INTO users (id, username, email, password_hash, is_admin, is_active) VALUES (?, ?, ?, ?, 1, 1)`,
		id, username, email, hash,
	)
	if err != nil {
		return err
	}
	log.Printf("created admin user %q (set WG_ADMIN_USER / WG_ADMIN_PASS env to customize)", username)
	return nil
}
