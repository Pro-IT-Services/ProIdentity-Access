//go:build dbtest

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proidentity/internal/db"
	"proidentity/internal/storagekey"
)

// The commands as an admin runs them: with the config file, and the database's
// address only in the service's environment file next to it.
func TestStorageKeyCommands(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	t.Setenv("PROIDENTITY_MIGRATIONS_DIR", os.Getenv("PROIDENTITY_TEST_MIGRATIONS"))
	noService(t)
	storagekey.Settle = 0
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("auth:\n  jwt_secret: \"set-with-PROIDENTITY_JWT_SECRET\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The JWT secret is only in the unit, or nowhere: the commands don't need it.
	env := "PROIDENTITY_DATABASE_DSN=" + dsn + "\n"
	if err := os.WriteFile(filepath.Join(dir, "proidentity.env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	drop := "SET FOREIGN_KEY_CHECKS=0;"
	for _, table := range tables {
		drop += "DROP TABLE `" + table + "`;"
	}
	d.MustExec(drop + "SET FOREIGN_KEY_CHECKS=1")

	run := func(want int, says string, args ...string) {
		t.Helper()
		var out, problems strings.Builder
		code := storageKeyCommand(args, &out, &problems)
		if said := out.String() + problems.String(); code != want || !strings.Contains(said, says) {
			t.Fatalf("%q = %d, want %d with %q:\n%s", args, code, want, says, said)
		} else if strings.Contains(said, "SECRET") {
			t.Errorf("%q shows a secret: %s", args, said)
		}
	}
	// encrypt also brings an old schema up to date first.
	run(0, "are encrypted", "encrypt", cfg)
	run(0, "fits this database", "check", cfg)
	d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet) VALUES ('s', 'main', 'x', 'wg0', 'SECRETKEY', 'public', '10.0.0.0/24')")
	run(1, "wg_servers.private_key of s", "check", cfg)
	run(0, "are encrypted", "encrypt", cfg)

	path := filepath.Join(dir, "storage.key")
	key, err := storagekey.Start(context.Background(), d, path) // a running server
	if err != nil {
		t.Fatal(err)
	}
	run(0, "fits this database: all 1 encrypted", "check", cfg)
	run(1, "stop it first", "decrypt", cfg)
	run(1, "stop it first", "lost", lostConfirmation, cfg)
	key.Close()
	run(1, "the key isn't lost. Looked at "+path+".", "lost", cfg, lostConfirmation)

	// The key is somewhere else, and only the unit says where. That is no lost key,
	// whether the unit is found or not, and with the server running or stopped.
	elsewhere := filepath.Join(t.TempDir(), "moved.key")
	if err := os.Rename(path, elsewhere); err != nil {
		t.Fatal(err)
	}
	unit := "Environment=PROIDENTITY_STORAGE_KEY_FILE=" + elsewhere + "\nExecStart={ path=/x ; argv[]=/x "
	for _, reads := range []string{cfg, "/etc/other.yaml"} {
		serviceIs(t, unit+reads+" ; pid=0 }\n")
		run(1, "the key isn't lost", "lost", cfg, lostConfirmation)
		run(0, elsewhere, "lost", cfg)
		if key, err = storagekey.Start(context.Background(), d, elsewhere); err != nil {
			t.Fatal(err)
		}
		run(1, "stop it first", "lost", cfg, lostConfirmation)
		key.Close()
		os.Unsetenv("PROIDENTITY_STORAGE_KEY_FILE")
	}
	noService(t)
	if key, err = storagekey.Start(context.Background(), d, elsewhere); err != nil {
		t.Fatal(err)
	}
	for _, command := range [][]string{{"lost", lostConfirmation, cfg}, {"decrypt", cfg}, {"encrypt", cfg}} {
		run(1, "stop it first", command...)
	}
	key.Close()
	if err := os.Rename(elsewhere, path); err != nil {
		t.Fatal(err)
	}

	run(0, "1 values are readable again", "decrypt", cfg)
	var private string
	if err := d.Get(&private, "SELECT private_key FROM wg_servers"); err != nil || private != "SECRETKEY" {
		t.Errorf("after decrypt: %v", err)
	}

	// A backup from before the encryption was restored over an encrypted database: the
	// keys of stored profiles are left over from it. The key file is gone too.
	d.MustExec("INSERT INTO users (id, username, email, password_hash, config_key) VALUES ('u', 'ann', 'ann@example.com', 'x', REPEAT('k', 32))")
	run(0, "are encrypted", "encrypt", cfg)
	var leftOver string
	if err := d.Get(&leftOver, "SELECT encrypted_key FROM user_config_keys"); err != nil {
		t.Fatal(err)
	}
	run(0, "are readable again", "decrypt", cfg)
	d.MustExec("INSERT INTO user_config_keys (user_id, encrypted_key) VALUES ('u', ?)", leftOver)
	d.MustExec("DELETE FROM schema_migrations WHERE filename='028_storage_key.sql'")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	run(1, "the key isn't lost", "lost", cfg, lostConfirmation)
	if err := d.Get(&private, "SELECT private_key FROM wg_servers"); err != nil || private != "SECRETKEY" {
		t.Errorf("lost deleted a readable secret: %v", err)
	}
	run(0, "are encrypted", "encrypt", cfg)

	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	run(1, "the storage key is missing: there is no file "+path, "check", cfg)
	run(0, "This can't be undone", "lost", cfg)
	run(1, "the storage key is missing", "encrypt", cfg)
	run(0, "No key that fits this database is in "+path, "lost", cfg, lostConfirmation)
	run(0, "no storage key yet", "check", cfg)
	var public string
	if err := d.Get(&public, "SELECT public_key FROM wg_servers"); err != nil || public == "public" {
		t.Errorf("the server kept the public key of the lost one: %v", err)
	}
}
