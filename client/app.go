package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/curve25519"
	wgcrypto "wg-client/internal/crypto"
	"wg-client/internal/dashboard"
	"wg-client/internal/ipc"
	"wg-client/internal/localnet"
	"wg-client/internal/managed"
	"wg-client/internal/secretstore"
)

// activeSession tracks one managed VPN session (one server connection).
type activeSession struct {
	sessionID string
	tunnelID  string
	stopKA    context.CancelFunc
	limit     time.Duration // the server ends the session after this long without a keepalive
	lastOK    time.Time     // when the server last accepted one (wall clock)
}

// App is the Wails application struct.
type App struct {
	ctx    context.Context
	client *ipc.Client

	mMu                sync.Mutex
	mSettings          *managed.Settings
	mClient            *managed.Client
	mSessions          map[string]*activeSession    // serverID → active session
	mConfigKey         []byte                       // user's server-side config key (cached in memory)
	mUserConfigs       map[string]string            // "uconf:{serverID}" → config name
	mUserConfigTunnels map[string]string            // "uconf:{serverID}" → ephemeral daemon tunnel ID (connected only)
	mWGP               map[string]*wgpSession       // assigned WireGuard profile ID → its connection (connected only)
	mWatch             map[string]*tunnelWatch      // one-time daemon tunnel ID → what was last seen of it
	tun                tunnelAccess                 // how app_sleep.go looks at and removes tunnels
	mPollCancel        context.CancelFunc           // cancels background poll loop
	mAllowImport       bool                         // server policy: may the user import personal profiles
	mConnecting        map[string]bool              // connections being brought up, by server or profile
	mServerDownSince   time.Time                    // when the server stopped answering; zero while it answers
	mServerHTTPStatus  int                          // what answered instead of it, 0 = nothing
	mLastOVPN          []managed.OpenVPNProfileInfo // last assigned lists, shown while the server can't be reached
	mLastWGP           []managed.WGProfileInfo
	pollKick           chan struct{} // asks the poll loop to check the server now
	// Account setup (server requires 2FA): while pending, the session may only
	// set itself up. mSetupPassword is the password typed at sign-in, kept in
	// memory for the password step only and cleared after it.
	mSetupPending  bool
	mSetupPassword string

	// Dashboards: the last reply (in memory) and its per-account cache on disk.
	mDashboards *managed.Dashboards
	dashStore   *dashboard.Store

	// Disable VPN on local network: verdicts per server, kept in memory.
	localNet     *localnet.Checker
	localNetKick chan struct{}

	quitForUpdate sync.Once // quit once when the service starts installing an update
	atExit        func()    // the very last thing the app does, set by an uninstall
}

func NewApp() *App {
	settings, _ := managed.LoadSettings()
	if settings == nil {
		settings = &managed.Settings{}
	}
	a := &App{
		client:             ipc.NewClient(),
		mSettings:          settings,
		mSessions:          make(map[string]*activeSession),
		mUserConfigs:       make(map[string]string),
		mUserConfigTunnels: make(map[string]string),
		mWGP:               make(map[string]*wgpSession),
		mAllowImport:       true, // allowed until the server says otherwise
		mConnecting:        make(map[string]bool),
		pollKick:           make(chan struct{}, 1),
		dashStore:          dashboard.NewStore(managed.DataDir()),
		localNetKick:       make(chan struct{}, 1),
	}
	a.tun = newTunnelAccess(a.client)
	a.localNet = a.newLocalNetChecker()
	// Restore encrypted client if device is registered and token exists.
	// NEVER fall back to unencrypted client when a device ID is present.
	if settings.ServerURL != "" && settings.Token != "" {
		if settings.DeviceID != "" && settings.ClientPrivateKey != "" && settings.ServerPublicKey != "" {
			ec, err := managed.NewEncryptedClient(settings.ServerURL, settings.Token, settings.DeviceID, settings.ClientPrivateKey, settings.ServerPublicKey)
			if err != nil {
				log.Printf("warn: could not restore encrypted client (corrupt registration?): %v", err)
			} else {
				a.mClient = ec
			}
		}
		// Do NOT create unencrypted client when device registration data is present.
	}
	return a
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	managed.SetSetupRequiredHandler(a.onSetupRequired)
	a.tryConnect()
	go a.forwardDaemonEvents()
	go a.refreshManagedInfo() // pick up VPN name + personal-import policy
	go a.localNetLoop()       // checks at start, then every few minutes
	go a.watchSleep(ctx)      // waking from sleep, dead tunnels
}

func (a *App) domReady(ctx context.Context) {
	a.setupTray(ctx)
}

// forwardDaemonEvents reads events from the IPC client and emits them to the Wails frontend.
// Daemon tunnel IDs for user-config tunnels are translated to "uconf:X" IDs.
func (a *App) forwardDaemonEvents() {
	for evt := range a.client.Events() {
		switch evt.Type {
		case ipc.EventStatsUpdate:
			var stats ipc.StatsInfo
			if json.Unmarshal(evt.Payload, &stats) == nil {
				// Translate daemon tunnel ID → uconf key if applicable
				if uconfKey := a.uconfKeyByTunnelID(stats.TunnelID); uconfKey != "" {
					stats.TunnelID = uconfKey
				} else if key := a.wgpKeyByTunnelID(stats.TunnelID); key != "" {
					stats.TunnelID = key
				}
				runtime.EventsEmit(a.ctx, evt.Type, stats)
			}
		case ipc.EventTunnelChanged:
			var info ipc.TunnelInfo
			if json.Unmarshal(evt.Payload, &info) == nil {
				if uconfKey := a.uconfKeyByTunnelID(info.ID); uconfKey != "" {
					info.ID = uconfKey
				} else if key := a.wgpKeyByTunnelID(info.ID); key != "" {
					info.ID = key
				}
				sanitizeTunnelInfo(&info)
				runtime.EventsEmit(a.ctx, evt.Type, info)
				signalTrayRefresh()
				if info.Status == ipc.StatusDisconnected || info.Status == ipc.StatusError {
					a.kickLocalNet() // a tunnel went down
				}
			}
		case ipc.EventOpenVPNChanged:
			var st ipc.OpenVPNStatus
			if json.Unmarshal(evt.Payload, &st) == nil {
				runtime.EventsEmit(a.ctx, evt.Type, st)
				signalTrayRefresh()
				if st.Status == ipc.StatusDisconnected || st.Status == ipc.StatusError {
					a.kickLocalNet() // a tunnel went down
				}
			}
		case ipc.EventUpdateState:
			var st ipc.UpdateState
			if json.Unmarshal(evt.Payload, &st) == nil {
				a.onUpdateState(st)
			}
		}
	}
}

func (a *App) shutdown(ctx context.Context) {
	a.teardownTray()
	// Wait (briefly) for the server to end the sessions: background retries
	// would die with the process and leave the peers up until they time out.
	a.endAllSessions(3 * time.Second)
	a.releaseAllWGProfiles(2 * time.Second)
	a.client.Close()
	a.mMu.Lock()
	atExit := a.atExit
	a.mMu.Unlock()
	if atExit != nil {
		atExit()
	}
}

// removeOrphanedSessionTunnels deletes one-time session tunnels left in the
// service by an earlier run of the app that didn't end them (killed,
// crashed). Their sessions are gone, so their configs must be too; the
// service would also remove them after a few minutes.
func (a *App) removeOrphanedSessionTunnels() {
	tunnels, err := a.client.ListTunnels()
	if err != nil {
		return
	}
	a.mMu.Lock()
	live := make(map[string]bool, len(a.mSessions))
	for _, s := range a.mSessions {
		live[s.tunnelID] = true
	}
	for _, s := range a.mWGP {
		live[s.tunnelID] = true
	}
	a.mMu.Unlock()
	for _, t := range tunnels {
		if t.Ephemeral && !live[t.ID] {
			log.Printf("removing one-time tunnel %q left by an earlier run", t.Name)
			a.client.DisconnectTunnel(t.ID)
			a.client.DeleteTunnel(t.ID)
		}
	}
}

func (a *App) tryConnect() {
	go func() {
		for {
			if err := a.ensureConnected(); err == nil {
				log.Println("Connected to daemon")
				a.removeOrphanedSessionTunnels()
				signalTrayRefresh()
				// Clear stale user-config tunnel IDs — daemon restarted, ephemeral tunnels are gone.
				a.mMu.Lock()
				a.mUserConfigTunnels = make(map[string]string)
				mc := a.mClient
				a.mMu.Unlock()
				if mc != nil {
					go a.syncServerConfigs(mc)
					a.startPollLoop(mc)
				}
				return
			}
			time.Sleep(2 * time.Second)
		}
	}()
}

// loadOrCreateEncryptionKey returns the user-level 32-byte AES-256 key used to
// encrypt tunnels stored permanently in the daemon (standalone mode only).
func (a *App) loadOrCreateEncryptionKey() ([]byte, error) {
	if data, err := secretstore.Get(secretstore.DaemonConfigKey); err == nil && len(data) == 32 {
		return data, nil
	} else if err != nil && !errors.Is(err, secretstore.ErrNotFound) {
		return nil, fmt.Errorf("read protected daemon config key: %w", err)
	}

	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("user config dir: %w", err)
	}
	keyDir := filepath.Join(dir, "ProIdentity")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	keyPath := filepath.Join(keyDir, "key.bin")

	data, err := os.ReadFile(keyPath)
	if err == nil && len(data) == 32 {
		if err := secretstore.Put(secretstore.DaemonConfigKey, data); err != nil {
			return nil, fmt.Errorf("migrate daemon config key to protected storage: %w", err)
		}
		if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
			log.Printf("warn: remove migrated plaintext daemon key %s: %v", keyPath, err)
		}
		return data, nil
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	if err := secretstore.Put(secretstore.DaemonConfigKey, key); err != nil {
		return nil, fmt.Errorf("write protected daemon config key: %w", err)
	}
	if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
		log.Printf("warn: remove stale plaintext daemon key %s: %v", keyPath, err)
	}
	log.Println("Generated new protected encryption key for offline config storage")
	return key, nil
}

func (a *App) sendEncryptionKey() {
	if err := a.ensureDaemonEncryptionKey(); err != nil {
		log.Printf("warn: set encryption key on daemon: %v", err)
	}
}

func (a *App) ensureDaemonEncryptionKey() error {
	key, err := a.loadOrCreateEncryptionKey()
	if err != nil {
		return fmt.Errorf("encryption key: %w", err)
	}
	if err := a.client.SetEncryptionKey(key); err != nil {
		return err
	}
	return nil
}

// --- Standard tunnel methods ---

func (a *App) IsDaemonRunning() bool {
	return a.client.IsConnected()
}

func (a *App) ListTunnels() ([]ipc.TunnelInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	tunnels, err := a.client.ListTunnels()
	if err != nil {
		return nil, err
	}

	a.mMu.Lock()
	// Build set of managed-session tunnel IDs (mark them is_managed=true)
	managedIDs := make(map[string]bool)
	for _, sess := range a.mSessions {
		if sess.tunnelID != "" {
			managedIDs[sess.tunnelID] = true
		}
	}
	// Build reverse map: daemonTunnelID → uconfKey (for connected user configs)
	daemonToUconf := make(map[string]string, len(a.mUserConfigTunnels))
	for uk, tID := range a.mUserConfigTunnels {
		daemonToUconf[tID] = uk
	}
	// Snapshot user configs
	userConfigs := make(map[string]string, len(a.mUserConfigs))
	for k, v := range a.mUserConfigs {
		userConfigs[k] = v
	}
	userConfigTunnels := make(map[string]string, len(a.mUserConfigTunnels))
	for k, v := range a.mUserConfigTunnels {
		userConfigTunnels[k] = v
	}
	daemonToWGP := make(map[string]string, len(a.mWGP))
	for id, sess := range a.mWGP {
		daemonToWGP[sess.tunnelID] = wgpPrefix + id
	}
	mc := a.mClient
	a.mMu.Unlock()

	// Translate daemon tunnels: replace daemon IDs for user-config tunnels with "uconf:X"
	connectedUconfs := make(map[string]bool) // uconfKeys that are connected
	for i := range tunnels {
		if managedIDs[tunnels[i].ID] {
			tunnels[i].IsManaged = true
		}
		if uk, ok := daemonToUconf[tunnels[i].ID]; ok {
			tunnels[i].ID = uk
			connectedUconfs[uk] = true
		} else if key, ok := daemonToWGP[tunnels[i].ID]; ok {
			tunnels[i].ID = key
		}
	}

	// In managed mode, add stubs for unconnected user configs
	if mc != nil {
		for uk, name := range userConfigs {
			if !connectedUconfs[uk] {
				tunnels = append(tunnels, ipc.TunnelInfo{
					ID:     uk,
					Name:   name,
					Status: ipc.StatusDisconnected,
				})
			}
		}
	}

	sanitizeTunnelInfos(tunnels)
	return tunnels, nil
}

// ImportTunnel imports a WireGuard config. In managed mode the config is uploaded
// to the server (encrypted) and stored only in memory — never written to disk.
// In standalone mode it is stored permanently in the daemon.
func (a *App) ImportTunnel(name, configContent string) (*ipc.TunnelInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}

	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()

	if mc != nil {
		// Managed mode: upload to server, do NOT store in daemon
		key, err := a.getOrFetchConfigKey(mc)
		if err != nil {
			return nil, fmt.Errorf("get config key: %w", err)
		}
		encrypted, err := wgcrypto.EncryptAES256GCM(key, []byte(configContent))
		if err != nil {
			return nil, fmt.Errorf("encrypt config: %w", err)
		}
		serverID, err := mc.UploadUserConfig(name, encrypted)
		if err != nil {
			if handled := a.handleManagedAuthError(err); handled != nil {
				return nil, handled
			}
			if managed.IsUnavailable(err) {
				return nil, a.serverErr(err)
			}
			return nil, fmt.Errorf("upload config to server: %w", err)
		}
		uconfKey := "uconf:" + serverID
		a.mMu.Lock()
		a.mUserConfigs[uconfKey] = name
		a.mMu.Unlock()
		log.Printf("imported config %q → server (id=%s)", name, serverID)
		// Non-nil slices so the frontend never sees JSON null for these arrays.
		return &ipc.TunnelInfo{
			ID:        uconfKey,
			Name:      name,
			Status:    ipc.StatusDisconnected,
			Addresses: []string{},
			DNS:       []string{},
			Peers:     []ipc.PeerInfo{},
		}, nil
	}

	// Standalone mode: store permanently in daemon
	if err := a.ensureDaemonEncryptionKey(); err != nil {
		return nil, err
	}
	tunnel, err := a.client.ImportTunnel(name, configContent)
	if err != nil {
		return nil, err
	}
	return sanitizeTunnelInfo(tunnel), nil
}

func (a *App) DeleteTunnel(id string) error {
	if err := a.ensureConnected(); err != nil {
		return err
	}

	if strings.HasPrefix(id, "uconf:") {
		serverID := strings.TrimPrefix(id, "uconf:")
		a.mMu.Lock()
		tID := a.mUserConfigTunnels[id]
		delete(a.mUserConfigs, id)
		delete(a.mUserConfigTunnels, id)
		mc := a.mClient
		a.mMu.Unlock()
		// Disconnect and delete ephemeral tunnel if connected
		if tID != "" {
			a.client.DisconnectTunnel(tID)
			a.client.DeleteTunnel(tID)
		}
		// Delete from server
		if mc != nil {
			go func() {
				if err := mc.DeleteUserConfig(serverID); err != nil {
					if a.handleManagedAuthError(err) != nil {
						return
					}
					log.Printf("warn: delete server config %s: %v", serverID, err)
				}
			}()
		}
		return nil
	}
	if strings.HasPrefix(id, wgpPrefix) {
		return errors.New(tr("err.wgProfileNoDelete"))
	}

	return a.client.DeleteTunnel(id)
}

// ConnectTunnel connects a tunnel. For "uconf:X" IDs (server-stored configs),
// it fetches the config from the server, imports it ephemerally, then connects.
func (a *App) ConnectTunnel(id string) error {
	if err := a.ensureConnected(); err != nil {
		return err
	}

	if strings.HasPrefix(id, "uconf:") {
		return a.connectUserConfig(id)
	}
	if strings.HasPrefix(id, wgpPrefix) {
		return a.connectWGProfile(id)
	}

	return a.client.ConnectTunnel(id)
}

// connectUserConfig fetches a user config from the server, imports it ephemerally, and connects it.
func (a *App) connectUserConfig(uconfKey string) error {
	done, err := a.beginConnect(uconfKey)
	if err != nil {
		return err
	}
	defer done()
	serverID := strings.TrimPrefix(uconfKey, "uconf:")

	a.mMu.Lock()
	mc := a.mClient
	name := a.mUserConfigs[uconfKey]
	// Disconnect old tunnel if any
	if oldTID := a.mUserConfigTunnels[uconfKey]; oldTID != "" {
		delete(a.mUserConfigTunnels, uconfKey)
		a.mMu.Unlock()
		a.client.DisconnectTunnel(oldTID)
		a.client.DeleteTunnel(oldTID)
	} else {
		a.mMu.Unlock()
	}

	if mc == nil {
		return fmt.Errorf("not logged in")
	}

	// Fetch config encryption key
	var key []byte
	err = a.reachServer(mc, func() (err error) {
		key, err = a.getOrFetchConfigKey(mc)
		return err
	})
	if err != nil {
		if managed.IsUnavailable(err) {
			return a.serverErr(err)
		}
		return fmt.Errorf("get config key: %w", err)
	}

	// Download and decrypt config from server
	var encrypted []byte
	err = a.reachServer(mc, func() (err error) {
		encrypted, err = mc.DownloadUserConfig(serverID)
		return err
	})
	if err != nil {
		if handled := a.handleManagedAuthError(err); handled != nil {
			return handled
		}
		if managed.IsUnavailable(err) {
			return a.serverErr(err)
		}
		return fmt.Errorf("download config: %w", err)
	}
	plain, err := wgcrypto.DecryptAES256GCM(key, encrypted)
	if err != nil {
		return fmt.Errorf("decrypt config: %w", err)
	}

	// Import as ephemeral tunnel (not saved to disk)
	tunnel, err := a.client.ImportEphemeralTunnel(name, string(plain))
	if err != nil {
		return fmt.Errorf("import ephemeral tunnel: %w", err)
	}

	// Connect
	if err := a.client.ConnectTunnel(tunnel.ID); err != nil {
		a.client.DeleteTunnel(tunnel.ID)
		return fmt.Errorf("connect tunnel: %w", err)
	}

	a.mMu.Lock()
	a.mUserConfigTunnels[uconfKey] = tunnel.ID
	a.mMu.Unlock()

	log.Printf("connected user config %q (server=%s → daemon=%s)", name, serverID, tunnel.ID)
	return nil
}

// DisconnectTunnel disconnects a tunnel. For "uconf:X" IDs it also deletes the ephemeral tunnel.
func (a *App) DisconnectTunnel(id string) error {
	if err := a.ensureConnected(); err != nil {
		return err
	}

	if strings.HasPrefix(id, "uconf:") {
		a.mMu.Lock()
		tID := a.mUserConfigTunnels[id]
		if tID != "" {
			delete(a.mUserConfigTunnels, id)
		}
		a.mMu.Unlock()
		if tID == "" {
			return nil
		}
		a.client.DisconnectTunnel(tID)
		a.client.DeleteTunnel(tID)
		return nil
	}
	if strings.HasPrefix(id, wgpPrefix) {
		return a.disconnectWGProfile(id)
	}

	return a.client.DisconnectTunnel(id)
}

func (a *App) GetStats(id string) (*ipc.StatsInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}

	realID := id
	if strings.HasPrefix(id, "uconf:") {
		a.mMu.Lock()
		tID := a.mUserConfigTunnels[id]
		a.mMu.Unlock()
		if tID == "" {
			return nil, fmt.Errorf("tunnel not connected")
		}
		realID = tID
	} else if strings.HasPrefix(id, wgpPrefix) {
		if realID = a.wgpTunnelID(id); realID == "" {
			return nil, fmt.Errorf("tunnel not connected")
		}
	}

	stats, err := a.client.GetStats(realID)
	if err != nil {
		return nil, err
	}
	// Translate back to uconf key for the frontend
	if realID != id {
		stats.TunnelID = id
	}
	return stats, nil
}

// --- Managed mode settings ---

// ManagedSettings is the data returned to the frontend.
type ManagedSettings struct {
	ServerURL           string `json:"server_url"`
	Username            string `json:"username"`
	IsAdmin             bool   `json:"is_admin"`
	LoggedIn            bool   `json:"logged_in"`
	VPNName             string `json:"vpn_name"`
	TOTPEnabled         bool   `json:"totp_enabled"`
	AllowPersonalImport bool   `json:"allow_personal_import"`
	// SetupRequired: signed in, but the account must be set up first (the
	// setup wizard is shown; logged_in stays false until it is done).
	SetupRequired bool `json:"setup_required"`
}

// ManagedLoginResult is returned after a successful login.
type ManagedLoginResult struct {
	Username        string `json:"username"`
	IsAdmin         bool   `json:"is_admin"`
	RequireTOTP     bool   `json:"require_totp"`
	TOTPEnabled     bool   `json:"totp_enabled"`
	PushAuthEnabled bool   `json:"push_auth_enabled"`
	PushRequestID   string `json:"push_request_id,omitempty"`
	PushMessage     string `json:"push_message,omitempty"`
	// SetupRequired: signed in, but the account must be set up first.
	SetupRequired bool                `json:"setup_required,omitempty"`
	Setup         *managed.SetupNeeds `json:"setup,omitempty"`
}

// ManagedGetSettings returns the current managed-mode settings.
func (a *App) ManagedGetSettings() ManagedSettings {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return ManagedSettings{
		ServerURL:           a.mSettings.ServerURL,
		Username:            a.mSettings.Username,
		IsAdmin:             a.mSettings.IsAdmin,
		LoggedIn:            a.mSettings.Token != "" && !a.mSetupPending,
		VPNName:             a.mSettings.VPNName,
		TOTPEnabled:         a.mSettings.TOTPEnabled,
		AllowPersonalImport: a.mAllowImport,
		SetupRequired:       a.mSettings.Token != "" && a.mSetupPending,
	}
}

// refreshManagedInfo fetches public server metadata (VPN name and the
// personal-import policy) and caches it. Best-effort; failures leave the
// current values in place.
func (a *App) refreshManagedInfo() {
	a.mMu.Lock()
	url := a.mSettings.ServerURL
	a.mMu.Unlock()
	if url == "" {
		return
	}
	info, err := managed.NewClient(url, "").GetInfo()
	if err != nil {
		return
	}
	a.mMu.Lock()
	if info.VPNName != "" {
		a.mSettings.VPNName = info.VPNName
	}
	a.mAllowImport = info.PersonalImportAllowed()
	a.mMu.Unlock()
}

// ManagedSaveServerURL updates the management server URL and fetches the VPN name.
func (a *App) ManagedSaveServerURL(serverURL string) error {
	serverURL = managed.NormalizeServerURL(serverURL)
	a.mMu.Lock()
	if a.mClient != nil && a.mClient.BaseURL != serverURL {
		a.forgetDashboardsLocked() // the old account's, so before the URL changes
	}
	a.mSettings.ServerURL = serverURL
	if a.mClient != nil && a.mClient.BaseURL != serverURL {
		a.mSettings.Token = ""
		a.mSettings.Username = ""
		a.mSettings.IsAdmin = false
		a.mClient = nil
	}
	a.mMu.Unlock()

	if info, err := managed.NewClient(serverURL, "").GetInfo(); err == nil {
		a.mMu.Lock()
		if info.VPNName != "" {
			a.mSettings.VPNName = info.VPNName
		}
		a.mAllowImport = info.PersonalImportAllowed()
		a.mMu.Unlock()
	}

	a.mMu.Lock()
	defer a.mMu.Unlock()
	return a.mSettings.Save()
}

// ManagedLogin authenticates with the management server.
// If the device is registered, the login request is encrypted — no plain-text fallback.
func (a *App) ManagedLogin(username, password, totpCode string) (*ManagedLoginResult, error) {
	a.mMu.Lock()
	serverURL := a.mSettings.ServerURL
	deviceID := a.mSettings.DeviceID
	clientPrivKey := a.mSettings.ClientPrivateKey
	serverPubKey := a.mSettings.ServerPublicKey
	a.mMu.Unlock()

	if serverURL == "" {
		return nil, fmt.Errorf("server URL not configured")
	}

	var loginClient *managed.Client
	if deviceID != "" && clientPrivKey != "" && serverPubKey != "" {
		// Device is registered: login MUST be encrypted
		ec, err := managed.NewEncryptedClient(serverURL, "", deviceID, clientPrivKey, serverPubKey)
		if err != nil {
			return nil, fmt.Errorf("device registration corrupt, please re-register: %w", err)
		}
		loginClient = ec
	} else {
		loginClient = managed.NewClient(serverURL, "")
	}

	resp, err := loginClient.Login(username, password, totpCode)
	if err != nil {
		return nil, a.serverErr(err)
	}

	if resp.RequireTOTP {
		return &ManagedLoginResult{
			RequireTOTP:     true,
			PushAuthEnabled: resp.PushAuthEnabled,
			PushRequestID:   resp.PushRequestID,
			PushMessage:     resp.PushSetupMessage,
		}, nil
	}

	a.mMu.Lock()
	a.mSettings.Token = resp.Token
	a.mSettings.Username = resp.Username
	a.mSettings.IsAdmin = resp.IsAdmin
	a.mSettings.TOTPEnabled = resp.TOTPEnabled
	if err := a.mSettings.Save(); err != nil {
		a.mMu.Unlock()
		return nil, err
	}

	var mc *managed.Client
	if a.mSettings.DeviceID != "" && a.mSettings.ClientPrivateKey != "" && a.mSettings.ServerPublicKey != "" {
		// Authenticated client MUST use encryption
		ec, err := managed.NewEncryptedClient(serverURL, resp.Token, a.mSettings.DeviceID, a.mSettings.ClientPrivateKey, a.mSettings.ServerPublicKey)
		if err != nil {
			a.mMu.Unlock()
			return nil, fmt.Errorf("could not create encrypted client: %w", err)
		}
		mc = ec
	}
	// mc is nil (unregistered device) — managed features unavailable
	a.mClient = mc
	return a.finishLoginLocked(resp, password, mc), nil
}

// ManagedLoginWithPush completes login using an approved push auth request.
func (a *App) ManagedLoginWithPush(username, password, pushAuthID string) (*ManagedLoginResult, error) {
	a.mMu.Lock()
	serverURL := a.mSettings.ServerURL
	deviceID := a.mSettings.DeviceID
	clientPrivKey := a.mSettings.ClientPrivateKey
	serverPubKey := a.mSettings.ServerPublicKey
	a.mMu.Unlock()

	if serverURL == "" {
		return nil, fmt.Errorf("server URL not configured")
	}

	var loginClient *managed.Client
	if deviceID != "" && clientPrivKey != "" && serverPubKey != "" {
		ec, err := managed.NewEncryptedClient(serverURL, "", deviceID, clientPrivKey, serverPubKey)
		if err != nil {
			return nil, fmt.Errorf("device registration corrupt: %w", err)
		}
		loginClient = ec
	} else {
		loginClient = managed.NewClient(serverURL, "")
	}

	resp, err := loginClient.LoginWithPush(username, password, pushAuthID)
	if err != nil {
		return nil, a.serverErr(err)
	}

	a.mMu.Lock()
	a.mSettings.Token = resp.Token
	a.mSettings.Username = resp.Username
	a.mSettings.IsAdmin = resp.IsAdmin
	a.mSettings.TOTPEnabled = resp.TOTPEnabled
	if err := a.mSettings.Save(); err != nil {
		a.mMu.Unlock()
		return nil, err
	}

	var mc *managed.Client
	if a.mSettings.DeviceID != "" && a.mSettings.ClientPrivateKey != "" && a.mSettings.ServerPublicKey != "" {
		ec, err := managed.NewEncryptedClient(serverURL, resp.Token, a.mSettings.DeviceID, a.mSettings.ClientPrivateKey, a.mSettings.ServerPublicKey)
		if err != nil {
			a.mMu.Unlock()
			return nil, fmt.Errorf("could not create encrypted client: %w", err)
		}
		mc = ec
	}
	a.mClient = mc
	return a.finishLoginLocked(resp, password, mc), nil
}

// finishLoginLocked ends a successful sign-in: the normal signed-in work
// starts, unless the account must be set up first, in which case the wizard
// takes over and password is kept for its password step. Called with mMu held;
// releases it.
func (a *App) finishLoginLocked(resp *managed.LoginResponse, password string, mc *managed.Client) *ManagedLoginResult {
	if resp.SetupRequired {
		a.beginAccountSetupLocked(resp.Setup, password)
	} else {
		a.clearAccountSetupLocked()
	}
	a.mMu.Unlock()

	result := &ManagedLoginResult{
		Username:    resp.Username,
		IsAdmin:     resp.IsAdmin,
		TOTPEnabled: resp.TOTPEnabled,
	}
	if resp.SetupRequired {
		result.SetupRequired = true
		result.Setup = resp.Setup
		return result
	}
	a.localNet.Reset() // verdicts of an earlier account don't apply
	if mc != nil {
		go a.syncServerConfigs(mc)
		a.startPollLoop(mc)
	}
	return result
}

// ManagedLogout clears the stored token and disconnects all active sessions.
func (a *App) ManagedLogout() error {
	a.disconnectAll()
	a.stopPollLoop()
	a.releaseAllWGProfiles(2 * time.Second)

	// Disconnect and delete all active user-config ephemeral tunnels
	a.mMu.Lock()
	for _, tID := range a.mUserConfigTunnels {
		if tID != "" {
			a.client.DisconnectTunnel(tID)
			a.client.DeleteTunnel(tID)
		}
	}
	a.mUserConfigs = make(map[string]string)
	a.mUserConfigTunnels = make(map[string]string)
	a.mConfigKey = nil
	a.mLastOVPN, a.mLastWGP = nil, nil
	a.forgetDashboardsLocked() // the cache goes with the account
	mc := a.mClient
	a.mClient = nil
	a.mSettings.Token = ""
	a.mSettings.Username = ""
	a.mSettings.IsAdmin = false
	a.mSettings.TOTPEnabled = false
	a.clearAccountSetupLocked()
	settings := a.mSettings
	a.mMu.Unlock()
	if mc != nil {
		// Best effort, and not in the way: the server may be down.
		go func() {
			if err := mc.Logout(); err != nil {
				log.Printf("logout: server not told: %v", err)
			}
		}()
	}
	return settings.Save()
}

// --- Managed mode multi-server connections ---

// ManagedListServers returns the WireGuard servers accessible to the logged-in user.
func (a *App) ManagedListServers() ([]managed.ServerInfo, error) {
	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()
	if mc == nil {
		return nil, fmt.Errorf("not logged in")
	}
	servers, err := mc.ListServers()
	if err != nil {
		if handled := a.handleManagedAuthError(err); handled != nil {
			return nil, handled
		}
		return nil, err
	}
	return servers, nil
}

// ManagedConnectServer connects to a specific WireGuard server by ID.
// ManagedCreatePushAuth initiates a push auth request for the current user.
func (a *App) ManagedCreatePushAuth(context string) (map[string]any, error) {
	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()
	if mc == nil {
		return nil, fmt.Errorf("not logged in")
	}
	var resp *managed.PushAuthResponse
	err := a.reachServer(mc, func() (err error) {
		resp, err = mc.CreatePushAuth(context)
		return err
	})
	if err != nil {
		if handled := a.handleManagedAuthError(err); handled != nil {
			return nil, handled
		}
		return nil, a.serverErr(err)
	}
	return map[string]any{
		"request_id": resp.RequestID,
		"status":     resp.Status,
		"expires_at": resp.ExpiresAt,
	}, nil
}

// ManagedPollPushAuth polls the status of a push auth request.
func (a *App) ManagedPollPushAuth(requestID string) (string, error) {
	// Try authenticated client first (for connect-time push).
	a.mMu.Lock()
	mc := a.mClient
	serverURL := a.mSettings.ServerURL
	a.mMu.Unlock()

	if mc != nil {
		var st *managed.PushAuthStatus
		err := a.reachServer(mc, func() (err error) {
			st, err = mc.PollPushAuth(requestID)
			return err
		})
		if err == nil {
			return st.Status, nil
		}
		if handled := a.handleManagedAuthError(err); handled != nil {
			return "", handled
		}
		if managed.IsUnavailable(err) {
			return "", a.serverErr(err) // the fallback would only wait again
		}
	}
	// Fall back to unauthenticated client (for login-time push).
	if serverURL == "" {
		return "", fmt.Errorf("server URL not configured")
	}
	uc := managed.NewClient(serverURL, "")
	st, err := uc.PollPushStatus(requestID)
	if err != nil {
		// The server forgets a request once its time is over. (A proxy's 404
		// page is an UnavailableError.)
		var apiErr *managed.APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			return "expired", nil
		}
		return "", err
	}
	return st.Status, nil
}

func (a *App) ManagedConnectServer(serverID, serverName, totpCode string) (*ipc.TunnelInfo, error) {
	return a.managedConnectInternal(serverID, serverName, totpCode, "")
}

// ManagedConnectServerPush connects using an approved push auth request ID.
func (a *App) ManagedConnectServerPush(serverID, serverName, pushAuthID string) (*ipc.TunnelInfo, error) {
	return a.managedConnectInternal(serverID, serverName, "", pushAuthID)
}

// requestSession asks the server for a VPN session.
func (a *App) requestSession(mc *managed.Client, serverID, pubKey, totpCode, pushAuthID string) (sess *managed.SessionResponse, err error) {
	err = a.reachServer(mc, func() (err error) {
		if pushAuthID != "" {
			sess, err = mc.CreateSessionWithPush(serverID, pubKey, pushAuthID)
		} else {
			sess, err = mc.CreateSession(serverID, pubKey, totpCode)
		}
		return err
	})
	return sess, err
}

func newActiveSession(sess *managed.SessionResponse, tunnelID string, createdAt time.Time, stopKA context.CancelFunc) *activeSession {
	return &activeSession{
		sessionID: sess.SessionID,
		tunnelID:  tunnelID,
		stopKA:    stopKA,
		limit:     sessionLimit(sess.SessionTimeout),
		lastOK:    createdAt,
	}
}

func (a *App) managedConnectInternal(serverID, serverName, totpCode, pushAuthID string) (*ipc.TunnelInfo, error) {
	if err := a.ensureConnected(); err != nil {
		return nil, err
	}
	done, err := a.beginConnect(serverID)
	if err != nil {
		return nil, err
	}
	defer done()

	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()

	if mc == nil {
		return nil, fmt.Errorf("not logged in")
	}

	// Disconnect existing session for this server if any
	a.ManagedDisconnectServer(serverID)

	// Generate WireGuard keypair
	privKey, pubKey, err := generateKeypair()
	if err != nil {
		return nil, fmt.Errorf("keypair generation failed: %w", err)
	}

	// Create session on management server
	sess, err := a.requestSession(mc, serverID, pubKey, totpCode, pushAuthID)
	if err != nil {
		if handled := a.handleManagedAuthError(err); handled != nil {
			return nil, handled
		}
		if managed.IsUnavailable(err) {
			return nil, a.serverErr(err)
		}
		return nil, fmt.Errorf("session creation failed: %w", err)
	}
	createdAt := wallNow()
	if sess.RequireTOTP || sess.WGConfig == "" {
		if sess.PushAuthEnabled {
			return nil, fmt.Errorf("require_push_auth")
		}
		return nil, fmt.Errorf("require_totp")
	}

	// Inject our private key into the config the server returned
	wgConfig := injectPrivateKey(sess.WGConfig, privKey)

	tunnelName := serverName
	if tunnelName == "" {
		tunnelName = sess.VPNName
		if tunnelName == "" {
			tunnelName = "Managed VPN"
		}
	}

	tunnel, err := a.connectManagedEndpointCandidates(tunnelName, wgConfig, sess.Endpoints)
	if err != nil {
		mc.DeleteSession(sess.SessionID)
		return nil, err
	}

	kaCtx, cancel := context.WithCancel(context.Background())

	a.mMu.Lock()
	a.mSessions[serverID] = newActiveSession(sess, tunnel.ID, createdAt, cancel)
	a.mMu.Unlock()

	go a.keepaliveLoop(kaCtx, mc, serverID, sess.SessionID, tunnel.ID)

	tunnel.IsManaged = true
	return sanitizeTunnelInfo(tunnel), nil
}

func (a *App) connectManagedEndpointCandidates(tunnelName, wgConfig string, endpoints []managed.EndpointCandidate) (*ipc.TunnelInfo, error) {
	configs := endpointConfigs(wgConfig, endpoints)
	deadline := time.Now().Add(connectCandidatesTimeout)
	var lastErr error
	for i, cfg := range configs {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if remaining > handshakeTimeout {
			remaining = handshakeTimeout
		}
		tunnel, err := a.client.ImportEphemeralTunnel(tunnelName, cfg)
		if err != nil {
			lastErr = fmt.Errorf("tunnel import failed: %w", err)
			continue
		}
		if err := a.client.ConnectTunnel(tunnel.ID); err != nil {
			a.client.DeleteTunnel(tunnel.ID)
			lastErr = fmt.Errorf("tunnel connect failed: %w", err)
			continue
		}
		if waitForHandshake(a.client, tunnel.ID, remaining) {
			return tunnel, nil
		}
		a.client.DisconnectTunnel(tunnel.ID)
		a.client.DeleteTunnel(tunnel.ID)
		lastErr = fmt.Errorf("endpoint candidate %d did not complete a WireGuard handshake", i+1)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("tunnel connect failed")
	}
	return nil, lastErr
}

// The connect button waits for these (see CONNECT_TIMEOUT_MS in App.tsx). If it
// gave up first it would say "not connected" while the tunnel was coming up.
const (
	handshakeTimeout         = 10 * time.Second
	connectCandidatesTimeout = 25 * time.Second
)

// beginConnect claims key (a server or profile) until the returned function is
// called. A second connect while one is running would create a second session
// and tunnel for the same connection, one of which nothing would track.
func (a *App) beginConnect(key string) (func(), error) {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if a.mConnecting[key] {
		return nil, errors.New(tr("err.connectInProgress"))
	}
	a.mConnecting[key] = true
	return func() {
		a.mMu.Lock()
		delete(a.mConnecting, key)
		a.mMu.Unlock()
	}, nil
}

func endpointConfigs(base string, endpoints []managed.EndpointCandidate) []string {
	configs := []string{}
	seen := map[string]bool{}
	for _, ep := range endpoints {
		endpoint := strings.TrimSpace(ep.Endpoint)
		if endpoint == "" && ep.IP != "" && ep.Port > 0 {
			endpoint = fmt.Sprintf("%s:%d", ep.IP, ep.Port)
		}
		if endpoint == "" || seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		configs = append(configs, replaceWgEndpoint(base, endpoint))
	}
	if len(configs) == 0 {
		return []string{base}
	}
	return configs
}

func replaceWgEndpoint(configText, endpoint string) string {
	lines := strings.Split(configText, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "endpoint") {
			lines[i] = "Endpoint = " + endpoint
			return strings.Join(lines, "\n")
		}
	}
	return configText
}

func waitForHandshake(client *ipc.Client, tunnelID string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stats, err := client.GetStats(tunnelID)
		if err == nil && stats.LastHandshake > 0 {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

// ManagedDisconnectServer tears down the session for a specific server.
// The tunnel is disconnected immediately; the server DELETE call is retried in the
// background until it succeeds so that a lost connection doesn't block the UI.
func (a *App) ManagedDisconnectServer(serverID string) error {
	a.mMu.Lock()
	sess, ok := a.mSessions[serverID]
	if ok {
		delete(a.mSessions, serverID)
		if sess.stopKA != nil {
			sess.stopKA()
		}
	}
	mc := a.mClient
	a.mMu.Unlock()

	if !ok {
		return nil
	}

	// Tear down the tunnel immediately regardless of server reachability.
	if sess.tunnelID != "" {
		a.client.DisconnectTunnel(sess.tunnelID)
		a.client.DeleteTunnel(sess.tunnelID)
	}

	// Notify the server in the background with retries.
	if sess.sessionID != "" && mc != nil {
		go retryDeleteSession(mc, sess.sessionID)
	}
	a.kickLocalNet() // a tunnel went down
	return nil
}

// ManagedActiveServers returns the server IDs that currently have active sessions.
func (a *App) ManagedActiveServers() []string {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	ids := make([]string, 0, len(a.mSessions))
	for id := range a.mSessions {
		ids = append(ids, id)
	}
	return ids
}

// trayManagedClient returns the managed client and a set of currently connected server IDs.
// The lock is held only long enough to snapshot state; no network calls are made.
func (a *App) trayManagedClient() (mc *managed.Client, connected map[string]bool) {
	a.mMu.Lock()
	mc = a.mClient
	connected = make(map[string]bool, len(a.mSessions))
	for id := range a.mSessions {
		connected[id] = true
	}
	a.mMu.Unlock()
	return
}

func (a *App) trayDaemonTunnelIDsHiddenFromStandalone() map[string]bool {
	a.mMu.Lock()
	defer a.mMu.Unlock()

	hidden := make(map[string]bool, len(a.mSessions)+len(a.mUserConfigTunnels))
	for _, sess := range a.mSessions {
		if sess != nil && sess.tunnelID != "" {
			hidden[sess.tunnelID] = true
		}
	}
	for _, tunnelID := range a.mUserConfigTunnels {
		if tunnelID != "" {
			hidden[tunnelID] = true
		}
	}
	for _, s := range a.mWGP {
		hidden[s.tunnelID] = true
	}
	return hidden
}

// ManagedDisconnectByTunnelID finds the managed session owning tunnelID and disconnects it.
func (a *App) ManagedDisconnectByTunnelID(tunnelID string) error {
	// Check user-config tunnels first
	if strings.HasPrefix(tunnelID, "uconf:") || strings.HasPrefix(tunnelID, wgpPrefix) {
		return a.DisconnectTunnel(tunnelID)
	}
	// Check managed VPN sessions
	a.mMu.Lock()
	var serverID string
	for sid, sess := range a.mSessions {
		if sess.tunnelID == tunnelID {
			serverID = sid
			break
		}
	}
	a.mMu.Unlock()

	if serverID != "" {
		return a.ManagedDisconnectServer(serverID)
	}
	// Fallback: best-effort daemon-level disconnect
	a.client.DisconnectTunnel(tunnelID)
	a.client.DeleteTunnel(tunnelID)
	return nil
}

// --- Installation revocation ---

// handleRevoked is called when the server reports this installation as revoked.
// It wipes all credentials and local state, then notifies the frontend.
func (a *App) handleRevoked() {
	log.Println("Installation revoked by server — wiping all local credentials and state")

	a.stopPollLoop()
	a.disconnectAll()
	a.wipeAllDaemonTunnels()

	// Disconnect and delete all ephemeral user-config tunnels
	a.mMu.Lock()
	for _, tID := range a.mUserConfigTunnels {
		if tID != "" {
			a.client.DisconnectTunnel(tID)
			a.client.DeleteTunnel(tID)
		}
	}
	a.mUserConfigs = make(map[string]string)
	a.mUserConfigTunnels = make(map[string]string)
	a.mConfigKey = nil
	a.mLastOVPN, a.mLastWGP = nil, nil
	a.mClient = nil
	a.mDashboards = nil
	if err := a.dashStore.DeleteAll(); err != nil {
		log.Printf("revoked: delete dashboards cache: %v", err)
	}

	a.clearAccountSetupLocked()

	// Replace settings with a blank struct so in-memory state is clean
	a.mSettings = &managed.Settings{}
	a.mMu.Unlock()

	// Delete the settings file entirely — no stale data left on disk
	a.mSettings.Delete()

	// Notify the frontend so it can show the setup wizard
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "installation_revoked", nil)
	}
}

// --- Online config sync (metadata only — no daemon imports) ---

// syncServerConfigs fetches the list of user configs from the server and updates
// the in-memory mUserConfigs map. Config content is NEVER pre-fetched or stored on disk.
// Configs are only downloaded when the user explicitly connects to them.
func (a *App) handleAuthInvalid() {
	a.softLogout("Login expired — password/2FA required")
}

// softLogout clears the session token and tears down live tunnels, but keeps
// the server URL, username, and device registration on disk. The user can sign
// back in with just their password/2FA — no full re-setup. Use this for expired
// or otherwise invalid tokens; use handleRevoked when the server has actually
// deregistered this device.
func (a *App) softLogout(reason string) {
	log.Printf("%s: clearing session, keeping server + device registration", reason)

	a.stopPollLoop()
	a.disconnectAll()

	a.mMu.Lock()
	for _, tID := range a.mUserConfigTunnels {
		if tID != "" {
			a.client.DisconnectTunnel(tID)
			a.client.DeleteTunnel(tID)
		}
	}
	a.mUserConfigs = make(map[string]string)
	a.mUserConfigTunnels = make(map[string]string)
	a.mConfigKey = nil
	a.mLastOVPN, a.mLastWGP = nil, nil
	a.mClient = nil
	a.mDashboards = nil // the cache on disk stays: same person signs back in
	// Clear only the session; keep ServerURL, Username, VPNName, TOTPEnabled,
	// DeviceID, keys, Mode and SetupDone so re-login needs password/2FA only.
	a.mSettings.Token = ""
	a.mSettings.IsAdmin = false
	a.clearAccountSetupLocked()
	settings := a.mSettings
	a.mMu.Unlock()

	if err := settings.Save(); err != nil {
		log.Printf("softLogout: persist settings: %v", err)
	}

	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "auth.expired", nil)
	}
}

func (a *App) handleManagedAuthError(err error) error {
	if errors.Is(err, managed.ErrDeviceRevoked) {
		a.handleRevoked()
		return err
	}
	if errors.Is(err, managed.ErrAuthInvalid) {
		a.handleAuthInvalid()
		return err
	}
	return nil
}

func (a *App) wipeAllDaemonTunnels() {
	if err := a.ensureConnected(); err != nil {
		log.Printf("warn: wipe daemon tunnels: %v", err)
		return
	}
	tunnels, err := a.client.ListTunnels()
	if err != nil {
		log.Printf("warn: list daemon tunnels for wipe: %v", err)
		return
	}
	for _, tunnel := range tunnels {
		a.client.DisconnectTunnel(tunnel.ID)
		a.client.DeleteTunnel(tunnel.ID)
	}
	if dir, err := os.UserConfigDir(); err == nil {
		_ = os.Remove(filepath.Join(dir, "ProIdentity", "key.bin"))
	}
}

func (a *App) syncServerConfigs(mc *managed.Client) error {
	serverConfigs, err := mc.ListUserConfigs()
	if err != nil {
		return err
	}

	a.mMu.Lock()
	defer a.mMu.Unlock()

	// Build set of server IDs we know about
	serverIDSet := make(map[string]bool, len(serverConfigs))
	for _, cfg := range serverConfigs {
		key := "uconf:" + cfg.ID
		serverIDSet[key] = true
		if _, exists := a.mUserConfigs[key]; !exists {
			a.mUserConfigs[key] = cfg.Name
			log.Printf("sync: discovered config %q (id=%s)", cfg.Name, cfg.ID)
		}
	}

	// Remove configs that no longer exist on the server
	for key := range a.mUserConfigs {
		if !serverIDSet[key] {
			log.Printf("sync: removing deleted config (key=%s)", key)
			if tID := a.mUserConfigTunnels[key]; tID != "" {
				a.client.DisconnectTunnel(tID)
				a.client.DeleteTunnel(tID)
			}
			delete(a.mUserConfigs, key)
			delete(a.mUserConfigTunnels, key)
		}
	}

	return nil
}

// getOrFetchConfigKey returns the cached config key, fetching from server if needed.
func (a *App) getOrFetchConfigKey(mc *managed.Client) ([]byte, error) {
	a.mMu.Lock()
	key := a.mConfigKey
	a.mMu.Unlock()
	if len(key) == 32 {
		return key, nil
	}
	key, err := mc.GetUserConfigKey()
	if err != nil {
		if handled := a.handleManagedAuthError(err); handled != nil {
			return nil, handled
		}
		return nil, err
	}
	a.mMu.Lock()
	a.mConfigKey = key
	a.mMu.Unlock()
	return key, nil
}

// --- Setup wizard methods ---

// ManagedCheckSetup returns true if the setup wizard has been completed.
func (a *App) ManagedCheckSetup() bool {
	settings, err := managed.LoadSettings()
	if err != nil {
		return false
	}
	return settings.SetupDone
}

// ManagedGetSetupStep returns the current wizard step derived from persisted settings.
func (a *App) ManagedGetSetupStep() string {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	s := a.mSettings
	if s.SetupDone || s.Mode == "standalone" {
		return "done"
	}
	if s.DeviceID != "" {
		return "login"
	}
	if s.ServerURL != "" && s.Mode == "managed" {
		return "register"
	}
	if s.Mode == "managed" {
		return "server"
	}
	return "mode"
}

// ManagedDisconnectByTunnelID is also used from the frontend to disconnect a tunnel by its ID
// regardless of whether it's a managed VPN session or a user config.
// (duplicate stub removed — declared above)

// ManagedSetMode sets the app mode ("standalone" or "managed") and marks setup done for standalone.
func (a *App) ManagedSetMode(mode string) error {
	a.mMu.Lock()
	a.mSettings.Mode = mode
	if mode == "standalone" {
		a.mSettings.SetupDone = true
	}
	err := a.mSettings.Save()
	a.mMu.Unlock()
	return err
}

func (a *App) ManagedDefaultDeviceName() string {
	return defaultDeviceName()
}

// ManagedRegisterDevice registers this installation with the server.
func (a *App) ManagedRegisterDevice(serverURL, deviceName string) error {
	serverURL = managed.NormalizeServerURL(serverURL)
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = defaultDeviceName()
	}
	privKey, pubKey, err := managed.GenerateX25519KeyPair()
	if err != nil {
		return fmt.Errorf("generate keys: %w", err)
	}
	client := managed.NewClient(serverURL, "")
	resp, err := client.Register(deviceName, pubKey)
	if err != nil {
		if managed.IsUnavailable(err) {
			return friendlyServerErr(err, serverURL)
		}
		return fmt.Errorf("registration failed: %w", err)
	}
	a.mMu.Lock()
	a.mSettings.ServerURL = serverURL
	a.mSettings.DeviceID = resp.DeviceID
	a.mSettings.ClientPrivateKey = privKey
	a.mSettings.ServerPublicKey = resp.ServerPublicKey
	a.mSettings.Mode = "managed"
	err = a.mSettings.Save()
	a.mMu.Unlock()
	return err
}

// ManagedCompleteSetup marks the wizard as done after successful login.
func (a *App) ManagedCompleteSetup() error {
	a.mMu.Lock()
	a.mSettings.SetupDone = true
	err := a.mSettings.Save()
	a.mMu.Unlock()
	return err
}

// --- Internal helpers ---

func (a *App) ensureConnected() error {
	opened, err := a.client.Connect()
	if opened {
		// The service loads the saved tunnels only when it gets the key, and
		// it forgets the key when it restarts.
		a.sendEncryptionKey()
	}
	return err
}

// disconnectAll tears down every active managed session.
// Tunnels are torn down immediately; server DELETE calls are retried in background.
func (a *App) disconnectAll() { a.endAllSessions(0) }

// endAllSessions tears down every managed session tunnel and ends the
// sessions on the server: with wait > 0 before returning (at most wait),
// otherwise in the background with retries.
func (a *App) endAllSessions(wait time.Duration) {
	a.mMu.Lock()
	sessions := make(map[string]*activeSession, len(a.mSessions))
	for k, v := range a.mSessions {
		sessions[k] = v
	}
	a.mSessions = make(map[string]*activeSession)
	mc := a.mClient
	a.mMu.Unlock()

	var wg sync.WaitGroup
	for _, sess := range sessions {
		if sess.stopKA != nil {
			sess.stopKA()
		}
		if sess.tunnelID != "" {
			a.client.DisconnectTunnel(sess.tunnelID)
			a.client.DeleteTunnel(sess.tunnelID)
		}
		if sess.sessionID == "" || mc == nil {
			continue
		}
		if wait <= 0 {
			go retryDeleteSession(mc, sess.sessionID)
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			_ = mc.DeleteSession(id)
		}(sess.sessionID)
	}
	if wait > 0 {
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(wait):
		}
	}
}

// retryDeleteSession calls mc.DeleteSession in a loop until it succeeds,
// backing off 5 seconds between attempts. Used so that a temporarily
// unreachable server does not block the UI on disconnect.
func retryDeleteSession(mc *managed.Client, sessionID string) {
	for {
		err := mc.DeleteSession(sessionID)
		if err == nil {
			log.Printf("session %s deleted on server", sessionID)
			return
		}
		if errors.Is(err, managed.ErrDeviceRevoked) || errors.Is(err, managed.ErrAuthInvalid) || keepaliveEndsSession(err) {
			return // signed out, or the server ended it itself
		}
		log.Printf("delete session %s failed: %v — retrying in 5s", sessionID, err)
		time.Sleep(5 * time.Second)
	}
}

func (a *App) startPollLoop(mc *managed.Client) {
	a.mMu.Lock()
	if a.mPollCancel != nil {
		a.mPollCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.mPollCancel = cancel
	a.mMu.Unlock()
	go a.refreshManagedInfo() // refresh VPN name + personal-import policy on each session start
	go a.pollLoop(ctx, mc)
	a.kickLocalNet() // sign-in or app start with a saved session
}

func (a *App) stopPollLoop() {
	a.mMu.Lock()
	if a.mPollCancel != nil {
		a.mPollCancel()
		a.mPollCancel = nil
	}
	a.mMu.Unlock()
	a.setServerUp() // nothing is checking it any more, so don't keep warning
}

// pollLoop syncs server config metadata, checks for revocation and token validity
// (catches password changes, user disabled, etc.) and notices when the server
// can't be reached. It runs until the session ends, whatever the server does.
func (a *App) pollLoop(ctx context.Context, mc *managed.Client) {
	fails := 0
	timer := time.NewTimer(0) // check right away: the app may have started during an outage
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.pollKick:
		case <-timer.C:
		}
		next, stop := a.checkServer(ctx, mc, &fails)
		if stop {
			return
		}
		timer.Stop()
		timer.Reset(next)
	}
}

// How often a session's keepalives go out, and the least time between two of
// them: servers up to 0.7.36 answer the second one within the same second with
// 404. Variables so tests can shorten them.
var (
	keepaliveEvery = 10 * time.Second
	keepaliveGap   = 2 * time.Second
)

// keepaliveLoop sends the keepalives of a single server session. Nothing else
// does, also not after waking from sleep, so two never go out together.
func (a *App) keepaliveLoop(ctx context.Context, mc *managed.Client, serverID, sessionID, tunnelID string) {
	timer := time.NewTimer(keepaliveEvery)
	defer timer.Stop()
	gone := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		start := time.Now()
		err := mc.Keepalive(sessionID)
		if ctx.Err() != nil {
			return // disconnected or signed out meanwhile: the answer is about the old session
		}
		next := max(keepaliveEvery-time.Since(start), keepaliveGap)
		switch {
		case err == nil:
			gone = false
			a.sessionAccepted(serverID, sessionID, tunnelID)
		case a.handleManagedAuthError(err) != nil:
			return
		case !keepaliveEndsSession(err):
			log.Printf("Keepalive failed for session %s (server %s): %v — keeping the tunnel up", sessionID, serverID, err)
		case !gone:
			// Ask once more: an earlier keepalive that was held up on the way
			// can arrive together with this one, see keepaliveGap.
			gone = true
			next = keepaliveGap
		default:
			log.Printf("Session %s (server %s) ended by the server: %v — tearing down", sessionID, serverID, err)
			event := a.sessionGoneEvent(serverID, tunnelID)
			if a.endSession(serverID, sessionID, tunnelID) && a.ctx != nil {
				runtime.EventsEmit(a.ctx, event, serverID)
			}
			return
		}
		timer.Reset(next)
	}
}

// sessionAccepted records that the server still has the session.
func (a *App) sessionAccepted(serverID, sessionID, tunnelID string) {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if s := a.mSessions[serverID]; s != nil && s.sessionID == sessionID {
		s.lastOK = wallNow()
	}
	if w := a.mWatch[tunnelID]; w != nil {
		w.woke = false
	}
}

// sessionGoneEvent says why the server no longer has a session: it ran out
// while the computer slept or was offline, or someone ended it.
func (a *App) sessionGoneEvent(serverID, tunnelID string) string {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	w := a.mWatch[tunnelID]
	s := a.mSessions[serverID]
	if w != nil && w.woke || s != nil && wallNow().Sub(s.lastOK) > min(s.limit, deadPeerLimit) {
		return lostEvent(w)
	}
	return "session.revoked"
}

// uconfKeyByTunnelID returns the "uconf:X" key for a given daemon tunnel ID, or "".
func (a *App) uconfKeyByTunnelID(daemonTunnelID string) string {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	for uk, tID := range a.mUserConfigTunnels {
		if tID == daemonTunnelID {
			return uk
		}
	}
	return ""
}

// generateKeypair creates a Curve25519 keypair suitable for WireGuard.
func generateKeypair() (privKeyB64, pubKeyB64 string, err error) {
	var privKey [32]byte
	if _, err = rand.Read(privKey[:]); err != nil {
		return
	}
	privKey[0] &= 248
	privKey[31] = (privKey[31] & 127) | 64

	pubKey, e := curve25519.X25519(privKey[:], curve25519.Basepoint)
	if e != nil {
		err = e
		return
	}
	privKeyB64 = base64.StdEncoding.EncodeToString(privKey[:])
	pubKeyB64 = base64.StdEncoding.EncodeToString(pubKey)
	return
}

// injectPrivateKey inserts the PrivateKey line into the [Interface] section.
func injectPrivateKey(wgConfig, privKey string) string {
	lines := splitLines(wgConfig)
	result := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		result = append(result, line)
		if strings.ToLower(strings.TrimSpace(line)) == "[interface]" {
			result = append(result, "PrivateKey = "+privKey)
		}
	}
	return joinLines(result)
}

func splitLines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func joinLines(lines []string) string {
	return strings.Join(lines, "\n")
}

func defaultDeviceName() string {
	if hostname, err := os.Hostname(); err == nil && strings.TrimSpace(hostname) != "" {
		return strings.TrimSpace(hostname)
	}
	return "ProIdentity Desktop"
}

func sanitizeTunnelInfos(tunnels []ipc.TunnelInfo) {
	for i := range tunnels {
		sanitizeTunnelInfo(&tunnels[i])
	}
}

func sanitizeTunnelInfo(tunnel *ipc.TunnelInfo) *ipc.TunnelInfo {
	if tunnel == nil {
		return nil
	}
	tunnel.PrivateKey = ""
	// Never send JSON null for list fields: stubs for not-yet-connected user
	// configs have no addresses/peers, and the UI indexes into these arrays.
	if tunnel.Addresses == nil {
		tunnel.Addresses = []string{}
	}
	if tunnel.DNS == nil {
		tunnel.DNS = []string{}
	}
	if tunnel.Peers == nil {
		tunnel.Peers = []ipc.PeerInfo{}
	}
	for i := range tunnel.Peers {
		tunnel.Peers[i].PublicKey = ""
		if tunnel.Peers[i].AllowedIPs == nil {
			tunnel.Peers[i].AllowedIPs = []string{}
		}
	}
	return tunnel
}
