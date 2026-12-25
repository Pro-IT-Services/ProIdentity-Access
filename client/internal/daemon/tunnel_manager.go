package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wg-client/internal/config"
	"wg-client/internal/ipc"
	"wg-client/internal/update"

	"github.com/google/uuid"
)

// TunnelManager manages the lifecycle of all WireGuard tunnels.
// It is the core of the daemon and implements ipc.Handler.
type TunnelManager struct {
	storageDir string
	broadcast  func(ipc.Event)

	mu      sync.RWMutex
	tunnels map[string]*Tunnel // keyed by ID

	keyMu   sync.RWMutex
	encKeys map[string][]byte // 32-byte AES-256 key by OS owner; nil until set by GUI

	openvpn *OpenVPNManager // OpenVPN sessions (parallel to WireGuard tunnels)
}

// RemoveStaleOpenVPNFiles clears what an earlier run left behind. Call it once
// at service start, before any connection.
func (m *TunnelManager) RemoveStaleOpenVPNFiles() { m.openvpn.removeStaleSessions() }

// NewTunnelManager creates a TunnelManager that persists configs to storageDir
// and uses broadcast to push events to connected GUI clients.
func NewTunnelManager(storageDir string, broadcast func(ipc.Event)) (*TunnelManager, error) {
	// Before creating anything: a folder prepared by a user must not be used
	// (it holds what this service trusts), so failing to lock it is fatal.
	if err := hardenStorageACL(storageDir); err != nil {
		return nil, fmt.Errorf("lock storage dir %s: %w", storageDir, err)
	}
	if err := os.MkdirAll(storageDir, 0700); err != nil {
		return nil, fmt.Errorf("create storage dir: %w", err)
	}
	m := &TunnelManager{
		storageDir: storageDir,
		broadcast:  broadcast,
		tunnels:    make(map[string]*Tunnel),
		encKeys:    make(map[string][]byte),
		openvpn:    NewOpenVPNManager(broadcast),
	}
	m.openvpn.conflict = m.findConflict
	go m.reapEphemeralLoop()
	return m, nil
}

// --- OpenVPN (delegated to OpenVPNManager, isolated per OS owner) ---

func (m *TunnelManager) ConnectOpenVPN(principal ipc.Principal, p ipc.OpenVPNConnectParams) (*ipc.OpenVPNStatus, error) {
	return m.openvpn.ConnectOpenVPN(ownerForPrincipal(principal), p)
}

func (m *TunnelManager) DisconnectOpenVPN(principal ipc.Principal, id string) error {
	return m.openvpn.DisconnectOpenVPN(ownerForPrincipal(principal), id)
}

func (m *TunnelManager) ListOpenVPN(principal ipc.Principal) ([]ipc.OpenVPNStatus, error) {
	return m.openvpn.ListOpenVPN(ownerForPrincipal(principal)), nil
}

// --- ipc.Handler implementation ---

func (m *TunnelManager) ListTunnels(principal ipc.Principal) ([]ipc.TunnelInfo, error) {
	ownerID := ownerForPrincipal(principal)
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []ipc.TunnelInfo
	for _, t := range m.tunnels {
		if !m.tunnelVisibleToOwner(t, ownerID) {
			continue
		}
		list = append(list, t.Info())
	}
	return list, nil
}

func (m *TunnelManager) ImportTunnel(principal ipc.Principal, name, configContent string) (*ipc.TunnelInfo, error) {
	ownerID := ownerForPrincipal(principal)
	if !m.encryptionKeySet(ownerID) {
		return nil, fmt.Errorf("persistent tunnel storage encryption key is not set")
	}

	cfg, err := config.ParseString(configContent)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.ID = uuid.New().String()
	cfg.OwnerID = ownerID
	if name != "" {
		cfg.Name = name
	} else if cfg.Name == "" {
		cfg.Name = "tunnel-" + cfg.ID[:8]
	}

	// First, or a profile that is gone after the next start would look imported.
	if err := m.persistConfig(cfg); err != nil {
		log.Printf("persist config %s: %v", cfg.ID, err)
		return nil, ipc.ErrNotSaved
	}

	t := NewTunnel(cfg)

	m.mu.Lock()
	m.tunnels[cfg.ID] = t
	m.mu.Unlock()

	info := t.Info()
	m.emitChanged(info)
	return &info, nil
}

// ImportEphemeralTunnel imports a tunnel without writing it to disk.
// Used for managed VPN sessions that must not outlive the session.
func (m *TunnelManager) ImportEphemeralTunnel(principal ipc.Principal, name, configContent string) (*ipc.TunnelInfo, error) {
	ownerID := ownerForPrincipal(principal)
	cfg, err := config.ParseString(configContent)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.ID = uuid.New().String()
	cfg.OwnerID = ownerID
	if name != "" {
		cfg.Name = name
	} else if cfg.Name == "" {
		cfg.Name = "tunnel-" + cfg.ID[:8]
	}

	t := NewTunnel(cfg)
	t.Ephemeral = true

	m.mu.Lock()
	m.tunnels[cfg.ID] = t
	m.mu.Unlock()

	// Intentionally no persistConfig call
	info := t.Info()
	m.emitChanged(info)
	return &info, nil
}

// ExportTunnel returns a saved tunnel as it can be imported again, with its keys.
// The app needs that to put the profile on the person's other devices. Only for
// the user who imported it, and never for one-time tunnels: the keys of a VPN
// session stay in the service.
func (m *TunnelManager) ExportTunnel(principal ipc.Principal, id string) (*ipc.ImportParams, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tunnels[id]
	if !ok || t.Ephemeral || t.Config.OwnerID != ownerForPrincipal(principal) {
		return nil, fmt.Errorf("tunnel %s not found", id)
	}
	return &ipc.ImportParams{Name: t.Config.Name, ConfigContent: t.Config.Format()}, nil
}

func (m *TunnelManager) DeleteTunnel(principal ipc.Principal, id string) error {
	ownerID := ownerForPrincipal(principal)
	m.mu.Lock()
	t, ok := m.tunnels[id]
	if !ok || !m.tunnelVisibleToOwner(t, ownerID) {
		m.mu.Unlock()
		return fmt.Errorf("tunnel %s not found", id)
	}
	// First, or a profile that looks deleted would be back, with its private key, after
	// the next start. If it can't be deleted, it stays as it is.
	if !t.Ephemeral {
		if err := m.deletePersistedConfig(t.Config.OwnerID, id); err != nil {
			m.mu.Unlock()
			log.Printf("delete config %s: %v", id, err)
			return ipc.ErrNotDeleted
		}
	}
	delete(m.tunnels, id)
	m.mu.Unlock()

	_ = t.Stop()
	if t.Ephemeral {
		t.forgetKeys()
	}
	return nil
}

func (m *TunnelManager) ConnectTunnel(principal ipc.Principal, id string) error {
	ownerID := ownerForPrincipal(principal)
	m.mu.RLock()
	t, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok || !m.tunnelVisibleToOwner(t, ownerID) {
		return fmt.Errorf("tunnel %s not found", id)
	}
	m.removeStaleEphemeral(t)
	// Two VPNs routing the same network can't work: refuse with the reason.
	if msg, bad := m.findConflict(id, ownerID, tunnelNetworks(t.Info())); bad {
		info := t.Info()
		info.Status = ipc.StatusError
		info.Error = msg
		m.emitChanged(info)
		return errors.New(msg)
	}

	t.setOnDown(func() { m.emitChanged(t.Info()) })
	t.RequestUp()
	go func() {
		info := t.Info()
		info.Status = ipc.StatusConnecting
		m.emitChanged(info)

		if err := t.Start(); err != nil {
			log.Printf("tunnel %s start error: %v", id, err)
			info = t.Info()
			info.Status = ipc.StatusError
			info.Error = err.Error()
			m.emitChanged(info)
			return
		}

		m.emitChanged(t.Info())
		m.startStatsLoop(t)
	}()

	return nil
}

func (m *TunnelManager) DisconnectTunnel(principal ipc.Principal, id string) error {
	ownerID := ownerForPrincipal(principal)
	m.mu.RLock()
	t, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok || !m.tunnelVisibleToOwner(t, ownerID) {
		return fmt.Errorf("tunnel %s not found", id)
	}

	if err := t.Stop(); err != nil {
		return err
	}

	m.emitChanged(t.Info())
	return nil
}

func (m *TunnelManager) GetStats(principal ipc.Principal, id string) (*ipc.StatsInfo, error) {
	ownerID := ownerForPrincipal(principal)
	m.mu.RLock()
	t, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok || !m.tunnelVisibleToOwner(t, ownerID) {
		return nil, fmt.Errorf("tunnel %s not found", id)
	}
	stats, err := t.Stats()
	if err != nil {
		return nil, err
	}
	return &ipc.StatsInfo{
		TunnelID:      id,
		OwnerID:       t.Config.OwnerID,
		RxBytes:       stats.RxBytes,
		TxBytes:       stats.TxBytes,
		LastHandshake: stats.LastHandshake,
	}, nil
}

func (m *TunnelManager) DaemonStatus() (*ipc.StatusResult, error) {
	return &ipc.StatusResult{
		Running:       true,
		DaemonVersion: update.Version,
	}, nil
}

// SetEncryptionKey stores the 32-byte AES-256 key in memory, then reloads
// persisted configs: decrypts any encrypted files, and migrates any remaining
// plaintext configs to encrypted format.
func (m *TunnelManager) SetEncryptionKey(principal ipc.Principal, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	ownerID := ownerForPrincipal(principal)
	m.keyMu.Lock()
	m.encKeys[ownerID] = key
	m.keyMu.Unlock()

	if err := m.loadPersistedConfigs(ownerID); err != nil {
		log.Printf("warn: reload configs after key set: %v", err)
	}
	return nil
}

// StopAll gracefully stops all running tunnels. Called on daemon shutdown.
func (m *TunnelManager) StopAll() {
	m.mu.RLock()
	tunnels := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		tunnels = append(tunnels, t)
	}
	m.mu.RUnlock()

	for _, t := range tunnels {
		if err := t.Stop(); err != nil {
			log.Printf("stop tunnel %s: %v", t.Config.ID, err)
		}
	}
	if m.openvpn != nil {
		m.openvpn.StopAll()
	}
}

// --- internal helpers ---

// removeStaleEphemeral removes one-time tunnels left from an earlier attempt at
// the same connection: same owner, name and server key. The app only ever holds
// one tunnel per connection, so when it starts a new one the old one is stale,
// and the user couldn't disconnect it because the app no longer shows it.
func (m *TunnelManager) removeStaleEphemeral(t *Tunnel) {
	if !t.Ephemeral {
		return
	}
	m.mu.Lock()
	var stale []*Tunnel
	for id, other := range m.tunnels {
		if other != t && other.Ephemeral && sameConnection(other, t) {
			stale = append(stale, other)
			delete(m.tunnels, id)
		}
	}
	m.mu.Unlock()

	for _, old := range stale {
		log.Printf("one-time tunnel %q (%s) replaced by a new connection", old.Config.Name, old.Config.ID)
		_ = old.Stop()
		info := old.Info()
		info.Status = ipc.StatusDisconnected
		old.forgetKeys()
		m.emitChanged(info)
	}
}

func sameConnection(a, b *Tunnel) bool {
	if a.Config.OwnerID != b.Config.OwnerID || a.Config.Name != b.Config.Name || len(a.Config.Peers) != len(b.Config.Peers) {
		return false
	}
	for i := range a.Config.Peers {
		if a.Config.Peers[i].PublicKey != b.Config.Peers[i].PublicKey {
			return false
		}
	}
	return true
}

func (m *TunnelManager) emitChanged(info ipc.TunnelInfo) {
	if m.broadcast == nil {
		return
	}
	data, _ := json.Marshal(info)
	m.broadcast(ipc.Event{Type: ipc.EventTunnelChanged, Payload: data})
}

func (m *TunnelManager) startStatsLoop(t *Tunnel) {
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if t.Status() != ipc.StatusConnected {
				return
			}
			stats, err := t.Stats()
			if err != nil {
				return
			}
			if m.broadcast == nil {
				continue
			}
			info := ipc.StatsInfo{
				TunnelID:      t.Config.ID,
				OwnerID:       t.Config.OwnerID,
				RxBytes:       stats.RxBytes,
				TxBytes:       stats.TxBytes,
				LastHandshake: stats.LastHandshake,
			}
			data, _ := json.Marshal(info)
			m.broadcast(ipc.Event{Type: ipc.EventStatsUpdate, Payload: data})
		}
	}()
}

func ownerForPrincipal(principal ipc.Principal) string {
	if principal.Valid() {
		return principal.UserID
	}
	return ipc.LegacyOwnerID
}

func (m *TunnelManager) tunnelVisibleToOwner(t *Tunnel, ownerID string) bool {
	if t == nil || t.Config == nil {
		return false
	}
	return t.Config.OwnerID == ownerID || t.Config.OwnerID == ipc.LegacyOwnerID
}

func (m *TunnelManager) ownerStorageDir(ownerID string) string {
	if ownerID == "" || ownerID == ipc.LegacyOwnerID {
		return m.storageDir
	}
	return filepath.Join(m.storageDir, "users", safeOwnerID(ownerID))
}

func safeOwnerID(ownerID string) string {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return ipc.LegacyOwnerID
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= 'A' && r <= 'Z':
			return r
		case r >= '0' && r <= '9':
			return r
		case r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, ownerID)
}

// --- persistence ---

type persistedTunnel struct {
	ID        string                 `json:"id"`
	OwnerID   string                 `json:"owner_id,omitempty"`
	Name      string                 `json:"name"`
	Interface config.InterfaceConfig `json:"interface"`
	Peers     []config.PeerConfig    `json:"peers"`
}

func (m *TunnelManager) persistConfig(cfg *config.TunnelConfig) error {
	pt := persistedTunnel{
		ID:        cfg.ID,
		OwnerID:   cfg.OwnerID,
		Name:      cfg.Name,
		Interface: cfg.Interface,
		Peers:     cfg.Peers,
	}
	plain, err := json.MarshalIndent(pt, "", "  ")
	if err != nil {
		return err
	}

	m.keyMu.RLock()
	key := m.encKeys[cfg.OwnerID]
	m.keyMu.RUnlock()
	if key == nil {
		return fmt.Errorf("persistent tunnel storage encryption key is not set")
	}

	var toWrite []byte
	toWrite, err = encryptAES256GCM(key, plain)
	if err != nil {
		return fmt.Errorf("encrypt config: %w", err)
	}

	dir := m.ownerStorageDir(cfg.OwnerID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create owner storage dir: %w", err)
	}
	// Under another name first: a disk that is full must not leave half a profile,
	// or half of one that was there before.
	path := filepath.Join(dir, cfg.ID+".json")
	err = os.WriteFile(path+".tmp", toWrite, 0600)
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		_ = os.Remove(path + ".tmp")
	}
	return err
}

// deletePersistedConfig deletes a profile's file, and the one an old version saved for
// all users, which stays when it couldn't be moved. It is fine if there is none.
func (m *TunnelManager) deletePersistedConfig(ownerID, id string) error {
	for _, dir := range []string{m.ownerStorageDir(ownerID), m.storageDir} {
		if err := os.Remove(filepath.Join(dir, id+".json")); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (m *TunnelManager) loadPersistedConfigs(ownerID string) error {
	m.keyMu.RLock()
	key := m.encKeys[ownerID]
	m.keyMu.RUnlock()
	if key == nil {
		return nil
	}

	if err := m.loadPersistedConfigDir(ownerID, m.ownerStorageDir(ownerID), key, false); err != nil {
		return err
	}
	if ownerID != ipc.LegacyOwnerID {
		if err := m.loadPersistedConfigDir(ownerID, m.storageDir, key, true); err != nil {
			log.Printf("warn: migrate legacy configs for owner %s: %v", ownerID, err)
		}
	}
	return nil
}

func (m *TunnelManager) loadPersistedConfigDir(ownerID, dir string, key []byte, migrateLegacy bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("read config %s: %v", e.Name(), err)
			continue
		}

		// Detect format: plaintext JSON is text that starts with '{', otherwise treat
		// as encrypted. That's random bytes, and one in 256 starts with '{' too.
		isPlaintext := len(data) > 0 && data[0] == '{' && utf8.Valid(data)

		var jsonData []byte
		if isPlaintext {
			if key == nil {
				// Legacy plaintext files are only read when they can be migrated
				// immediately to encrypted storage.
				continue
			}
			jsonData = data
		} else {
			if key == nil {
				// Encrypted but no key yet — skip until key is set.
				continue
			}
			plain, err := decryptAES256GCM(key, data)
			if err != nil {
				log.Printf("decrypt config %s: %v (skipping)", e.Name(), err)
				continue
			}
			jsonData = plain
		}

		var pt persistedTunnel
		if err := json.Unmarshal(jsonData, &pt); err != nil {
			log.Printf("parse config %s: %v", e.Name(), err)
			continue
		}
		if pt.OwnerID != "" && pt.OwnerID != ownerID && !migrateLegacy {
			log.Printf("skip config %s: owner mismatch", e.Name())
			continue
		}
		// The ID becomes a path again when the tunnel is deleted. One that isn't this
		// file's name wasn't saved by persistConfig and could lead anywhere.
		if pt.ID+".json" != e.Name() {
			log.Printf("skip config %s: made for another file", e.Name())
			continue
		}
		cfg := &config.TunnelConfig{
			ID:        pt.ID,
			OwnerID:   ownerID,
			Name:      pt.Name,
			Interface: pt.Interface,
			Peers:     pt.Peers,
		}

		m.mu.Lock()
		_, alreadyLoaded := m.tunnels[cfg.ID]
		migratedLoaded := false
		if !alreadyLoaded {
			m.tunnels[cfg.ID] = NewTunnel(cfg)
		} else if migrateLegacy && m.tunnels[cfg.ID].Config.OwnerID == ipc.LegacyOwnerID {
			m.tunnels[cfg.ID].Config.OwnerID = ownerID
			migratedLoaded = true
		}
		m.mu.Unlock()

		if alreadyLoaded && !migratedLoaded {
			continue
		}
		if !alreadyLoaded {
			log.Printf("loaded tunnel %s (%s)", cfg.Name, cfg.ID)
		}

		// Migrate plaintext or legacy global config to encrypted per-user storage.
		if isPlaintext || migrateLegacy {
			if err := m.persistConfig(cfg); err != nil {
				log.Printf("warn: migrate config %s to encrypted: %v", cfg.ID, err)
			} else {
				log.Printf("migrated tunnel %s to encrypted storage", cfg.ID)
				if migrateLegacy {
					_ = os.Remove(path)
				}
			}
		}
	}
	return nil
}

func (m *TunnelManager) encryptionKeySet(ownerID string) bool {
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	return m.encKeys[ownerID] != nil
}
