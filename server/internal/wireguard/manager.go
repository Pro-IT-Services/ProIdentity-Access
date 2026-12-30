package wireguard

import (
	"encoding/base64"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PeerEntry is a minimal peer descriptor used for full config sync.
type PeerEntry struct {
	PublicKey    string
	AssignedIP   string // without prefix, e.g. "10.8.0.2"
	PresharedKey string // base64; per session, never stored
}

// wgClient is the part of wgctrl the manager uses (faked in tests).
type wgClient interface {
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
	Close() error
}

// Manager wraps wgctrl to add/remove peers on the server WireGuard interface.
type Manager struct {
	iface  string
	client wgClient
	syncMu sync.Mutex // one SyncAllPeers at a time: it reads the interface, then changes it
}

func NewManager(iface string) (*Manager, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgctrl: %w", err)
	}
	return &Manager{iface: iface, client: c}, nil
}

func (m *Manager) Close() error {
	return m.client.Close()
}

// ServerPublicKey returns the server's WireGuard public key in base64.
func (m *Manager) ServerPublicKey() (string, error) {
	dev, err := m.client.Device(m.iface)
	if err != nil {
		return "", fmt.Errorf("get device %s: %w", m.iface, err)
	}
	return dev.PublicKey.String(), nil
}

// GenerateKeypair creates a fresh WireGuard private/public key pair.
// Returns (privateKeyBase64, publicKeyBase64).
func GenerateKeypair() (string, string, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", fmt.Errorf("generate key: %w", err)
	}
	return priv.String(), priv.PublicKey().String(), nil
}

// GeneratePresharedKey returns a fresh random WireGuard preshared key
// (base64). One per session: it adds a symmetric layer on top of the
// Curve25519 handshake, and the config it's in is useless once the session
// ends.
func GeneratePresharedKey() (string, error) {
	k, err := wgtypes.GenerateKey()
	if err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return k.String(), nil
}

// AddPeer adds a client peer to the WireGuard interface with the given
// public key, /32 allowed IP and preshared key (empty = none).
func (m *Manager) AddPeer(clientPubKeyB64, assignedIP, presharedKeyB64 string) error {
	pub, err := parseKey(clientPubKeyB64)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	psk, err := optionalKey(presharedKeyB64)
	if err != nil {
		return fmt.Errorf("parse preshared key: %w", err)
	}

	_, ipNet, err := net.ParseCIDR(assignedIP + "/32")
	if err != nil {
		return fmt.Errorf("parse ip %q: %w", assignedIP, err)
	}

	ka := 25 * time.Second
	cfg := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:                   pub,
				PresharedKey:                psk,
				ReplaceAllowedIPs:           true,
				AllowedIPs:                  []net.IPNet{*ipNet},
				PersistentKeepaliveInterval: &ka,
			},
		},
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("configure peer: %w", err)
	}
	return nil
}

// RemovePeer removes a peer by public key from the WireGuard interface.
func (m *Manager) RemovePeer(clientPubKeyB64 string) error {
	pub, err := parseKey(clientPubKeyB64)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	cfg := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey: pub,
				Remove:    true,
			},
		},
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("remove peer: %w", err)
	}
	return nil
}

// SyncAllPeers makes these the only peers of the interface. Call it after any
// add/remove: it brings the interface back to the state of the database, whatever
// has happened to it. Whoever is there as wanted isn't touched, because a peer that
// is set anew loses its running encryption, and its client notices that only after
// about 15 seconds.
func (m *Manager) SyncAllPeers(peers []PeerEntry) error {
	ka := 25 * time.Second
	want := make(map[wgtypes.Key]wgtypes.PeerConfig, len(peers))
	for _, p := range peers {
		pub, err := parseKey(p.PublicKey)
		if err != nil {
			continue
		}
		_, ipNet, err := net.ParseCIDR(p.AssignedIP + "/32")
		if err != nil {
			continue
		}
		psk, err := optionalKey(p.PresharedKey)
		if err != nil {
			continue
		}
		want[pub] = wgtypes.PeerConfig{
			PublicKey:                   pub,
			PresharedKey:                psk,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  []net.IPNet{*ipNet},
			PersistentKeepaliveInterval: &ka,
		}
	}

	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	if len(want) > 0 {
		err := m.changePeers(want)
		if err == nil {
			return nil
		}
		log.Printf("warn: change peers on %s: %v; replacing all of them", m.iface, err)
	}
	// Nobody may stay, or the difference can't be read or set: the whole list at
	// once, so that nobody without a session is left.
	cfg := wgtypes.Config{
		ReplacePeers: true,
		Peers:        slices.Collect(maps.Values(want)),
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("sync peers on %s: %w", m.iface, err)
	}
	return nil
}

// changePeers removes every peer that isn't exactly as wanted, then adds those that
// are missing. A peer that differs is removed too: changed in place, it would keep
// the encryption it made with its earlier preshared key. These are two calls,
// because wgctrl drops the preshared key of a peer that is removed and added in one
// call with more than 32 peers.
func (m *Manager) changePeers(want map[wgtypes.Key]wgtypes.PeerConfig) error {
	dev, err := m.client.Device(m.iface)
	if err != nil {
		return err
	}
	missing := maps.Clone(want)
	var gone []wgtypes.PeerConfig
	for _, p := range dev.Peers {
		if w, ok := want[p.PublicKey]; ok && isAsWanted(p, w) {
			delete(missing, p.PublicKey)
		} else {
			gone = append(gone, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	for _, peers := range [][]wgtypes.PeerConfig{gone, slices.Collect(maps.Values(missing))} {
		if len(peers) == 0 {
			continue
		}
		if err := m.client.ConfigureDevice(m.iface, wgtypes.Config{Peers: peers}); err != nil {
			return err
		}
	}
	return nil
}

func isAsWanted(p wgtypes.Peer, w wgtypes.PeerConfig) bool {
	var psk wgtypes.Key // zero: none
	if w.PresharedKey != nil {
		psk = *w.PresharedKey
	}
	return p.PresharedKey == psk && p.PersistentKeepaliveInterval == *w.PersistentKeepaliveInterval &&
		len(p.AllowedIPs) == 1 && p.AllowedIPs[0].String() == w.AllowedIPs[0].String()
}

// PeerHandshakeAge returns how long ago the peer last completed a handshake.
// Returns (0, nil) if the peer has never completed a handshake.
// Returns an error if the peer is not found on the interface.
func (m *Manager) PeerHandshakeAge(pubKeyB64 string) (time.Duration, error) {
	pub, err := parseKey(pubKeyB64)
	if err != nil {
		return 0, err
	}
	dev, err := m.client.Device(m.iface)
	if err != nil {
		return 0, fmt.Errorf("get device: %w", err)
	}
	for _, p := range dev.Peers {
		if p.PublicKey == pub {
			if p.LastHandshakeTime.IsZero() {
				return 0, nil
			}
			return time.Since(p.LastHandshakeTime), nil
		}
	}
	return 0, fmt.Errorf("peer not found on %s", m.iface)
}

// ConfigureInterface sets the private key and listen port on the interface using wgctrl.
// Call this after SetupInterface.
func (m *Manager) ConfigureInterface(privateKeyB64 string, listenPort int) error {
	priv, err := parseKey(privateKeyB64)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	cfg := wgtypes.Config{
		PrivateKey: &priv,
		ListenPort: &listenPort,
	}
	if err := m.client.ConfigureDevice(m.iface, cfg); err != nil {
		return fmt.Errorf("configure interface: %w", err)
	}
	return nil
}

// optionalKey parses a base64 key; "" means none (nil).
func optionalKey(b64 string) (*wgtypes.Key, error) {
	if b64 == "" {
		return nil, nil
	}
	k, err := parseKey(b64)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func parseKey(b64 string) (wgtypes.Key, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("base64 decode: %w", err)
	}
	return wgtypes.NewKey(raw)
}
