package session

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/firewall"
	"proidentity/internal/model"
	portutil "proidentity/internal/ports"
	"proidentity/internal/wireguard"
)

// Manager handles the full session lifecycle: create, keepalive, teardown.
type Manager struct {
	db       *sqlx.DB
	registry *wireguard.Registry
	fw       *firewall.Manager
	settings func(key string) string // live settings lookup

	// Per-session WireGuard preshared keys, by session ID. Kept only in
	// memory: a session's config works for that session alone, and nothing
	// on disk (database, backups) can bring a tunnel back.
	pskMu sync.Mutex
	psks  map[string]string

	// fwMu serialises "read the user's grants, then apply them" so a session
	// being created can't install rules from grants a concurrent revocation
	// has already removed (the revocation's resync runs after it).
	fwMu sync.Mutex
}

type SessionMetadata struct {
	SourceIP   string
	DeviceID   string
	DeviceName string
	UserAgent  string
}

func NewManager(db *sqlx.DB, registry *wireguard.Registry, fw *firewall.Manager, settings func(string) string) *Manager {
	return &Manager{db: db, registry: registry, fw: fw, settings: settings, psks: map[string]string{}}
}

// CreateSession allocates an IP on the given server, adds a WG peer, installs firewall rules,
// and returns the full WireGuard client config string.
func (m *Manager) CreateSession(userID, serverID, clientPubKey string, meta SessionMetadata) (*model.Session, string, []EndpointCandidate, error) {
	inst, err := m.registry.Get(serverID)
	if err != nil {
		return nil, "", nil, fmt.Errorf("server not available: %w", err)
	}

	sessionID := uuid.New().String()

	psk, err := wireguard.GeneratePresharedKey()
	if err != nil {
		return nil, "", nil, err
	}
	m.setPSK(sessionID, psk)

	// Allocate IP from the server's pool
	assignedIP, err := AllocateIP(m.db, serverID, sessionID)
	if err != nil {
		m.dropPSK(sessionID)
		return nil, "", nil, fmt.Errorf("allocate ip: %w", err)
	}

	// Insert session record
	sess := &model.Session{
		ID:              sessionID,
		UserID:          userID,
		ServerID:        &serverID,
		ClientPublicKey: clientPubKey,
		AssignedIP:      assignedIP,
		SourceIP:        optionalString(meta.SourceIP),
		DeviceID:        optionalString(meta.DeviceID),
		DeviceName:      optionalString(meta.DeviceName),
		UserAgent:       optionalString(meta.UserAgent),
		CreatedAt:       time.Now(),
		LastKeepalive:   time.Now(),
	}
	_, err = m.db.Exec(`
		INSERT INTO sessions (
			id, user_id, server_id, client_public_key, assigned_ip,
			source_ip, device_id, device_name, user_agent,
			created_at, last_keepalive
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
		sess.ID, sess.UserID, sess.ServerID, sess.ClientPublicKey, sess.AssignedIP,
		sess.SourceIP, sess.DeviceID, sess.DeviceName, sess.UserAgent,
	)
	if err != nil {
		m.dropPSK(sessionID)
		_ = ReleaseIP(m.db, serverID, assignedIP)
		return nil, "", nil, fmt.Errorf("insert session: %w", err)
	}

	// Add WireGuard peer then do a full config sync
	if err := inst.Manager.AddPeer(clientPubKey, assignedIP, psk); err != nil {
		_ = m.deleteSession(sess, "", false)
		return nil, "", nil, fmt.Errorf("wg add peer: %w", err)
	}
	m.syncServerPeers(serverID)

	resources, err := m.applyRules(inst.Server.InterfaceName, assignedIP, serverID, userID)
	if err != nil {
		_ = m.deleteSession(sess, "", false)
		return nil, "", nil, err
	}

	// Build WireGuard config from server info
	srv := inst.Server
	serverPubKey := srv.PublicKey
	endpoints, err := m.resolvedEndpoints(srv)
	if err != nil {
		_ = m.deleteSession(sess, "", false)
		return nil, "", nil, err
	}
	endpoint := endpoints[0].Endpoint

	dns := ""
	if srv.DNS != nil && *srv.DNS != "" {
		dns = *srv.DNS
	}

	allowedIPs := buildAllowedIPs(resources, assignedIP, srv.Subnet)

	dnsLine := ""
	if dns != "" {
		dnsLine = "DNS = " + dns + "\n"
	}

	cfg := fmt.Sprintf(`[Interface]
Address = %s/32
%s
[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = 25
`, assignedIP, dnsLine, serverPubKey, psk, endpoint, allowedIPs)

	m.recordConnectionEvent("connected", "", sess)

	return sess, cfg, endpoints, nil
}

// Keepalive updates the last_keepalive timestamp for a session.
func (m *Manager) Keepalive(sessionID string) error {
	res, err := m.db.Exec("UPDATE sessions SET last_keepalive=NOW() WHERE id=?", sessionID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("session not found")
	}
	return nil
}

// Terminate explicitly tears down a session.
func (m *Manager) Terminate(sessionID string) error {
	var sess model.Session
	if err := m.db.Get(&sess, "SELECT * FROM sessions WHERE id=?", sessionID); err != nil {
		return fmt.Errorf("session not found: %w", err)
	}
	return m.deleteSession(&sess, "requested", true)
}

// TerminateUserSessions tears down all sessions for a user.
func (m *Manager) TerminateUserSessions(userID string) error {
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions WHERE user_id=?", userID); err != nil {
		return err
	}
	for _, s := range sessions {
		s := s
		if err := m.deleteSession(&s, "user_terminated", true); err != nil {
			log.Printf("warn: terminate session %s: %v", s.ID, err)
		}
	}
	return nil
}

// TerminateUserServerSessions ends a user's sessions on one server (their
// access to it was removed).
func (m *Manager) TerminateUserServerSessions(userID, serverID string) error {
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions WHERE user_id=? AND server_id=?", userID, serverID); err != nil {
		return err
	}
	for _, s := range sessions {
		s := s
		if err := m.deleteSession(&s, "access_removed", true); err != nil {
			log.Printf("warn: terminate session %s: %v", s.ID, err)
		}
	}
	return nil
}

func (m *Manager) setPSK(sessionID, psk string) {
	m.pskMu.Lock()
	m.psks[sessionID] = psk
	m.pskMu.Unlock()
}

func (m *Manager) getPSK(sessionID string) (string, bool) {
	m.pskMu.Lock()
	defer m.pskMu.Unlock()
	psk, ok := m.psks[sessionID]
	return psk, ok
}

func (m *Manager) dropPSK(sessionID string) {
	m.pskMu.Lock()
	delete(m.psks, sessionID)
	m.pskMu.Unlock()
}

// TerminateAll tears down every active session. Called on daemon shutdown.
func (m *Manager) TerminateAll() {
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions"); err != nil {
		log.Printf("warn: terminate all: %v", err)
		return
	}
	for _, s := range sessions {
		s := s
		if err := m.deleteSession(&s, "shutdown", true); err != nil {
			log.Printf("warn: terminate session %s: %v", s.ID, err)
		}
	}
}

// StartWatchdog runs background goroutines for session expiry and dead-peer cleanup.
func (m *Manager) StartWatchdog() {
	// Expire sessions that stopped sending keepalives
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			m.expireStale()
		}
	}()

	// Remove iptables rules and terminate sessions whose WireGuard tunnel is dead
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			m.cleanDeadPeers()
		}
	}()
}

func (m *Manager) expireStale() {
	timeoutSec, _ := strconv.Atoi(m.settings("session_timeout"))
	if timeoutSec <= 0 {
		timeoutSec = 90
	}

	var stale []model.Session
	err := m.db.Select(&stale, `
		SELECT * FROM sessions
		WHERE last_keepalive < DATE_SUB(NOW(), INTERVAL ? SECOND)`,
		timeoutSec,
	)
	if err != nil || len(stale) == 0 {
		return
	}

	for _, s := range stale {
		s := s
		log.Printf("session %s expired (user %s, ip %s)", s.ID, s.UserID, s.AssignedIP)
		if err := m.deleteSession(&s, "expired", true); err != nil {
			log.Printf("warn: expire session %s: %v", s.ID, err)
		}
	}
}

// cleanDeadPeers checks every active session's WireGuard handshake age.
// Sessions where the tunnel has been silent for more than deadThreshold are torn down.
const deadThreshold = 3 * time.Minute

func (m *Manager) cleanDeadPeers() {
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions"); err != nil {
		return
	}

	for _, s := range sessions {
		s := s
		if s.ServerID == nil {
			continue
		}
		// Skip sessions that are too young — give them time to complete the first handshake
		if time.Since(s.CreatedAt) < deadThreshold {
			continue
		}

		inst, err := m.registry.Get(*s.ServerID)
		if err != nil {
			continue
		}

		age, err := inst.Manager.PeerHandshakeAge(s.ClientPublicKey)
		if err != nil {
			// Peer is not present on the WireGuard interface at all — clean up
			log.Printf("peer %s not on interface, cleaning session %s", s.ClientPublicKey[:8], s.ID)
			if err := m.deleteSession(&s, "peer_missing", true); err != nil {
				log.Printf("warn: cleanup ghost session %s: %v", s.ID, err)
			}
			continue
		}

		// age == 0 means peer exists but has never completed a handshake
		// age > deadThreshold means the tunnel has gone silent
		if age == 0 || age > deadThreshold {
			log.Printf("dead peer %s (handshake age %v), terminating session %s",
				s.ClientPublicKey[:8], age, s.ID)
			if err := m.deleteSession(&s, "dead_peer", true); err != nil {
				log.Printf("warn: terminate dead session %s: %v", s.ID, err)
			}
		}
	}
}

func (m *Manager) deleteSession(sess *model.Session, reason string, emitEvent bool) error {
	serverID := ""
	if sess.ServerID != nil {
		serverID = *sess.ServerID
	}

	// Remove WG peer from the appropriate server
	if serverID != "" {
		if inst, err := m.registry.Get(serverID); err == nil {
			if err := inst.Manager.RemovePeer(sess.ClientPublicKey); err != nil {
				log.Printf("warn: remove peer %s: %v", sess.ClientPublicKey, err)
			}
		}
	}

	// Remove every firewall rule installed for this client address, whatever
	// grant it came from. Recomputing them from the user's current grants
	// would miss rules for grants revoked while the session was live.
	iface := ""
	if serverID != "" {
		if inst, err := m.registry.Get(serverID); err == nil {
			iface = inst.Server.InterfaceName
		}
	}
	m.fwMu.Lock()
	if err := m.fw.RemoveClient(iface, sess.AssignedIP); err != nil {
		log.Printf("warn: remove fw rules %s: %v", sess.AssignedIP, err)
	}
	m.fwMu.Unlock()

	// Release IP back to the server pool
	if sess.ServerID != nil {
		_ = ReleaseIP(m.db, *sess.ServerID, sess.AssignedIP)
	}

	// The session's preshared key is gone for good: its config can't be reused.
	m.dropPSK(sess.ID)

	// Delete DB record
	_, err := m.db.Exec("DELETE FROM sessions WHERE id=?", sess.ID)
	if err != nil {
		return err
	}
	if emitEvent {
		m.recordConnectionEvent("disconnected", reason, sess)
	}

	// Full config sync after removal
	if serverID != "" {
		m.syncServerPeers(serverID)
	}
	return nil
}

// syncServerPeers rebuilds the complete peer list for a server from the DB
// and does an atomic replace on the WireGuard interface.
func (m *Manager) syncServerPeers(serverID string) {
	inst, err := m.registry.Get(serverID)
	if err != nil {
		return
	}
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions WHERE server_id=?", serverID); err != nil {
		log.Printf("warn: sync peers query server %s: %v", serverID, err)
		return
	}
	peers := make([]wireguard.PeerEntry, 0, len(sessions))
	for _, s := range sessions {
		psk, ok := m.getPSK(s.ID)
		if !ok {
			// No key in memory (session from before a restart): no peer; the
			// watchdog removes the session.
			continue
		}
		peers = append(peers, wireguard.PeerEntry{
			PublicKey:    s.ClientPublicKey,
			AssignedIP:   s.AssignedIP,
			PresharedKey: psk,
		})
	}
	if err := inst.Manager.SyncAllPeers(peers); err != nil {
		log.Printf("warn: sync peers server %s: %v", serverID, err)
	}
}

// applyRules installs the firewall rules for one session from the user's
// current grants, replacing whatever that client address had before.
func (m *Manager) applyRules(iface, assignedIP, serverID, userID string) ([]firewall.Rule, error) {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	resources, err := m.userResources(serverID, userID)
	if err != nil {
		return nil, fmt.Errorf("get resources for server %s: %w", serverID, err)
	}
	if err := m.fw.SyncClientRules(iface, assignedIP, resources); err != nil {
		return nil, fmt.Errorf("firewall rules for %s: %w", assignedIP, err)
	}
	return resources, nil
}

// hasServerAccess reports whether the user may still hold a session on the
// server: the account is active, the server is active, and the user is a full
// admin or has direct access to it (the same rule handleCreateSession uses).
func (m *Manager) hasServerAccess(userID, serverID string) (bool, error) {
	var n int
	err := m.db.Get(&n, `
		SELECT COUNT(*)
		FROM users u
		JOIN wg_servers s ON s.id = ? AND s.is_active = 1
		WHERE u.id = ? AND u.is_active = 1
		  AND (u.is_admin = 1 OR EXISTS (
		      SELECT 1 FROM user_server_access usa
		      WHERE usa.user_id = u.id AND usa.server_id = s.id))`,
		serverID, userID)
	return n > 0, err
}

// CheckAccess ends the session if its user has lost access to its server and
// reports whether it is still allowed. Called on keepalive, as a backstop to
// ResyncAll.
func (m *Manager) CheckAccess(sess *model.Session) (bool, error) {
	if sess.ServerID == nil {
		return false, nil
	}
	ok, err := m.hasServerAccess(sess.UserID, *sess.ServerID)
	if err != nil || ok {
		return ok, err
	}
	return false, m.deleteSession(sess, "access_removed", true)
}

// ResyncAll brings every live session in line with current grants: sessions
// whose user lost access to the server are ended, and the rest get exactly
// the firewall rules their grants allow now. Call it after any admin change
// that can narrow access (bundles, resources, server or role assignments).
func (m *Manager) ResyncAll() {
	var sessions []model.Session
	if err := m.db.Select(&sessions, "SELECT * FROM sessions"); err != nil {
		log.Printf("warn: resync sessions: %v", err)
		return
	}
	for _, s := range sessions {
		s := s
		if s.ServerID == nil {
			continue
		}
		ok, err := m.hasServerAccess(s.UserID, *s.ServerID)
		if err != nil {
			log.Printf("warn: resync access check session %s: %v", s.ID, err)
			continue
		}
		if !ok {
			if err := m.deleteSession(&s, "access_removed", true); err != nil {
				log.Printf("warn: resync end session %s: %v", s.ID, err)
			}
			continue
		}
		inst, err := m.registry.Get(*s.ServerID)
		if err != nil {
			continue
		}
		if _, err := m.applyRules(inst.Server.InterfaceName, s.AssignedIP, *s.ServerID, s.UserID); err != nil {
			log.Printf("warn: resync rules session %s: %v", s.ID, err)
		}
	}
}

// resourceRow is a lightweight DB row for building firewall rules.
type resourceRow struct {
	IPAddress string  `db:"ip_address"`
	Type      string  `db:"type"`
	Mask      *int    `db:"mask"`
	Ports     *string `db:"ports"`
}

// userResources returns firewall.Rule entries for resources this user can reach
// on the given server. Path: user_bundle_access -> bundle -> resource, limited
// to bundles still allowed on the server (server_bundle_access), so detaching
// a bundle from a server revokes it even if per-user rows remain.
func (m *Manager) userResources(serverID, userID string) ([]firewall.Rule, error) {
	var rows []resourceRow
	err := m.db.Select(&rows, `
		SELECT DISTINCT r.ip_address, r.type, r.mask, r.ports
		FROM resources r
		JOIN resource_group_members rgm ON rgm.resource_id = r.id
		JOIN user_bundle_access uba ON uba.bundle_id = rgm.resource_group_id
		JOIN server_bundle_access sba ON sba.server_id = uba.server_id AND sba.bundle_id = uba.bundle_id
		WHERE uba.server_id = ? AND uba.user_id = ?`, serverID, userID)
	if err != nil {
		return nil, err
	}
	rules := make([]firewall.Rule, 0, len(rows))
	for _, row := range rows {
		cidr := resourceCIDR(row)
		ports := ""
		if row.Ports != nil {
			ports = strings.TrimSpace(portutil.Normalize(*row.Ports))
		}
		rules = append(rules, firewall.Rule{CIDR: cidr, Ports: ports})
	}
	return rules, nil
}

// resourceCIDR returns the CIDR string for a resource row.
func resourceCIDR(r resourceRow) string {
	if r.Type == "network" && r.Mask != nil {
		return fmt.Sprintf("%s/%d", r.IPAddress, *r.Mask)
	}
	return r.IPAddress + "/32"
}

// Setting exposes a single settings value to callers (e.g. the API layer).
func (m *Manager) Setting(key string) string { return m.settings(key) }

// GetSession returns a single session by ID.
func (m *Manager) GetSession(sessionID string) (*model.Session, error) {
	var sess model.Session
	if err := m.db.Get(&sess, "SELECT * FROM sessions WHERE id=?", sessionID); err != nil {
		return nil, err
	}
	return &sess, nil
}

// ListSessions returns all active sessions.
func (m *Manager) ListSessions() ([]model.Session, error) {
	var sessions []model.Session
	err := m.db.Select(&sessions, "SELECT * FROM sessions ORDER BY created_at DESC")
	return sessions, err
}

func optionalString(v string) *string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return &v
}

func (m *Manager) recordConnectionEvent(eventType, reason string, sess *model.Session) {
	if sess == nil {
		return
	}
	serverID := ""
	if sess.ServerID != nil {
		serverID = *sess.ServerID
	}

	var username, email, serverName sql.NullString
	_ = m.db.QueryRow(`
		SELECT u.username, u.email, ws.name
		FROM users u
		LEFT JOIN wg_servers ws ON ws.id = ?
		WHERE u.id = ?`,
		serverID, sess.UserID,
	).Scan(&username, &email, &serverName)

	if _, err := m.db.Exec(`
		INSERT INTO vpn_connection_events (
			id, event_type, reason, user_id, username, email,
			session_id, server_id, server_name, assigned_ip,
			source_ip, device_id, device_name, user_agent
		)
		VALUES (UUID(), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		eventType, optionalString(reason), sess.UserID, nullStringPtr(username), nullStringPtr(email),
		sess.ID, optionalString(serverID), nullStringPtr(serverName), sess.AssignedIP,
		sess.SourceIP, sess.DeviceID, sess.DeviceName, sess.UserAgent,
	); err != nil {
		log.Printf("warn: record vpn %s event session %s: %v", eventType, sess.ID, err)
	}
}

func nullStringPtr(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

// buildAllowedIPs returns a comma-separated list of CIDRs the client should route through VPN.
// vpnSubnet is the server's WireGuard subnet (e.g. "10.99.1.0/24") — always included so the
// client can reach the gateway and other peers, otherwise the gateway IP falls through to the
// default route on the client OS and pings get answered by the home router instead of the VPN.
func buildAllowedIPs(rules []firewall.Rule, assignedIP, vpnSubnet string) string {
	if len(rules) == 0 {
		return vpnSubnet
	}
	result := vpnSubnet
	seen := map[string]bool{vpnSubnet: true}
	for _, r := range rules {
		if !seen[r.CIDR] {
			result += ", " + r.CIDR
			seen[r.CIDR] = true
		}
	}
	return result
}
