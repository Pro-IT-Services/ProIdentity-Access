//go:build dbtest

package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/db"
	"proidentity/internal/firewall"
	"proidentity/internal/ippool"
	"proidentity/internal/model"
	"proidentity/internal/wireguard"
)

// emptyDB drops everything in the test database.
func emptyDB(t *testing.T) *sqlx.DB {
	t.Helper()
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	drop := "SET FOREIGN_KEY_CHECKS=0;"
	for _, table := range tables {
		drop += "DROP TABLE `" + table + "`;"
	}
	d.MustExec(drop + "SET FOREIGN_KEY_CHECKS=1")
	return d
}

// fakePeers is a WireGuard interface: an address belongs to the peer that
// claimed it last.
type fakePeers struct {
	mu    sync.Mutex
	owner map[string]string // address -> public key

	onSync func() // called once, before the next full sync takes effect
}

func (f *fakePeers) AddPeer(key, ip, _ string) error {
	_ = f.RemovePeer(key)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owner[ip] = key
	return nil
}

func (f *fakePeers) RemovePeer(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ip, k := range f.owner {
		if k == key {
			delete(f.owner, ip)
		}
	}
	return nil
}

func (f *fakePeers) SyncAllPeers(peers []wireguard.PeerEntry) error {
	if f.onSync != nil {
		call := f.onSync
		f.onSync = nil
		call()
	}
	time.Sleep(time.Millisecond) // as long as the real one, so slow calls overlap
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owner = map[string]string{}
	for _, p := range peers {
		f.owner[p.AssignedIP] = p.PublicKey
	}
	return nil
}

func (f *fakePeers) PeerHandshakeAge(string) (time.Duration, error) { return time.Second, nil }

// fakeRules keeps the rules of each client address.
type fakeRules struct {
	mu    sync.Mutex
	rules map[string][]firewall.Rule
}

func (f *fakeRules) SyncClientRules(_, ip string, rules []firewall.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules[ip] = rules
	return nil
}

func (f *fakeRules) RemoveClient(_, ip string) error {
	time.Sleep(time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rules, ip)
	return nil
}

type vpnSetup struct {
	*Manager
	t      *testing.T
	server string
	peers  *fakePeers
	rules  *fakeRules
}

// newVPN is a session manager with one running server that has 13 addresses.
func newVPN(t *testing.T) *vpnSetup {
	t.Helper()
	d := emptyDB(t)
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	srv := model.WGServer{ID: uuid.New().String(), Name: "main", Endpoint: "192.0.2.1", Port: 51820, InterfaceName: "wg0", PublicKey: "pub", Subnet: "10.77.0.0/28"}
	d.MustExec(`INSERT INTO wg_servers (id, name, endpoint, port, interface_name, private_key, public_key, subnet)
		VALUES (?, ?, ?, ?, ?, '', ?, ?)`, srv.ID, srv.Name, srv.Endpoint, srv.Port, srv.InterfaceName, srv.PublicKey, srv.Subnet)
	if err := ippool.InitServer(d, srv.ID, srv.Subnet); err != nil {
		t.Fatal(err)
	}
	v := &vpnSetup{t: t, server: srv.ID, peers: &fakePeers{owner: map[string]string{}}, rules: &fakeRules{rules: map[string][]firewall.Rule{}}}
	v.Manager = NewManager(d, nil, nil, func(string) string { return "" })
	v.fw = v.rules
	v.Manager.server = func(id string) (*model.WGServer, peerControl, error) {
		if id != srv.ID {
			return nil, nil, fmt.Errorf("server %s not running", id)
		}
		return &srv, v.peers, nil
	}
	return v
}

// user adds a person who may reach one resource of their own on the server.
func (v *vpnSetup) user(name, resourceIP string) string {
	v.t.Helper()
	user, bundle, res := uuid.New().String(), uuid.New().String(), uuid.New().String()
	v.db.MustExec("INSERT INTO users (id, username, email, password_hash, is_active) VALUES (?, ?, ?, 'x', 1)", user, name, name+"@example.test")
	v.db.MustExec("INSERT INTO resources (id, name, ip_address, type) VALUES (?, ?, ?, 'host')", res, name, resourceIP)
	v.db.MustExec("INSERT INTO resource_groups (id, name) VALUES (?, ?)", bundle, name)
	v.db.MustExec("INSERT INTO resource_group_members (resource_group_id, resource_id) VALUES (?, ?)", bundle, res)
	v.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", user, v.server)
	v.db.MustExec("INSERT INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)", v.server, bundle)
	v.db.MustExec("INSERT INTO user_bundle_access (user_id, server_id, bundle_id) VALUES (?, ?, ?)", user, v.server, bundle)
	return user
}

func (v *vpnSetup) connect(user, key, device string) *model.Session {
	v.t.Helper()
	sess, _, _, err := v.CreateSession(user, v.server, key, SessionMetadata{DeviceID: device})
	if err != nil {
		v.t.Fatalf("connect: %v", err)
	}
	return sess
}

func (v *vpnSetup) count(query string, args ...any) int {
	v.t.Helper()
	var n int
	if err := v.db.Get(&n, query, args...); err != nil {
		v.t.Fatal(err)
	}
	return n
}

func (v *vpnSetup) ended(sessionID string) int {
	return v.count("SELECT COUNT(*) FROM vpn_connection_events WHERE event_type='disconnected' AND session_id=?", sessionID)
}

// check compares every live session with the pool, the peers and the rules,
// which must hold nothing else.
func (v *vpnSetup) check(resourceOf map[string]string) {
	v.t.Helper()
	live, err := v.ListSessions()
	if err != nil {
		v.t.Fatal(err)
	}
	for _, s := range live {
		if n := v.count("SELECT COUNT(*) FROM ip_pool WHERE ip=? AND in_use=1 AND session_id=?", s.AssignedIP, s.ID); n != 1 {
			v.t.Errorf("%s is in use by a session, but not taken for it", s.AssignedIP)
		}
		if got := v.peers.owner[s.AssignedIP]; got != s.ClientPublicKey {
			v.t.Errorf("%s goes to peer %q, want %q", s.AssignedIP, got, s.ClientPublicKey)
		}
		rules := v.rules.rules[s.AssignedIP]
		if len(rules) != 1 || rules[0].CIDR != resourceOf[s.UserID]+"/32" {
			v.t.Errorf("%s has rules %v, want only %s", s.AssignedIP, rules, resourceOf[s.UserID])
		}
	}
	if n := v.count("SELECT COUNT(*) FROM ip_pool WHERE in_use=1"); n != len(live) {
		v.t.Errorf("%d addresses taken for %d sessions", n, len(live))
	}
	if len(v.peers.owner) != len(live) || len(v.rules.rules) != len(live) {
		v.t.Errorf("%d peers and rules for %d addresses, for %d sessions", len(v.peers.owner), len(v.rules.rules), len(live))
	}
}

// Ending one session several times at the same moment must free its address
// once. A second time it already belongs to someone else, who then shared it,
// and its rules, with the next person.
func TestSessionEndedManyTimesAtOnceFreesItsAddressOnce(t *testing.T) {
	v := newVPN(t)
	resourceOf := map[string]string{}
	var users []string
	for i := 0; i < 4; i++ {
		ip := fmt.Sprintf("10.20.0.%d", i+1)
		id := v.user(fmt.Sprintf("user%d", i), ip)
		users = append(users, id)
		resourceOf[id] = ip
	}
	laptop := uuid.New().String()
	for round := 0; round < 25 && !t.Failed(); round++ {
		old := v.connect(users[0], "laptop", laptop)
		others := make([]*model.Session, 3)
		var again *model.Session

		start := make(chan struct{})
		var wg sync.WaitGroup
		run := func(f func()) {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; f() }()
		}
		for i := 0; i < 3; i++ {
			// The person, the watchdog and an admin, each with the row in hand.
			run(func() {
				s := *old
				if err := v.deleteSession(&s, "requested", true); err != nil {
					t.Errorf("end session: %v", err)
				}
			})
			run(func() {
				time.Sleep(time.Duration(i) * time.Millisecond)
				s, _, _, err := v.CreateSession(users[i+1], v.server, fmt.Sprintf("key%d", i+1), SessionMetadata{})
				if err != nil {
					t.Errorf("connect: %v", err)
				}
				others[i] = s
			})
		}
		// The same device connects again, with the same key.
		run(func() {
			s, _, _, err := v.CreateSession(users[0], v.server, "laptop", SessionMetadata{DeviceID: laptop})
			if err != nil {
				t.Errorf("connect again: %v", err)
			}
			again = s
		})
		close(start)
		wg.Wait()

		v.check(resourceOf)
		if n := v.ended(old.ID); n != 1 {
			t.Errorf("%d disconnected events, want 1", n)
		}
		for _, s := range append(others, again) {
			if s == nil {
				continue
			}
			if err := v.Terminate(s.ID); err != nil {
				t.Errorf("end session: %v", err)
			}
		}
		v.check(resourceOf)
	}
}

// A slow sync of the peers must not bring back one that has gone meanwhile.
func TestSlowPeerSyncDoesntReviveAPeer(t *testing.T) {
	v := newVPN(t)
	alice, bob := v.user("alice", "10.20.0.1"), v.user("bob", "10.20.0.2")
	v.connect(alice, "alice", "")
	second := v.connect(bob, "bob", "")
	done := make(chan error, 1)
	v.peers.onSync = func() {
		go func() { done <- v.Terminate(second.ID) }()
		time.Sleep(300 * time.Millisecond) // time to finish, if nothing holds it back
	}
	v.syncServerPeers(v.server)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	v.check(map[string]string{alice: "10.20.0.1"})
}

// The person's rights are applied to the address of a session read earlier. If
// it has ended since, the address may have a new owner.
func TestRulesOfAnEndedSessionDontLandOnTheNextOwner(t *testing.T) {
	v := newVPN(t)
	alice, bob := v.user("alice", "10.20.0.1"), v.user("bob", "10.20.0.2")
	first := v.connect(alice, "alice", "")

	var second *model.Session
	lookup := v.Manager.server
	v.Manager.server = func(id string) (*model.WGServer, peerControl, error) {
		v.Manager.server = lookup // once: between reading the session and applying its rules
		if err := v.Terminate(first.ID); err != nil {
			t.Error(err)
		}
		second = v.connect(bob, "bob", "")
		return lookup(id)
	}
	v.ResyncAll()
	if second == nil || second.AssignedIP != first.AssignedIP {
		t.Fatalf("bob got %v, the test needs alice's address %s", second, first.AssignedIP)
	}
	v.check(map[string]string{bob: "10.20.0.2"})
}

// A session ended while it is still being set up must leave nothing behind.
func TestSessionEndedWhileConnecting(t *testing.T) {
	v := newVPN(t)
	alice := v.user("alice", "10.20.0.1")
	lookup, calls := v.Manager.server, 0
	v.Manager.server = func(id string) (*model.WGServer, peerControl, error) {
		if calls++; calls == 2 { // the peer sync, after the session is stored
			if err := v.TerminateUserSessions(alice); err != nil {
				t.Error(err)
			}
		}
		return lookup(id)
	}
	if _, _, _, err := v.CreateSession(alice, v.server, "alice", SessionMetadata{}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("got %v, want %v", err, ErrSessionNotFound)
	}
	v.check(nil)
}

// Two sessions with one address can't be stored, and an address that is
// wrongly marked as free doesn't stop everyone from connecting.
func TestAddressMarkedFreeWhileInUse(t *testing.T) {
	v := newVPN(t)
	alice, bob := v.user("alice", "10.20.0.1"), v.user("bob", "10.20.0.2")
	first := v.connect(alice, "alice", "")
	v.db.MustExec("UPDATE ip_pool SET in_use=0, session_id=NULL")
	if s, _, _, err := v.CreateSession(bob, v.server, "bob", SessionMetadata{}); err == nil {
		t.Fatalf("bob got %s, which alice has (%s)", s.AssignedIP, first.AssignedIP)
	}
	if s := v.connect(bob, "bob", ""); s.AssignedIP == first.AssignedIP {
		t.Fatalf("bob got alice's address %s", s.AssignedIP)
	}
}

func TestStartFreesEveryAddress(t *testing.T) {
	v := newVPN(t)
	alice, bob := v.user("alice", "10.20.0.1"), v.user("bob", "10.20.0.2")
	left := v.connect(alice, "alice", "")
	cut := v.connect(bob, "bob", "")
	// Stopped after removing the row, before freeing the address.
	v.db.MustExec("DELETE FROM sessions WHERE id=?", cut.ID)

	v.ClearPrevious()
	if n := v.count("SELECT COUNT(*) FROM ip_pool WHERE in_use=1 OR session_id IS NOT NULL"); n != 0 {
		t.Fatalf("%d addresses still taken", n)
	}
	if n := v.ended(left.ID); n != 1 {
		t.Fatalf("%d disconnected events for the session left behind, want 1", n)
	}
}

// Two keepalives in one second: the second changes nothing in the database,
// which is not the same as the session being gone.
func TestKeepaliveTwiceInOneSecond(t *testing.T) {
	v := newVPN(t)
	sess := v.connect(v.user("alice", "10.20.0.1"), "alice", "")
	for i := 0; i < 5; i++ {
		if err := v.Keepalive(sess.ID); err != nil {
			t.Fatalf("keepalive %d: %v", i, err)
		}
	}
	if err := v.Terminate(sess.ID); err != nil {
		t.Fatal(err)
	}
	if err := v.Keepalive(sess.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("keepalive of an ended session: %v", err)
	}
}

func TestSessionTimeoutSetting(t *testing.T) {
	for value, want := range map[string]int{"": 90, "x": 90, "0": 90, "-5": 90, "300": 300} {
		m := NewManager(nil, nil, nil, func(string) string { return value })
		if got := m.SessionTimeout(); got != want {
			t.Errorf("setting %q: %d seconds, want %d", value, got, want)
		}
	}
}

// Sessions that share an address, from an older version, must not stop the
// server from starting after the update.
func TestMigrationWithSharedAddresses(t *testing.T) {
	d := emptyDB(t)
	all := os.Getenv("PROIDENTITY_TEST_MIGRATIONS")
	files, err := filepath.Glob(filepath.Join(all, "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	before := t.TempDir()
	for _, f := range files {
		if name := filepath.Base(f); name < "026" {
			sql, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(before, name), sql, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.MigrateDir(d, before); err != nil {
		t.Fatal(err)
	}
	// As after a database upgrade between two updates: another collation.
	d.MustExec("ALTER TABLE sessions MODIFY server_id CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_swedish_ci NULL")
	user, server := uuid.New().String(), uuid.New().String()
	d.MustExec("INSERT INTO users (id, username, email, password_hash, is_active) VALUES (?, 'alice', 'alice@example.test', 'x', 1)", user)
	d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet) VALUES (?, 'main', '192.0.2.1', 'wg0', '', 'pub', '10.77.0.0/28')", server)
	add := func() error {
		_, err := d.Exec("INSERT INTO sessions (id, user_id, server_id, client_public_key, assigned_ip) VALUES (?, ?, ?, 'k', '10.77.0.2')",
			uuid.New().String(), user, server)
		return err
	}
	for i := 0; i < 2; i++ {
		if err := add(); err != nil {
			t.Fatal(err)
		}
	}

	if err := db.MigrateDir(d, all); err != nil {
		t.Fatal(err)
	}
	var left, events int
	_ = d.Get(&left, "SELECT COUNT(*) FROM sessions")
	_ = d.Get(&events, "SELECT COUNT(DISTINCT session_id) FROM vpn_connection_events WHERE event_type='disconnected' AND username='alice' AND server_name='main'")
	if left != 0 || events != 2 {
		t.Fatalf("%d sessions left, %d in the history, want 0 and 2", left, events)
	}
	if err := add(); err != nil {
		t.Fatal(err)
	}
	if err := add(); err == nil {
		t.Fatal("stored two sessions with one address")
	}
}
