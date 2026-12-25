//go:build dbtest

package api

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"proidentity/internal/auth"
	"proidentity/internal/devcrypto"
	"proidentity/internal/model"
)

// vpnServer adds a server the person may connect to.
func (h *harness) vpnServer(userID string) string {
	h.t.Helper()
	id := uuid.New().String()
	h.db.MustExec(`INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet)
		VALUES (?, 'main', '192.0.2.1', 'wg0', '', 'pub', '10.77.0.0/24')`, id)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", userID, id)
	return id
}

// A6: the apps remove the VPN on a 404, so it must mean that the session is
// gone, and nothing else.
func TestKeepaliveSaysEndedOnlyWhenItIs(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.user("alice", false, "pw"), h.user("bob", false, "pw")
	server, sess := h.vpnServer(alice), uuid.New().String()
	h.db.MustExec("INSERT INTO sessions (id, user_id, server_id, client_public_key, assigned_ip) VALUES (?, ?, ?, 'key', '10.77.0.2')", sess, alice, server)
	path := "/api/v1/sessions/" + sess + "/keepalive"

	for i := 0; i < 4; i++ { // several in one second
		h.expect(200, "POST", path, alice, nil)
	}
	h.expect(404, "POST", path, bob, nil)
	h.expect(404, "POST", "/api/v1/sessions/"+uuid.New().String()+"/keepalive", alice, nil)

	// A database that doesn't answer: while reading the session, and while
	// checking the person's access.
	for _, table := range []string{"sessions", "user_server_access"} {
		h.db.MustExec("RENAME TABLE " + table + " TO away")
		h.expect(503, "POST", path, alice, nil)
		h.db.MustExec("RENAME TABLE away TO " + table)
	}
	h.expect(200, "POST", path, alice, nil)

	h.db.MustExec("DELETE FROM sessions WHERE id=?", sess)
	h.expect(404, "POST", path, alice, nil)
}

func TestSessionReplyTellsTheTimeout(t *testing.T) {
	h := newHarness(t)
	h.db.MustExec("INSERT INTO settings (`key`, `value`) VALUES ('session_timeout', '240') ON DUPLICATE KEY UPDATE `value`='240'")
	server := uuid.New().String()
	out, err := json.Marshal(h.srv.sessionReply(&model.Session{ID: "s", ServerID: &server, AssignedIP: "10.77.0.2"}, "[Interface]", nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"session_timeout":240`, `"session_id":"s"`, `"wg_config":"[Interface]"`, `"assigned_ip":"10.77.0.2"`, `"vpn_name":`, `"endpoints":`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("reply %s has no %s", out, want)
		}
	}
}

// C9: codes sent at the same moment can't get past the limit, and a right code
// costs none of the attempts.
func TestParallelCodeGuessesAreLimited(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	u := h.pushUser("guessed", false, "pw")
	h.db.MustExec("UPDATE users SET totp_method='proidentity' WHERE id=?", u)
	cloud.linked = map[string]string{"guessed@example.test": "424242"}
	server, tok := h.vpnServer(u), h.issue(u, auth.TokenBinding{Version: h.tokenVersion(u)})
	try := func(code string) int {
		status, _ := h.send("POST", "/api/v1/sessions", tok, nil,
			`{"server_id":"`+server+`","client_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","totp_code":"`+code+`"}`)
		return status
	}

	// Four wrong ones leave one, and the right code still works with it. (The
	// connection itself then fails: no VPN server runs in this test.)
	for i := 0; i < loginLockThreshold-1; i++ {
		if got := try("000000"); got != 401 {
			t.Fatalf("wrong code %d = %d, want 401", i, got)
		}
	}
	for i := 0; i < 2; i++ {
		if got := try("424242"); got != 500 {
			t.Fatalf("right code = %d, want 500 from the missing VPN server", got)
		}
	}
	clearLoginFailures(secondFactorKey(u))

	// ProIdentity answers only once all guesses are on their way.
	cloud.mu.Lock()
	const guesses = 20
	results := make(chan int, guesses)
	var wg sync.WaitGroup
	for i := 0; i < guesses; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- try("000000") }()
	}
	time.Sleep(700 * time.Millisecond)
	cloud.mu.Unlock()
	wg.Wait()
	close(results)
	checked := 0
	for got := range results {
		switch got {
		case 401:
			checked++
		case 429:
		default:
			t.Errorf("guess = %d", got)
		}
	}
	if checked != loginLockThreshold {
		t.Errorf("%d guesses were checked, want %d", checked, loginLockThreshold)
	}
}

// N14: requests that only name a device don't keep it from being cleaned up.
func TestOnlyDevicesInUseAreMarkedAsSeen(t *testing.T) {
	h := newHarness(t)
	serverPriv, serverPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, clientPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	add := func(owner any) string {
		id := uuid.New().String()
		h.db.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, is_active, last_seen)
			VALUES (?, 'phone', ?, ?, ?, ?, 1, '2020-01-01')`, id, clientPub, h.sealDevice(id, serverPriv), serverPub, owner)
		return id
	}
	seen := func(id string) bool {
		var n int
		if err := h.db.Get(&n, "SELECT COUNT(*) FROM installations WHERE id=? AND last_seen > '2020-01-02'", id); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	unclaimed, claimed := add(nil), add(h.user("owner", false, "pw"))
	for _, id := range []string{unclaimed, claimed} {
		if code, resp := h.send("GET", "/api/v1/info", "", map[string]string{"X-Device-ID": id}, ""); code != 200 {
			t.Fatalf("info = %d %s", code, resp)
		}
	}
	// It is written in the background.
	for i := 0; i < 50 && !seen(claimed); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !seen(claimed) {
		t.Error("a device in use isn't marked as seen")
	}
	time.Sleep(100 * time.Millisecond)
	if seen(unclaimed) {
		t.Error("a device nobody signed in on is kept alive")
	}
}
