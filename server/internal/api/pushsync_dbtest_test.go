//go:build dbtest

package api

import (
	"sync"
	"net/http"
	"io"
	"fmt"
	"bytes"
	"strings"
	"testing"
	"time"

	"proidentity/internal/auth"
)

func (h *harness) syncStatus(userID string) string {
	h.t.Helper()
	var s *string
	if err := h.db.Get(&s, "SELECT push_auth_sync_status FROM users WHERE id=?", userID); err != nil {
		h.t.Fatal(err)
	}
	if s == nil {
		return ""
	}
	return *s
}

// waitSync waits for the background sync to finish.
func waitSync(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		pushSyncMu.Lock()
		done := !pushSyncRunning && len(pushSyncQueued) == 0
		pushSyncMu.Unlock()
		if done {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sync did not finish")
}

func pushSyncSetup(t *testing.T) (*harness, *fakeCloud, string) {
	t.Helper()
	orig := pushSyncPace
	pushSyncPace = 0
	t.Cleanup(func() { pushSyncPace = orig })
	h := newHarness(t)
	cloud := newFakeCloud(t)
	cloud.members = map[string]bool{}
	cloud.autocreate = true
	admin := h.user("syncadmin", true, "admin-password")
	return h, cloud, admin
}

func turnPushOn(h *harness, admin string) {
	h.t.Helper()
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{
		"push_auth_enabled": "true", "push_auth_api_key": "pi_live_sync", "admin_password": "admin-password"})
	waitSync(h.t)
}

// Turning push on creates the accounts that are missing, and nobody's phone
// rings: members are only looked up.
func TestTurningPushOnCreatesMissingAccountsWithoutPushes(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	member := h.user("already", false, "pw")
	newcomer := h.user("newcomer", false, "pw")
	cloud.members["already@example.test"] = true
	cloud.members["syncadmin@example.test"] = true

	turnPushOn(h, admin)
	if got := h.syncStatus(member); got != pushSyncMember {
		t.Errorf("member: %q", got)
	}
	if got := h.syncStatus(newcomer); got != pushSyncCreated {
		t.Errorf("newcomer: %q", got)
	}
	for _, req := range cloud.created {
		if req["user_email"] != "newcomer@example.test" {
			t.Errorf("a request went to %v, who already has an account (their phone would ring)", req["user_email"])
		}
	}
	if len(cloud.created) != 1 {
		t.Fatalf("requests = %d, want 1 (only the account that was created)", len(cloud.created))
	}
}

// Accounts already settled are remembered: switching off and on again, a new
// key, or a restart of this server contact nobody again.
func TestSettledAccountsAreNeverLookedUpAgain(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	h.user("one", false, "pw")
	cloud.members["one@example.test"] = true
	turnPushOn(h, admin)
	lookups, requests := cloud.lookups, len(cloud.created)

	h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{"push_auth_enabled": "false", "admin_password": "admin-password"})
	turnPushOn(h, admin)
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{"push_auth_api_key": "pi_live_other", "admin_password": "admin-password"})
	waitSync(h.t)
	h.expect(200, "POST", "/api/v1/admin/push-sync", admin, nil)
	waitSync(h.t)
	if cloud.lookups != lookups || len(cloud.created) != requests {
		t.Fatalf("settled accounts were contacted again: lookups %d->%d, requests %d->%d", lookups, cloud.lookups, requests, len(cloud.created))
	}
}

func TestNewUserGetsAnAccountOnceAndFailuresAreKept(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	cloud.members["syncadmin@example.test"] = true
	turnPushOn(h, admin)

	resp := h.expect(200, "POST", "/api/v1/admin/users", admin, map[string]any{"username": "fresh", "email": "fresh@example.test", "password": "pw-123456"})
	waitSync(t)
	var id string
	if err := h.db.Get(&id, "SELECT id FROM users WHERE username='fresh'"); err != nil || !strings.Contains(resp, "fresh") {
		t.Fatal(err)
	}
	if got := h.syncStatus(id); got != pushSyncCreated {
		t.Fatalf("new user: %q", got)
	}

	// Without automatic accounts nothing is created: kept as not_member, with why.
	cloud.autocreate = false
	h.expect(200, "POST", "/api/v1/admin/users", admin, map[string]any{"username": "outsider", "email": "outsider@example.test", "password": "pw-123456"})
	waitSync(t)
	var out string
	h.db.Get(&out, "SELECT id FROM users WHERE username='outsider'")
	if got := h.syncStatus(out); got != pushSyncNotMember {
		t.Fatalf("outsider: %q", got)
	}
	status := h.expect(200, "GET", "/api/v1/admin/push-sync", admin, nil)
	if !strings.Contains(status, "outsider") || !strings.Contains(status, "automatic accounts are off") {
		t.Fatalf("status = %s", status)
	}
	// Once automatic accounts are on, the sync button finishes the job.
	cloud.autocreate = true
	h.expect(200, "POST", "/api/v1/admin/push-sync", admin, nil)
	waitSync(t)
	if got := h.syncStatus(out); got != pushSyncCreated {
		t.Fatalf("outsider after sync: %q", got)
	}

	// A new email address is a different account.
	h.expect(200, "PUT", "/api/v1/admin/users/"+id, admin, map[string]any{"email": "moved@example.test"})
	waitSync(t)
	if !cloud.members["moved@example.test"] {
		t.Fatal("the new address was not given an account")
	}
}

func TestNothingIsSyncedWhilePushIsOff(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	h.expect(200, "POST", "/api/v1/admin/users", admin, map[string]any{"username": "quietly", "email": "q@example.test", "password": "pw-123456"})
	waitSync(t)
	if cloud.lookups != 0 || len(cloud.created) != 0 {
		t.Fatal("ProIdentity was contacted while push approval is off")
	}
}

func TestOnlyFullAdminsStartTheSync(t *testing.T) {
	h, _, admin := pushSyncSetup(t)
	turnPushOn(h, admin)
	role := h.role("settings", auth.PermSystemSettings)
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, role)
	h.expect(403, "POST", "/api/v1/admin/push-sync", delegate, nil)
	h.expect(403, "GET", "/api/v1/admin/push-sync", delegate, nil)
}

// A lookup that fails in any other way must not lead to the request that
// creates accounts: for someone who has the app, that request rings the phone.
func TestUnclearLookupSendsNoRequest(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	cloud.members = nil // the fake now answers lookups with a bare 404
	h.user("unclear", false, "pw")
	turnPushOn(h, admin)
	if len(cloud.created) != 0 {
		t.Fatalf("%d requests sent after an unclear lookup", len(cloud.created))
	}
	var id string
	h.db.Get(&id, "SELECT id FROM users WHERE username='unclear'")
	if got := h.syncStatus(id); got != pushSyncError {
		t.Fatalf("status = %q", got)
	}
}

// The background check may wait minutes for its turn. Whoever was blocked or got
// another address meanwhile must not be given an account by the old data.
func TestChangesDuringTheBackgroundCheckCount(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	cloud.members["syncadmin@example.test"] = true
	leaver, mover, member := h.user("leaver", false, "pw"), h.user("mover", false, "pw"), h.user("member", false, "pw")
	cloud.members["member@example.test"] = true
	// Each change happens while ProIdentity is asked about this person.
	change := map[string]string{
		"leaver@example.test": "UPDATE users SET is_active=0 WHERE id='" + leaver + "'",
		"mover@example.test":  "UPDATE users SET email='new@example.test' WHERE id='" + mover + "'",
		"member@example.test": "UPDATE users SET email='other@example.test' WHERE id='" + member + "'",
	}
	var mu sync.Mutex
	cloud.answer(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/enrollments") {
			return false
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		mu.Lock()
		defer mu.Unlock()
		for email, sql := range change {
			if strings.Contains(string(body), email) {
				h.db.MustExec(sql)
				delete(change, email)
			}
		}
		return false
	})
	turnPushOn(h, admin)
	if len(change) != 0 {
		t.Fatalf("never asked about %v", change)
	}
	created := map[string]bool{}
	for _, req := range cloud.created {
		created[fmt.Sprint(req["user_email"])] = true
	}
	if created["leaver@example.test"] || created["mover@example.test"] {
		t.Errorf("an account was made from old data: %v", created)
	}
	if got := h.syncStatus(leaver); got != "" {
		t.Errorf("blocked meanwhile: %q", got)
	}
	// The new address is asked about in the same run.
	if got := h.syncStatus(mover); got != pushSyncCreated || !created["new@example.test"] {
		t.Errorf("new address: %q, %v", got, created)
	}
	// What was found out about the old address isn't kept for the new one.
	if got := h.syncStatus(member); got != "" {
		t.Errorf("another address meanwhile: %q", got)
	}
}
