//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"proidentity/internal/api/admin"
	"proidentity/internal/auth"
	"proidentity/internal/notify"
)

const adminUsers = "/api/v1/admin/users"

// account is what an edit of a user can change.
type account struct {
	Email    string `db:"email"`
	First    string `db:"first_name"`
	Hash     string `db:"password_hash"`
	IsAdmin  bool   `db:"is_admin"`
	IsActive bool   `db:"is_active"`
	Has2FA   bool   `db:"totp_enabled"`
	Version  int    `db:"token_version"`
}

func (h *harness) account(id string) account {
	h.t.Helper()
	var a account
	if err := h.db.Get(&a, "SELECT email, first_name, password_hash, is_admin, is_active, totp_enabled, token_version FROM users WHERE id=?", id); err != nil {
		h.t.Fatal(err)
	}
	return a
}

func (h *harness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.Get(&n, query, args...); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// With a stolen session alone, nobody may make a full admin or take one over:
// that account could then confirm every other protected change.
func TestFullAdminAccountsNeedConfirmation(t *testing.T) {
	h, cloud, boss := confirmAdminSetup(t)
	newAdmin := func(name string, proof map[string]any) map[string]any {
		body := map[string]any{"username": name, "email": name + "@example.test", "password": "first-password", "is_admin": true}
		for k, v := range proof {
			body[k] = v
		}
		return body
	}

	// Creating one.
	h.expect(401, "POST", adminUsers, boss, newAdmin("intruder", nil))
	h.expect(401, "POST", adminUsers, boss, newAdmin("intruder", map[string]any{"admin_password": "admin-password"}))
	other := h.confirmPush(boss, "disable_user_2fa")
	cloud.set(other, "approved")
	h.expect(401, "POST", adminUsers, boss, newAdmin("intruder", map[string]any{"admin_push_id": other}))
	if n := h.count("SELECT COUNT(*) FROM users WHERE username='intruder'"); n != 0 {
		t.Fatal("a full admin was created without confirmation")
	}
	resetPushAuthStateForTest()
	id := h.confirmPush(boss, "admin_account")
	if got, _ := cloud.created[len(cloud.created)-1]["context_detail"].(string); got != "Confirm: create or change a full admin account" {
		t.Errorf("phone shows %q", got)
	}
	cloud.set(id, "approved")
	h.expect(200, "POST", adminUsers, boss, newAdmin("deputy", map[string]any{"admin_push_id": id}))
	var deputy string
	if err := h.db.Get(&deputy, "SELECT id FROM users WHERE username='deputy' AND is_admin=1"); err != nil {
		t.Fatal(err)
	}
	// Ordinary accounts need none.
	h.expect(200, "POST", adminUsers, boss, map[string]any{"username": "plain", "email": "plain@example.test", "password": "first-password"})

	// Promoting, and the password of a full admin, one's own included.
	user := h.user("riser", false, "pw")
	h.expect(401, "PUT", adminUsers+"/"+user, boss, map[string]any{"is_admin": true})
	if h.account(user).IsAdmin {
		t.Fatal("promoted without confirmation")
	}
	for _, target := range []string{deputy, boss} {
		before := h.account(target)
		h.expect(401, "PUT", adminUsers+"/"+target, boss, map[string]any{"password": "taken-over"})
		if h.account(target) != before {
			t.Fatal("a full admin's password was set without confirmation")
		}
	}
	h.expect(200, "PUT", adminUsers+"/"+user, boss, map[string]any{"password": "ordinary-reset"})
	h.expect(200, "PUT", adminUsers+"/"+deputy, boss, map[string]any{"password": "new-password", "admin_totp_code": confirmCode(t)})
}

// A code or approval counts once, so one has to be enough for a request that
// changes several protected things.
func TestOneConfirmationCoversTheWholeEdit(t *testing.T) {
	h, cloud, boss := confirmAdminSetup(t)
	everything := func(name string) (string, map[string]any) {
		id := h.user(name, false, "pw")
		h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(id, confirmSecret), id)
		return id, map[string]any{"email": name + "@new.example.test", "password": "new-password", "is_admin": true, "disable_totp": true}
	}
	check := func(id, name string) {
		t.Helper()
		if a := h.account(id); a.Email != name+"@new.example.test" || !a.IsAdmin || a.Has2FA || !auth.CheckPassword(a.Hash, "new-password") {
			t.Fatalf("not everything was saved: %+v", a)
		}
	}

	id, body := everything("one")
	body["admin_totp_code"] = confirmCode(t)
	h.expect(200, "PUT", adminUsers+"/"+id, boss, body)
	check(id, "one")

	id, body = everything("two")
	push := h.confirmPush(boss, "admin_account")
	cloud.set(push, "approved")
	body["admin_push_id"] = push
	h.expect(200, "PUT", adminUsers+"/"+id, boss, body)
	check(id, "two")
}

func TestARefusedEditChangesNothing(t *testing.T) {
	h, cloud, boss := confirmAdminSetup(t)
	user := h.user("edited", false, "pw")
	h.user("taken", false, "pw")
	path := adminUsers + "/" + user
	before := h.account(user)
	edit := func(extra map[string]any) map[string]any {
		body := map[string]any{"email": "new@example.test", "password": "new-password", "first_name": "New", "is_admin": true, "is_active": false}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}
	unchanged := func(why string) {
		t.Helper()
		if got := h.account(user); got != before {
			t.Fatalf("%s: the account changed from %+v to %+v", why, before, got)
		}
	}

	h.expect(401, "PUT", path, boss, edit(nil))
	unchanged("no confirmation")
	id := h.confirmPush(boss, "admin_account")
	cloud.set(id, "approved")
	h.expect(400, "PUT", path, boss, edit(map[string]any{"email": "taken@example.test", "admin_push_id": id}))
	unchanged("email in use")

	delegate := h.user("helper", false, "pw")
	h.member(delegate, h.role("helpdesk", auth.PermUsersManage))
	h.expect(403, "PUT", path, delegate, edit(nil))
	unchanged("a delegate promoting")

	// The approval wasn't used up by the refused edit.
	h.expect(200, "PUT", path, boss, edit(map[string]any{"admin_push_id": id}))
	if got := h.account(user); got.Email != "new@example.test" || !got.IsAdmin || got.IsActive || got.First != "New" {
		t.Fatalf("saved = %+v", got)
	}

	// The panel sends is_admin with every edit: unchanged, it is no promotion.
	other := h.user("ordinary", false, "pw")
	h.expect(200, "PUT", adminUsers+"/"+other, delegate, map[string]any{"password": "new-password", "is_admin": false, "is_active": false})
	if got := h.account(other); got.IsActive || !auth.CheckPassword(got.Hash, "new-password") {
		t.Fatalf("a delegate's edit was only partly saved: %+v", got)
	}
	h.expect(404, "PUT", adminUsers+"/no-such-account", boss, map[string]any{"first_name": "x"})
}

// Enabling an account again must not bring stolen sign-ins back.
func TestDisablingAnAccountEndsItsSignIns(t *testing.T) {
	h := newHarness(t)
	admin := h.user("boss", true, "pw")
	user := h.user("blocked", false, "pw")
	old := h.issue(user, auth.TokenBinding{})
	me := func() int {
		code, _ := h.send("GET", "/api/v1/auth/me", old, nil, "")
		return code
	}

	// Saving an active account as active signs nobody out.
	h.expect(200, "PUT", adminUsers+"/"+user, admin, map[string]any{"is_active": true, "first_name": "B"})
	if got := me(); got != 200 {
		t.Fatalf("after an ordinary edit = %d, want 200", got)
	}
	h.expect(200, "PUT", adminUsers+"/"+user, admin, map[string]any{"is_active": false})
	h.expect(200, "PUT", adminUsers+"/"+user, admin, map[string]any{"is_active": true})
	if got := me(); got != 401 {
		t.Fatalf("a sign-in from before = %d after enabling again, want 401", got)
	}

	// Versions up to 0.7.36 disabled an account without ending its sign-ins.
	old = h.issue(user, auth.TokenBinding{Version: h.tokenVersion(user)})
	if got := me(); got != 200 {
		t.Fatalf("a new sign-in = %d, want 200", got)
	}
	h.db.MustExec("UPDATE users SET is_active=0 WHERE id=?", user)
	h.expect(200, "PUT", adminUsers+"/"+user, admin, map[string]any{"is_active": true})
	if got := me(); got != 401 {
		t.Fatalf("a sign-in from before an old version disabled the account = %d after enabling, want 401", got)
	}
}

func TestResetsEndThePersonsVPNSessions(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "pw")
	user := h.user("connected", false, "pw")
	var ended []string
	uh := &admin.UserHandler{DB: h.db, EndSessions: func(id string) { ended = append(ended, id) }, Confirm: h.srv.confirmAdmin}
	router := chi.NewRouter()
	router.Put("/{id}", uh.Update)
	put := func(id, body string) {
		t.Helper()
		ended = nil
		r := httptest.NewRequest("PUT", "/"+id, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), auth.ClaimsCtxKey, &auth.Claims{UserID: boss, Username: "boss", IsAdmin: true}))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s = %d %s", body, w.Code, w.Body)
		}
	}
	for body, want := range map[string]int{
		`{"password":"new-password"}`:                       1,
		`{"disable_totp":true,"admin_password":"pw"}`:       1,
		`{"is_active":false}`:                               1,
		`{"is_active":true,"first_name":"C","email":"c@x"}`: 0,
	} {
		if put(user, body); len(ended) != want {
			t.Errorf("%s ended the sessions of %v, want %d", body, ended, want)
		}
	}
	// The admin may be connected through their own right now.
	if put(boss, `{"password":"pw2","admin_password":"pw"}`); len(ended) != 0 {
		t.Error("an admin's own password change ended their own VPN session")
	}
}

// Nobody can be watching an account that has just been made, and a full admin
// losing 2FA matters whether or not they are watched.
func TestFullAdminChangesAreAlwaysAlerted(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	h.expect(200, "POST", adminUsers, a.boss, map[string]any{"username": "created", "email": "created@example.test",
		"password": "first-password", "is_admin": true, "admin_password": "boss-password"})
	promoted := h.user("promoted", false, "pw")
	h.expect(200, "PUT", adminUsers+"/"+promoted, a.boss, map[string]any{"is_admin": true, "admin_password": "boss-password"})
	plain := h.user("plain", false, "pw")
	for _, id := range []string{promoted, plain} {
		h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(id, confirmSecret), id)
		h.expect(200, "PUT", adminUsers+"/"+id, a.boss, map[string]any{"disable_totp": true, "admin_password": "boss-password"})
	}
	// Losing the admin rights in the same edit doesn't hide it.
	demoted := h.user("demoted", true, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(demoted, confirmSecret), demoted)
	h.expect(200, "PUT", adminUsers+"/"+demoted, a.boss, map[string]any{"is_admin": false, "disable_totp": true, "admin_password": "boss-password"})
	for _, id := range []string{promoted, plain} {
		h.srv.notify.Emit(notify.Event{Kind: notify.PasskeyAdded, UserID: id})
	}
	all := titles(a.delivered())
	for _, want := range []string{"Admin rights granted: created", "Admin rights granted: promoted", "Two-factor sign-in turned off: promoted",
		"Two-factor sign-in turned off: demoted", "Passkey added: promoted"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %s", want, all)
		}
	}
	if strings.Contains(all, "plain") {
		t.Errorf("an ordinary account that isn't monitored was reported: %s", all)
	}
}

func TestAccountChangesAreNamedInTheAuditLog(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	h.expect(401, "POST", adminUsers, boss, map[string]any{"username": "deputy", "email": "d@example.test", "password": "first-password", "is_admin": true})
	resp := h.expect(200, "POST", adminUsers, boss, map[string]any{"username": "deputy", "email": "d@example.test", "password": "first-password",
		"is_admin": true, "admin_password": "boss-password"})
	var made struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(resp), &made); err != nil {
		t.Fatal(err)
	}
	h.expect(200, "PUT", adminUsers+"/"+made.ID, boss, map[string]any{"password": "second-password", "admin_password": "boss-password"})
	h.expect(200, "DELETE", adminUsers+"/"+made.ID, boss, nil)

	var rows []struct {
		Action string  `db:"action"`
		Target *string `db:"target_id"`
		Label  string  `db:"target_label"`
		Detail string  `db:"detail"`
	}
	if err := h.db.Select(&rows, "SELECT action, target_id, target_label, detail FROM audit_logs WHERE action LIKE 'user.%' AND success=1"); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %+v, want create, update and delete", rows)
	}
	for _, r := range rows {
		if r.Label != "deputy" || r.Target == nil || *r.Target != made.ID || !strings.Contains(r.Detail, `"full_admin":true`) {
			t.Errorf("audit row %+v doesn't name the full admin", r)
		}
		if strings.Contains(r.Detail, "password\":\"") || strings.Contains(r.Detail, "second-password") {
			t.Errorf("a password is in the audit log: %s", r.Detail)
		}
	}
	if n := h.count("SELECT COUNT(*) FROM audit_logs WHERE action='user.create' AND success=0 AND target_label='deputy'"); n != 1 {
		t.Errorf("the refused attempt has %d rows, want 1", n)
	}
}
