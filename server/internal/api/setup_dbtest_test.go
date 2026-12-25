//go:build dbtest

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// setupAdmin is a full admin who exists from before (already set up).
func setupAdmin(h *harness) string {
	admin := h.user("setupadmin", true, "admin-password")
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", admin)
	return admin
}

func require2FA(h *harness, admin string, on bool) {
	h.t.Helper()
	v := "false"
	if on {
		v = "true"
	}
	// Only an admin with 2FA may turn it on, see
	// TestRequiring2FAEndsOlderSignInsThatStillHaveToSetItUp.
	h.db.MustExec("UPDATE users SET totp_enabled=1 WHERE id=?", admin)
	defer h.db.MustExec("UPDATE users SET totp_enabled=0 WHERE id=?", admin)
	proof := map[string]string{"require_2fa": v, "admin_totp_code": mustCode(h.t, confirmSecret)}
	h.db.MustExec("UPDATE users SET totp_secret=? WHERE id=?", h.sealTOTP(admin, confirmSecret), admin)
	resetTOTPUse()
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, proof)
}

// newAccount is made by an admin, so its password is temporary.
func newAccount(h *harness, admin, name, password string) string {
	h.t.Helper()
	resp := h.expect(200, "POST", "/api/v1/admin/users", admin, map[string]any{
		"username": name, "email": name + "@example.test", "password": password})
	var u struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(resp), &u); err != nil || u.ID == "" {
		h.t.Fatalf("create user: %s", resp)
	}
	return u.ID
}

func signIn(h *harness, body map[string]string) (int, map[string]any) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	code, resp := h.send("POST", "/api/v1/auth/login", "", nil, string(b))
	var m map[string]any
	_ = json.Unmarshal([]byte(resp), &m)
	return code, m
}

func TestNewAccountSetsUpBeforeAnythingElse(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	require2FA(h, admin, true)
	alice := newAccount(h, admin, "alice", "temporary-pw")

	code, resp := signIn(h, map[string]string{"username": "alice", "password": "temporary-pw"})
	if code != 200 || resp["setup_required"] != true {
		t.Fatalf("sign-in = %d %v, want a setup-only session", code, resp)
	}
	setup, _ := resp["setup"].(map[string]any)
	if setup["password"] != true || setup["two_factor"] != true || setup["method"] != "totp" {
		t.Fatalf("setup = %v", setup)
	}
	token, _ := resp["token"].(string)

	// Only the setup routes answer.
	if c, body := h.send("GET", "/api/v1/servers", token, nil, ""); c != 403 || !strings.Contains(body, "setup_required") {
		t.Fatalf("servers before setup = %d %s", c, body)
	}
	if c, _ := h.send("POST", "/api/v1/sessions", token, nil, `{}`); c != 403 {
		t.Fatalf("connect before setup = %d", c)
	}
	if c, _ := h.send("GET", "/api/v1/auth/setup", token, nil, ""); c != 200 {
		t.Fatalf("setup status = %d", c)
	}

	// Own password first: still not done.
	c, body := h.send("POST", "/api/v1/auth/change-password", token, nil, `{"current_password":"temporary-pw","new_password":"alices-own-password"}`)
	if c != 200 {
		t.Fatalf("change password = %d %s", c, body)
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(body), &tok)
	token = tok.Token
	if c, _ := h.send("GET", "/api/v1/servers", token, nil, ""); c != 403 {
		t.Fatalf("servers with 2FA still missing = %d", c)
	}

	// Then the authenticator.
	c, body = h.send("POST", "/api/v1/auth/totp/setup", token, nil, `{}`)
	if c != 200 {
		t.Fatalf("totp setup = %d %s", c, body)
	}
	var enrol struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(body), &enrol)
	code6, _ := totp.GenerateCode(enrol.Secret, time.Now())
	c, body = h.send("POST", "/api/v1/auth/totp/confirm", token, nil, `{"code":"`+code6+`"}`)
	if c != 200 {
		t.Fatalf("totp confirm = %d %s", c, body)
	}
	_ = json.Unmarshal([]byte(body), &tok)
	if c, body := h.send("GET", "/api/v1/servers", tok.Token, nil, ""); c != 200 {
		t.Fatalf("servers after setup = %d %s", c, body)
	}
	var done bool
	h.db.Get(&done, "SELECT setup_complete FROM users WHERE id=?", alice)
	if !done {
		t.Fatal("setup_complete not set")
	}

	// 2FA can't be switched off while it's required.
	if c, _ := h.send("POST", "/api/v1/auth/totp/disable", tok.Token, nil, `{"code":"000000"}`); c != 403 {
		t.Fatalf("turning 2FA off while required = %d", c)
	}
}

func TestExistingAccountsCountAsSetUp(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	bob := h.user("bob", false, "bobs-password")
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", bob) // as the migration leaves it
	require2FA(h, admin, true)

	code, resp := signIn(h, map[string]string{"username": "bob", "password": "bobs-password"})
	if code != 200 || resp["setup_required"] != nil {
		t.Fatalf("existing account sign-in = %d %v", code, resp)
	}
	h.expect(200, "GET", "/api/v1/servers", bob, nil)

	// An admin reset makes the password temporary: only that is asked for.
	h.expect(200, "PUT", "/api/v1/admin/users/"+bob, admin, map[string]any{"password": "reset-by-admin"})
	_, resp = signIn(h, map[string]string{"username": "bob", "password": "reset-by-admin"})
	setup, _ := resp["setup"].(map[string]any)
	if setup["password"] != true || setup["two_factor"] != false {
		t.Fatalf("after reset setup = %v", resp)
	}
}

func TestNothingIsForcedWhenNotRequired(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	carol := newAccount(h, admin, "carol", "temporary-pw")
	code, resp := signIn(h, map[string]string{"username": "carol", "password": "temporary-pw"})
	if code != 200 || resp["setup_required"] != nil {
		t.Fatalf("sign-in = %d %v", code, resp)
	}
	h.expect(200, "GET", "/api/v1/servers", carol, nil)

	// Switched on later, the same account is asked.
	require2FA(h, admin, true)
	h.expect(403, "GET", "/api/v1/servers", carol, nil)
	require2FA(h, admin, false)
	h.expect(200, "GET", "/api/v1/servers", carol, nil)
}

// Turning 2FA off while it is optional must not exempt the account for good, and
// "turning it off" where it isn't on must not get around the password.
func TestTurning2FAOffAsksForSetupWhenRequired(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	user := h.user("onoff", false, "pw")
	h.db.MustExec("UPDATE users SET setup_complete=1, totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(user, confirmSecret), user)
	h.expect(200, "POST", "/api/v1/auth/totp/disable", user, map[string]string{"code": mustCode(t, confirmSecret)})
	h.expect(200, "GET", "/api/v1/servers", user, nil)

	older := h.user("older", false, "pw") // from before 2FA could be required
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", older)
	require2FA(h, admin, true)
	if got := h.expect(403, "GET", "/api/v1/servers", user, nil); !strings.Contains(got, `"two_factor":true`) {
		t.Fatalf("after 2FA became required = %s", got)
	}
	h.expect(200, "POST", "/api/v1/auth/totp/disable", older, map[string]string{})
	h.expect(200, "GET", "/api/v1/servers", older, nil)
	h.expect(400, "POST", "/api/v1/auth/totp/setup", older, map[string]string{})
}

func TestAdminResetOf2FAAsksForSetupAgain(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	dave := h.user("dave", false, "daves-password")
	h.db.MustExec("UPDATE users SET setup_complete=1, totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(dave, "JBSWY3DPEHPK3PXP"), dave)
	require2FA(h, admin, true)
	h.expect(200, "GET", "/api/v1/servers", dave, nil)

	h.expect(200, "PUT", "/api/v1/admin/users/"+dave, admin, map[string]any{
		"disable_totp": true, "admin_password": "admin-password"})
	got := h.expect(403, "GET", "/api/v1/servers", dave, nil)
	if !strings.Contains(got, `"two_factor":true`) {
		t.Fatalf("after 2FA reset = %s", got)
	}
}

// With a stolen session alone, someone could otherwise link an authenticator of
// their own, and on a full admin confirm protected changes with it. The first
// setup, where the released apps send no password, is in the tests above.
func TestAdding2FALaterNeedsThePassword(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", a.boss)
	const setup, confirm = "/api/v1/auth/totp/setup", "/api/v1/auth/totp/confirm"
	has2FA := func() bool { return h.account(a.boss).Has2FA }

	h.expect(400, "POST", setup, a.boss, map[string]string{})
	h.expect(401, "POST", setup, a.boss, map[string]string{"password": "wrong"})
	if n := h.count("SELECT COUNT(*) FROM users WHERE totp_pending_secret IS NOT NULL"); n != 0 {
		t.Fatal("a refused request left a secret behind")
	}
	resp := h.expect(200, "POST", setup, a.boss, map[string]string{"password": "boss-password"})
	var enrol struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(resp), &enrol)
	h.expect(400, "POST", confirm, a.boss, map[string]string{"code": mustCode(t, enrol.Secret)})
	if has2FA() {
		t.Fatal("2FA was turned on without the password")
	}
	h.expect(200, "POST", confirm, a.boss, map[string]string{"code": mustCode(t, enrol.Secret), "password": "boss-password"})
	if !has2FA() {
		t.Fatal("2FA is not on")
	}
	if all := titles(a.delivered()); !strings.Contains(all, "Two-factor sign-in turned on: boss") {
		t.Errorf("alerts = %s", all)
	}

	// Guesses count against the same limit as at passkey registration, and
	// don't stop the person from connecting.
	other := h.user("guessed", false, "pw")
	last := 0
	for i := 0; i < 8; i++ {
		last, _ = h.call("POST", setup, other, map[string]string{"password": "wrong"})
	}
	if last != 429 {
		t.Fatalf("after 8 wrong passwords = %d, want 429", last)
	}
	h.expect(429, "POST", "/api/v1/auth/passkey/register/begin", other, map[string]string{"password": "pw"})
	if _, locked := loginLocked(secondFactorKey(other)); locked {
		t.Error("wrong passwords locked the 2FA attempts used to connect")
	}
}

func TestLinkingTheProIdentityAppLaterNeedsThePassword(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	turnPushOn(h, admin)
	user := h.user("later", false, "pw")
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", user)
	cloud.mu.Lock()
	cloud.linked = map[string]string{"later@example.test": "246810"}
	cloud.mu.Unlock()
	const enroll, confirm = "/api/v1/auth/proidentity/enroll", "/api/v1/auth/proidentity/confirm"

	h.expect(400, "POST", enroll, user, map[string]string{})
	h.expect(401, "POST", enroll, user, map[string]string{"password": "wrong"})
	h.expect(200, "POST", enroll, user, map[string]string{"password": "pw"})
	h.expect(400, "POST", confirm, user, map[string]string{"code": "246810"})
	if h.account(user).Has2FA {
		t.Fatal("2FA was turned on without the password")
	}
	h.expect(200, "POST", confirm, user, map[string]string{"code": "246810", "password": "pw"})
}

func TestProIdentityAccountsLinkTheProIdentityApp(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", admin)
	turnPushOn(h, admin)
	require2FA(h, admin, true)
	erin := newAccount(h, admin, "erin", "temporary-pw")
	waitSync(t)

	_, resp := signIn(h, map[string]string{"username": "erin", "password": "temporary-pw"})
	setup, _ := resp["setup"].(map[string]any)
	if setup["method"] != "proidentity" {
		t.Fatalf("method = %v", setup)
	}
	token, _ := resp["token"].(string)

	// Our own authenticator isn't offered.
	if c, _ := h.send("POST", "/api/v1/auth/totp/setup", token, nil, `{}`); c != 409 {
		t.Fatalf("local totp setup = %d", c)
	}
	c, body := h.send("POST", "/api/v1/auth/proidentity/enroll", token, nil, `{}`)
	if c != 200 || !strings.Contains(body, `"qr_data_url":"data:image/png;base64,`) || !strings.Contains(body, `"account_created":true`) {
		t.Fatalf("enroll = %d %s", c, body)
	}

	// The phone scanned it: its app now shows 246810.
	cloud.mu.Lock()
	cloud.linked = map[string]string{"erin@example.test": "246810"}
	cloud.mu.Unlock()
	if c, _ := h.send("POST", "/api/v1/auth/proidentity/confirm", token, nil, `{"code":"111111"}`); c != 400 {
		t.Fatalf("wrong code = %d", c)
	}
	c, body = h.send("POST", "/api/v1/auth/proidentity/confirm", token, nil, `{"code":"246810"}`)
	if c != 200 {
		t.Fatalf("confirm = %d %s", c, body)
	}
	var method string
	h.db.Get(&method, "SELECT totp_method FROM users WHERE id=?", erin)
	if method != "proidentity" {
		t.Fatalf("totp_method = %q", method)
	}

	// The password is still temporary.
	h.db.MustExec("UPDATE users SET must_change_password=0 WHERE id=?", erin)
	// Codes are now checked by ProIdentity.
	code, resp := signIn(h, map[string]string{"username": "erin", "password": "temporary-pw", "totp_code": "999999"})
	if code != 401 {
		t.Fatalf("wrong code at sign-in = %d %v", code, resp)
	}
	code, resp = signIn(h, map[string]string{"username": "erin", "password": "temporary-pw", "totp_code": "246810"})
	if code != 200 || resp["setup_required"] != nil {
		t.Fatalf("sign-in with the app's code = %d %v", code, resp)
	}
}

func TestNewEmailUnlinksProIdentity2FA(t *testing.T) {
	h := newHarness(t)
	admin := setupAdmin(h)
	frank := h.user("frank", false, "franks-password")
	h.db.MustExec("UPDATE users SET email='frank@example.test', setup_complete=1, totp_enabled=1, totp_method='proidentity' WHERE id=?", frank)
	path := "/api/v1/admin/users/" + frank

	// Moving the codes to another ProIdentity account needs the admin's proof.
	h.expect(401, "PUT", path, admin, map[string]any{"email": "mallory@example.test"})
	var email string
	h.db.Get(&email, "SELECT email FROM users WHERE id=?", frank)
	if email != "frank@example.test" {
		t.Fatalf("email changed without proof: %s", email)
	}
	h.expect(200, "PUT", path, admin, map[string]any{"email": "frank2@example.test", "admin_password": "admin-password"})
	var on bool
	var done bool
	h.db.Get(&on, "SELECT totp_enabled FROM users WHERE id=?", frank)
	h.db.Get(&done, "SELECT setup_complete FROM users WHERE id=?", frank)
	if on || done {
		t.Fatalf("2FA still linked after the email changed: enabled=%v setup=%v", on, done)
	}

	// Our own authenticator stays, but sign-in approvals follow the email:
	// that change needs the proof too, even when only the case differs.
	h.db.MustExec("UPDATE users SET setup_complete=1, totp_enabled=1, totp_method='local', totp_secret=? WHERE id=?", h.sealTOTP(frank, "JBSWY3DPEHPK3PXP"), frank)
	h.expect(401, "PUT", path, admin, map[string]any{"email": "FRANK2@example.test"})
	h.expect(200, "PUT", path, admin, map[string]any{"email": "frank3@example.test", "admin_password": "admin-password"})
	h.db.Get(&on, "SELECT totp_enabled FROM users WHERE id=?", frank)
	if !on {
		t.Fatal("local 2FA was reset by an email change")
	}
}
