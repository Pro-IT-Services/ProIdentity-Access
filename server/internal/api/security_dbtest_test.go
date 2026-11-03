//go:build dbtest

package api

// Regression tests for audit run-1 findings that need a real database. They
// drive the real router against a scratch MariaDB:
//
//	PROIDENTITY_TEST_DSN='root:pw@tcp(127.0.0.1:3306)/proidentity_test' \
//	PROIDENTITY_TEST_MIGRATIONS=./migrations go test -tags dbtest ./internal/api/
//
// The database is wiped and migrated at the start, so never point it at real data.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/pquerna/otp/totp"
	"proidentity/internal/auth"
	"proidentity/internal/config"
	"proidentity/internal/db"
	"proidentity/internal/session"
	"proidentity/internal/wireguard"
)

const testJWTSecret = "test-secret-0123456789abcdef0123456789"

type harness struct {
	t   *testing.T
	db  *sqlx.DB
	srv *Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	mdb, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	if err := mdb.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	mdb.MustExec("SET FOREIGN_KEY_CHECKS=0")
	for _, tb := range tables {
		mdb.MustExec("DROP TABLE `" + tb + "`")
	}
	mdb.MustExec("SET FOREIGN_KEY_CHECKS=1")
	if err := db.MigrateDir(mdb, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	mdb.Close()
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	settings := func(key string) string {
		var v string
		_ = d.Get(&v, "SELECT `value` FROM settings WHERE `key`=?", key)
		return v
	}
	cfg := &config.Config{}
	cfg.Auth.JWTSecret = testJWTSecret
	cfg.Auth.TokenTTLDur = time.Hour
	cfg.Auth.SessionMaxAgeDur = time.Hour
	reg := wireguard.NewRegistry(d, nil) // no servers running
	sm := session.NewManager(d, reg, nil, settings)
	// Lockout and replay state are package globals; start each test clean.
	loginFailMu.Lock()
	loginFails = map[string]*loginFailure{}
	loginFailMu.Unlock()
	totpUsedMu.Lock()
	totpUsed = map[string]int64{}
	totpUsedMu.Unlock()
	rateMu.Lock()
	rateBuckets = map[string]rateBucket{}
	rateMu.Unlock()
	return &harness{t: t, db: d, srv: NewServer(cfg, d, sm, reg, nil)}
}

func (h *harness) user(name string, isAdmin bool, password string) string {
	h.t.Helper()
	id := uuid.New().String()
	hash, err := auth.HashPassword(password)
	if err != nil {
		h.t.Fatal(err)
	}
	h.db.MustExec(`INSERT INTO users (id, username, email, password_hash, is_admin, is_active)
		VALUES (?, ?, ?, ?, ?, 1)`, id, name, name+"@example.test", hash, isAdmin)
	return id
}

func (h *harness) role(name string, perms ...auth.Perm) string {
	h.t.Helper()
	id := uuid.New().String()
	b, _ := json.Marshal(perms)
	h.db.MustExec("INSERT INTO `groups` (id, name, permissions) VALUES (?, ?, ?)", id, name, string(b))
	return id
}

func (h *harness) member(userID, roleID string) {
	h.db.MustExec("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)", userID, roleID)
}

func (h *harness) call(method, path, userID string, body any) (int, string) {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	r.RemoteAddr = "192.0.2.10:5000"
	r.Header.Set("Content-Type", "application/json")
	if userID != "" {
		var name string
		var isAdmin bool
		_ = h.db.QueryRow("SELECT username, is_admin FROM users WHERE id=?", userID).Scan(&name, &isAdmin)
		tok, err := auth.IssueToken(userID, name, isAdmin, testJWTSecret, time.Hour)
		if err != nil {
			h.t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

func (h *harness) expect(want int, method, path, userID string, body any) string {
	h.t.Helper()
	got, resp := h.call(method, path, userID, body)
	if got != want {
		h.t.Fatalf("%s %s = %d %s, want %d", method, path, got, resp, want)
	}
	return resp
}

// C1: a users.manage delegate can't give themselves (or anyone) a broader
// role, and can't act on an account holding more than they do.
func TestC1UsersManageDelegateCannotEscalate(t *testing.T) {
	h := newHarness(t)
	usersOnly := h.role("helpdesk", auth.PermUsersManage)
	broad := h.role("superadmin", auth.PermUsersManage, auth.PermRolesManage, auth.PermSystemSettings)
	delegate := h.user("delegate", false, "pw-delegate")
	h.member(delegate, usersOnly)
	victim := h.user("victim", false, "pw-victim")
	senior := h.user("senior", false, "pw-senior")
	h.member(senior, broad)

	h.expect(403, "POST", "/api/v1/admin/users/"+delegate+"/groups", delegate, map[string]string{"group_id": broad})
	h.expect(403, "POST", "/api/v1/admin/users/"+victim+"/groups", delegate, map[string]string{"group_id": broad})
	h.expect(403, "POST", "/api/v1/admin/users/"+victim+"/groups", delegate, map[string]string{"group_id": usersOnly})
	h.expect(403, "PUT", "/api/v1/admin/users/"+senior, delegate, map[string]string{"password": "taken-over"})
	h.expect(403, "PUT", "/api/v1/admin/users/"+delegate, delegate, map[string]string{"first_name": "me"})
	// Positive control: an account within the delegate's permissions.
	h.expect(200, "PUT", "/api/v1/admin/users/"+victim, delegate, map[string]string{"first_name": "Vic"})

	var n int
	_ = h.db.Get(&n, "SELECT COUNT(*) FROM user_groups WHERE group_id=?", broad)
	if n != 1 {
		t.Fatalf("broad role has %d members, want only the original 1", n)
	}

	// A delegate holding users.manage and roles.manage may hand out a role
	// within their permissions, but not a broader one.
	rm := h.role("rolemgr", auth.PermUsersManage, auth.PermRolesManage)
	lead := h.user("lead", false, "pw-lead")
	h.member(lead, rm)
	h.expect(200, "POST", "/api/v1/admin/users/"+victim+"/groups", lead, map[string]string{"group_id": usersOnly})
	h.expect(403, "POST", "/api/v1/admin/users/"+victim+"/groups", lead, map[string]string{"group_id": broad})
}

// C3: a roles.manage delegate can't widen their own role or grant
// permissions they don't hold.
func TestC3RolesManageDelegateCannotSelfGrant(t *testing.T) {
	h := newHarness(t)
	own := h.role("roles-admin", auth.PermRolesManage)
	other := h.role("empty")
	delegate := h.user("rdelegate", false, "pw")
	h.member(delegate, own)

	h.expect(403, "PUT", "/api/v1/admin/groups/"+own+"/permissions", delegate,
		map[string][]string{"permissions": {"roles.manage", "system.settings"}})
	h.expect(403, "PUT", "/api/v1/admin/groups/"+other+"/permissions", delegate,
		map[string][]string{"permissions": {"system.settings"}})
	h.expect(400, "PUT", "/api/v1/admin/groups/"+other+"/permissions", delegate,
		map[string][]string{"permissions": {"everything"}})
	h.expect(200, "PUT", "/api/v1/admin/groups/"+other+"/permissions", delegate,
		map[string][]string{"permissions": {"roles.manage"}})

	var raw string
	_ = h.db.Get(&raw, "SELECT permissions FROM `groups` WHERE id=?", own)
	if strings.Contains(raw, "system.settings") {
		t.Fatalf("own role widened to %s", raw)
	}
}

// N11: push-auth and passkey settings need a full admin plus their password.
func TestN11GuardedSettings(t *testing.T) {
	h := newHarness(t)
	settingsRole := h.role("settings", auth.PermSystemSettings)
	delegate := h.user("sdelegate", false, "pw")
	h.member(delegate, settingsRole)
	admin := h.user("admin", true, "admin-pw")

	h.expect(403, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"push_auth_api_key": "pi_live_attacker"})
	h.expect(403, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"webauthn_rp_id": "evil.example"})
	h.expect(200, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"vpn_name": "Corp VPN"})
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, map[string]string{"push_auth_enabled": "true"})
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, map[string]string{"push_auth_enabled": "true", "admin_password": "wrong"})
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{"push_auth_enabled": "true", "admin_password": "admin-pw"})
	// Resubmitting the unchanged value needs no password.
	h.expect(200, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"push_auth_enabled": "true", "vpn_name": "Corp"})

	var key string
	_ = h.db.Get(&key, "SELECT `value` FROM settings WHERE `key`='push_auth_api_key'")
	if key == "pi_live_attacker" {
		t.Fatal("delegate replaced the push auth API key")
	}
}

// C6: setup can't replace an active TOTP secret, and a new secret only takes
// effect once confirmed with a code from it.
func TestC6TOTPSetupDoesNotReplaceActiveSecret(t *testing.T) {
	h := newHarness(t)
	u := h.user("totpuser", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE id=?", u)
	h.expect(409, "POST", "/api/v1/auth/totp/setup", u, nil)
	var secret string
	_ = h.db.Get(&secret, "SELECT totp_secret FROM users WHERE id=?", u)
	if secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("active secret changed to %q", secret)
	}

	fresh := h.user("fresh", false, "pw")
	resp := h.expect(200, "POST", "/api/v1/auth/totp/setup", fresh, nil)
	var setup struct{ Secret string }
	_ = json.Unmarshal([]byte(resp), &setup)
	var active *string
	_ = h.db.Get(&active, "SELECT totp_secret FROM users WHERE id=?", fresh)
	if active != nil {
		t.Fatalf("setup wrote the active secret before confirmation")
	}
	h.expect(400, "POST", "/api/v1/auth/totp/confirm", fresh, map[string]string{"code": "000000"})
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	h.expect(200, "POST", "/api/v1/auth/totp/confirm", fresh, map[string]string{"code": code})
	var enabled bool
	_ = h.db.Get(&enabled, "SELECT totp_enabled FROM users WHERE id=?", fresh)
	if !enabled {
		t.Fatal("TOTP not enabled after confirm")
	}
}

// C9: wrong 2FA codes on /sessions count toward the account lockout, and an
// accepted code can't be used again for the same purpose.
func TestC9SessionTOTPGuessingLocksAndCodesAreSingleUse(t *testing.T) {
	h := newHarness(t)
	const secret = "JBSWY3DPEHPK3PXP"
	u := h.user("connector", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", secret, u)
	srvID := uuid.New().String()
	h.db.MustExec(`INSERT INTO wg_servers (id, name, endpoint, port, interface_name, private_key, public_key, subnet, external, is_active, created_at)
		VALUES (?, 'test', 'vpn.example.test', 51820, 'wg9', '', 'pub', '10.250.0.0/24', 1, 1, NOW())`, srvID)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", u, srvID)
	body := func(code string) map[string]string {
		return map[string]string{"server_id": srvID, "client_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "totp_code": code}
	}

	// A valid code passes the 2FA check once (the session itself then fails
	// with no WireGuard server running); the same code again is refused.
	code, _ := totp.GenerateCode(secret, time.Now())
	if got, resp := h.call("POST", "/api/v1/sessions", u, body(code)); got == 401 {
		t.Fatalf("valid code refused: %s", resp)
	}
	h.expect(401, "POST", "/api/v1/sessions", u, body(code))

	for i := 0; i < 3; i++ {
		h.expect(401, "POST", "/api/v1/sessions", u, body("000000"))
	}
	// 1 replay + 3 wrong codes + this one = 5 failures: locked from here.
	h.expect(401, "POST", "/api/v1/sessions", u, body("111111"))
	h.expect(429, "POST", "/api/v1/sessions", u, body("222222"))
	// That lock is separate from sign-in: it doesn't block signing in, and
	// strangers failing sign-in can't block connecting.
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "connector", "password": "pw", "totp_code": mustCode(t, secret)})

	other := h.user("bystander", false, "pw2")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", secret, other)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", other, srvID)
	for i := 0; i < 6; i++ {
		h.call("POST", "/api/v1/auth/login", "", map[string]string{"username": "bystander", "password": "wrong"})
	}
	if got, resp := h.call("POST", "/api/v1/sessions", other, body("333333")); got != 401 {
		t.Fatalf("connect after strangers' failed sign-ins = %d %s, want 401 (code checked, not locked)", got, resp)
	}
}

func mustCode(t *testing.T, secret string) string {
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// A code used to sign in can't then be used to turn 2FA off.
func TestTOTPDisableRefusesCodeUsedElsewhere(t *testing.T) {
	h := newHarness(t)
	const secret = "JBSWY3DPEHPK3PXP"
	u := h.user("disabler", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", secret, u)
	code := mustCode(t, secret)
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "disabler", "password": "pw", "totp_code": code})
	h.expect(401, "POST", "/api/v1/auth/totp/disable", u, map[string]string{"code": code})
}

// C7: oversized sign-in input is refused before any work, and unknown names
// leave no lockout state behind.
func TestC7LoginInputBoundsAndNoStateForUnknownNames(t *testing.T) {
	h := newHarness(t)
	h.expect(400, "POST", "/api/v1/auth/login", "", map[string]string{"username": strings.Repeat("a", 300), "password": "x"})
	h.expect(400, "POST", "/api/v1/auth/login", "", map[string]string{"username": "a", "password": strings.Repeat("x", 2000)})
	for i := 0; i < 5; i++ {
		h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": uuid.New().String(), "password": "x"})
	}
	loginFailMu.Lock()
	n := len(loginFails)
	loginFailMu.Unlock()
	if n != 0 {
		t.Fatalf("lockout state has %d entries for unknown names, want 0", n)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func readConfig(t *testing.T, h *harness, path, userID string) string {
	t.Helper()
	var out struct {
		Config string `json:"config"`
	}
	if err := json.Unmarshal([]byte(h.expect(200, "POST", path, userID, nil)), &out); err != nil {
		t.Fatal(err)
	}
	return out.Config
}

// The config editor: reading needs the permission and is audit-logged, and a
// saved edit replaces the file and its detected details.
func TestWireGuardConfigEditor(t *testing.T) {
	h := newHarness(t)
	admin := h.user("wgadmin", false, "pw")
	h.member(admin, h.role("wg", auth.PermWGProfilesManage))
	outsider := h.user("outsider", false, "pw")

	const original = "[Interface]\nPrivateKey = aaa\nAddress = 10.5.0.2/32\n\n[Peer]\nPublicKey = bbb\nEndpoint = old.example.test:51820\n"
	var created struct {
		ID string `json:"id"`
	}
	resp := h.expect(200, "POST", "/api/v1/admin/wireguard/profiles", admin,
		map[string]any{"name": "Branch", "config": b64(original), "shared": false})
	if err := json.Unmarshal([]byte(resp), &created); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/admin/wireguard/profiles/" + created.ID

	h.expect(403, "POST", path+"/config", outsider, nil)
	h.expect(404, "POST", "/api/v1/admin/wireguard/profiles/"+uuid.New().String()+"/config", admin, nil)
	if got := readConfig(t, h, path+"/config", admin); got != original {
		t.Fatalf("config = %q, want the uploaded file", got)
	}
	var reads int
	if err := h.db.Get(&reads, `SELECT COUNT(*) FROM audit_logs WHERE action='wireguard.config.read' AND actor_user_id=? AND target_id=?`, admin, created.ID); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Fatalf("audit rows for the read = %d, want 1", reads)
	}

	edited := strings.Replace(original, "old.example.test", "new.example.test", 1)
	resp = h.expect(200, "PUT", path, admin, map[string]any{"name": "Branch", "config": b64(edited)})
	if !strings.Contains(resp, "new.example.test:51820") {
		t.Fatalf("save response %s lacks the new endpoint", resp)
	}
	if got := readConfig(t, h, path+"/config", admin); got != edited {
		t.Fatalf("config after save = %q", got)
	}

	// A broken edit is refused and leaves the stored file alone.
	h.expect(400, "PUT", path, admin, map[string]any{"name": "Branch", "config": b64("[Interface]\nAddress = 10.5.0.2/32\n")})
	if got := readConfig(t, h, path+"/config", admin); got != edited {
		t.Fatalf("config after a refused save = %q", got)
	}
}

func TestOpenVPNConfigEditor(t *testing.T) {
	h := newHarness(t)
	admin := h.user("ovpnadmin", false, "pw")
	h.member(admin, h.role("ovpn", auth.PermOpenVPNManage))
	outsider := h.user("outsider2", false, "pw")

	const original = "client\ndev tun\nremote vpn.example.test 1194\n"
	var created struct {
		ID string `json:"id"`
	}
	resp := h.expect(200, "POST", "/api/v1/admin/openvpn/profiles", admin,
		map[string]any{"name": "Corp", "config": b64(original)})
	if err := json.Unmarshal([]byte(resp), &created); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/admin/openvpn/profiles/" + created.ID

	h.expect(403, "POST", path+"/config", outsider, nil)
	if got := readConfig(t, h, path+"/config", admin); got != original {
		t.Fatalf("config = %q, want the uploaded file", got)
	}

	// Saved without dev_type, as the editor does: the type follows the file.
	edited := strings.Replace(original, "dev tun", "dev tap\nauth-user-pass", 1)
	resp = h.expect(200, "PUT", path, admin, map[string]any{"name": "Corp", "config": b64(edited)})
	if !strings.Contains(resp, `"dev_type":"tap"`) || !strings.Contains(resp, `"auth_user_pass":true`) {
		t.Fatalf("save response %s doesn't reflect the edited file", resp)
	}
	if got := readConfig(t, h, path+"/config", admin); got != edited {
		t.Fatalf("config after save = %q", got)
	}

	// Not valid UTF-8: JSON would mangle it, so the editor must refuse it.
	h.expect(200, "PUT", path, admin, map[string]any{"name": "Corp", "config": base64.StdEncoding.EncodeToString([]byte("client\n\xff\xfe\n"))})
	h.expect(422, "POST", path+"/config", admin, nil)
}

// A database outage must not look like a bad login or a revoked device: clients
// sign out on the first and wipe their registration on the second.
func TestDatabaseOutageIsNotAnAuthFailure(t *testing.T) {
	h := newHarness(t)
	u := h.user("outage", false, "pw")
	var name string
	if err := h.db.Get(&name, "SELECT username FROM users WHERE id=?", u); err != nil {
		t.Fatal(err)
	}
	tok, err := auth.IssueToken(u, name, false, testJWTSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, header map[string]string, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.10:5000"
		for k, v := range header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		return w.Code
	}
	me := map[string]string{"Authorization": "Bearer " + tok}
	unknownDevice := map[string]string{"X-Device-ID": uuid.New().String()}
	login := `{"username":"outage","password":"pw"}`

	// While the database answers, the real errors still come through.
	if got := send("GET", "/api/v1/auth/me", me, ""); got != 200 {
		t.Fatalf("GET /auth/me = %d, want 200", got)
	}
	if got := send("GET", "/api/v1/info", unknownDevice, ""); got != 401 {
		t.Fatalf("unknown device = %d, want 401", got)
	}
	if got := send("POST", "/api/v1/auth/login", nil, `{"username":"nobody","password":"pw"}`); got != 401 {
		t.Fatalf("unknown user = %d, want 401", got)
	}

	h.db.Close()
	if got := send("GET", "/api/v1/auth/me", me, ""); got != 503 {
		t.Errorf("GET /auth/me with the database down = %d, want 503", got)
	}
	if got := send("GET", "/api/v1/info", unknownDevice, ""); got != 503 {
		t.Errorf("device check with the database down = %d, want 503", got)
	}
	if got := send("POST", "/api/v1/auth/login", nil, login); got != 503 {
		t.Errorf("login with the database down = %d, want 503", got)
	}
}
