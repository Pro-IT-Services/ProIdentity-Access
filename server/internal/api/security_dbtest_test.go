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
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/pquerna/otp/totp"
	"proidentity/internal/audit"
	"proidentity/internal/auth"
	"proidentity/internal/config"
	"proidentity/internal/db"
	"proidentity/internal/devcrypto"
	"proidentity/internal/remotehook"
	"proidentity/internal/session"
	"proidentity/internal/storagekey"
	"proidentity/internal/wireguard"
)

const testJWTSecret = "test-secret-0123456789abcdef0123456789"

type harness struct {
	t   *testing.T
	db  *sqlx.DB
	srv *Server
	// keyFile is where the storage key is, keyDB the connections only for it.
	keyFile string
	keyDB   *sqlx.DB
}

// These encrypt a value the way the server stores it.
func (h *harness) sealed(c storagekey.Column, row, value string) string {
	h.t.Helper()
	stored, err := h.srv.key.Seal(c, row, []byte(value))
	if err != nil {
		h.t.Fatal(err)
	}
	return stored
}

func (h *harness) sealTOTP(userID, secret string) string {
	return h.sealed(storagekey.TOTPSecret, userID, secret)
}

func (h *harness) sealDevice(id, private string) string {
	return h.sealed(storagekey.DeviceKey, id, private)
}

// sealSetting encrypts the settings that are secrets.
func (h *harness) sealSetting(name, value string) string {
	if name != storagekey.PushAPIKey && name != storagekey.PushProtection && name != storagekey.ProfileKey {
		return value
	}
	return h.sealed(storagekey.Setting, name, value)
}

// opened reads a value that has to be stored encrypted.
func (h *harness) opened(c storagekey.Column, row, query string) string {
	h.t.Helper()
	var stored []byte
	if err := h.db.Get(&stored, query, row); err != nil {
		h.t.Fatal(err)
	}
	value, err := h.srv.key.Open(c, row, string(stored))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(value)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, func(*sqlx.DB) {})
}

// newHarnessWith calls fill before the server's first start with a storage key,
// so what that puts in is from a version without one.
func newHarnessWith(t *testing.T, fill func(d *sqlx.DB)) *harness {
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
	keyDB, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { keyDB.Close() })
	fill(d)
	h := &harness{t: t, db: d, keyFile: filepath.Join(t.TempDir(), "storage.key"), keyDB: keyDB}
	h.start()
	return h
}

// start starts the server, also again after storage-key commands.
func (h *harness) start() {
	t, d := h.t, h.db
	t.Helper()
	settings := func(key string) string {
		var v string
		_ = d.Get(&v, "SELECT `value` FROM settings WHERE `key`=?", key)
		return v
	}
	cfg := &config.Config{}
	cfg.Auth.JWTSecret = testJWTSecret
	cfg.Auth.TokenTTLDur = time.Hour
	cfg.Auth.SessionMaxAgeDur = time.Hour
	key, err := storagekey.Start(context.Background(), h.keyDB, h.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Close)
	reg := wireguard.NewRegistry(d, nil, key) // no servers running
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
	h.srv = NewServer(cfg, d, sm, reg, nil, key, remotehook.Off{})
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
		tok, err := auth.IssueToken(userID, name, isAdmin, auth.TokenBinding{Version: h.tokenVersion(userID)}, testJWTSecret, time.Hour)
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

	// Nor swap names, so that someone else hands out the stronger role.
	strong := h.role("strong", auth.PermRolesManage, auth.PermSystemSettings)
	h.expect(403, "PUT", "/api/v1/admin/groups/"+strong, delegate, map[string]string{"name": "harmless"})
	h.expect(200, "PUT", "/api/v1/admin/groups/"+other, delegate, map[string]string{"name": "renamed"})
	if n := h.count("SELECT COUNT(*) FROM `groups` WHERE name='strong'"); n != 1 {
		t.Fatal("a stronger role was renamed")
	}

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

	if h.srv.pushAccount().APIKey != "" {
		t.Fatal("delegate replaced the push auth API key")
	}
}

// C6: setup can't replace an active TOTP secret, and a new secret only takes
// effect once confirmed with a code from it.
func TestC6TOTPSetupDoesNotReplaceActiveSecret(t *testing.T) {
	h := newHarness(t)
	u := h.user("totpuser", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, "JBSWY3DPEHPK3PXP"), u)
	h.expect(409, "POST", "/api/v1/auth/totp/setup", u, nil)
	secret := h.opened(storagekey.TOTPSecret, u, "SELECT totp_secret FROM users WHERE id=?")
	if secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("active secret changed to %q", secret)
	}

	fresh := h.user("fresh", false, "pw")
	resp := h.expect(200, "POST", "/api/v1/auth/totp/setup", fresh, map[string]string{"password": "pw"})
	var setup struct{ Secret string }
	_ = json.Unmarshal([]byte(resp), &setup)
	var active *string
	_ = h.db.Get(&active, "SELECT totp_secret FROM users WHERE id=?", fresh)
	if active != nil {
		t.Fatalf("setup wrote the active secret before confirmation")
	}
	h.expect(400, "POST", "/api/v1/auth/totp/confirm", fresh, map[string]string{"code": "000000", "password": "pw"})
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	h.expect(200, "POST", "/api/v1/auth/totp/confirm", fresh, map[string]string{"code": code, "password": "pw"})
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
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, secret), u)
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
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(other, secret), other)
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
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, secret), u)
	code := mustCode(t, secret)
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "disabler", "password": "pw", "totp_code": code})
	h.expect(401, "POST", "/api/v1/auth/totp/disable", u, map[string]string{"code": code})
}

// One code signs in and then connects: the apps rely on it. For everything that
// weakens or changes the account it must be one that was not used before, and
// using it there uses it up.
func TestACodeUsedOnceIsNoGoodForSensitiveChanges(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	for _, tc := range []struct {
		first, then string
		want        bool
	}{
		{"login", "session", true}, {"enroll", "session", true},
		{"login", "passkey", false}, {"login", "confirm", false}, {"login", "disable", false},
		{"session", "passkey", false}, {"session", "confirm", false}, {"session", "disable", false},
		{"enroll", "passkey", false}, {"enroll", "confirm", false},
		{"passkey", "confirm", false}, {"confirm", "passkey", false}, {"confirm", "disable", false},
		{"passkey", "login", false}, {"confirm", "session", false}, {"disable", "login", false},
	} {
		user := uuid.New().String()
		code := mustCode(t, secret)
		if !checkTOTP(user, tc.first, secret, code) {
			t.Fatalf("%s refused a new code", tc.first)
		}
		if checkTOTP(user, tc.first, secret, code) {
			t.Errorf("%s accepted the same code twice", tc.first)
		}
		if got := checkTOTP(user, tc.then, secret, code); got != tc.want {
			t.Errorf("%s after %s = %v, want %v", tc.then, tc.first, got, tc.want)
		}
	}

	// The same through the API, where someone relays a sign-in.
	h := newHarness(t)
	boss := h.user("relayed", true, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(boss, secret), boss)
	h.passkey(boss, "Existing")
	code := mustCode(t, secret)
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "relayed", "password": "pw", "totp_code": code})
	h.expect(401, "POST", "/api/v1/auth/passkey/register/begin", boss, map[string]string{"password": "pw", "totp_code": code})
	h.expect(401, "PUT", "/api/v1/admin/settings", boss, guarded("100", map[string]string{"admin_totp_code": code}))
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

// device registers a device, signed in on by userID ("" for nobody yet), and
// returns its ID and what encrypts to and from it.
func (h *harness) device(userID string) (string, func(plain string) string, func(resp string) string) {
	h.t.Helper()
	serverPriv, serverPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		h.t.Fatal(err)
	}
	clientPriv, clientPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		h.t.Fatal(err)
	}
	id := uuid.New().String()
	var owner any
	if userID != "" {
		owner = userID
	}
	h.db.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, is_active)
		VALUES (?, 'laptop', ?, ?, ?, ?, 1)`, id, clientPub, h.sealDevice(id, serverPriv), serverPub, owner)
	key, err := devcrypto.DeriveSharedKey(clientPriv, serverPub)
	if err != nil {
		h.t.Fatal(err)
	}
	seal := func(plain string) string {
		ct, err := devcrypto.Encrypt(key, []byte(plain), []byte(id))
		if err != nil {
			h.t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"ct": ct})
		return string(b)
	}
	open := func(resp string) string {
		var env struct {
			CT string `json:"ct"`
		}
		_ = json.Unmarshal([]byte(resp), &env)
		plain, err := devcrypto.Decrypt(key, env.CT, []byte(id))
		if err != nil {
			h.t.Fatalf("not encrypted to the device: %s", resp)
		}
		return string(plain)
	}
	return id, seal, open
}

// A signed-in session alone (copied from the web panel, say) gets no VPN profile
// with its private keys: they only go, encrypted, to the person's own devices.
func TestProfilesWithKeysOnlyGoToOwnDevices(t *testing.T) {
	h := newHarness(t)
	u := h.user("roadwarrior", false, "pw")
	stored, wg, ovpn := uuid.New().String(), uuid.New().String(), uuid.New().String()
	h.db.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, 'home', 'sealed')", stored, u)
	for _, p := range []struct {
		id, table string
		column    storagekey.Column
	}{{wg, "wireguard", storagekey.WireGuardProfile}, {ovpn, "openvpn", storagekey.OpenVPNProfile}} {
		blob, err := h.srv.encryptProfile(p.column, p.id, "the-"+p.table+"-key")
		if err != nil {
			t.Fatal(err)
		}
		h.db.MustExec("INSERT INTO "+p.table+"_profiles (id, name, config_encrypted) VALUES (?, 'Office', ?)", p.id, blob)
		h.db.MustExec("INSERT INTO "+p.table+"_profile_assignments (id, profile_id, user_id) VALUES (UUID(), ?, ?)", p.id, u)
	}
	routes := []struct{ method, path, holds string }{
		{"GET", "/api/v1/user/config-key", `"key"`},
		{"GET", "/api/v1/user/configs/" + stored, `"encrypted_content"`},
		{"GET", "/api/v1/openvpn/profiles/" + ovpn + "/config", "the-openvpn-key"},
		{"POST", "/api/v1/wireguard/profiles/" + wg + "/claim", "the-wireguard-key"},
	}
	own, seal, open := h.device(u)
	strangers, strangerSeal, _ := h.device("") // anyone can register one
	bound := h.issue(u, auth.TokenBinding{DeviceID: own})
	unbound := h.issue(u, auth.TokenBinding{}) // the web panel, or an app since before 0.7.26

	holder := func() string {
		var id *string
		_ = h.db.Get(&id, "SELECT holder_installation_id FROM wireguard_profiles WHERE id=?", wg)
		if id == nil {
			return ""
		}
		return *id
	}
	for _, r := range routes {
		body, strangerBody := "", ""
		if r.method == "POST" {
			body, strangerBody = seal("{}"), strangerSeal("{}")
		}
		if code, resp := h.send(r.method, r.path, unbound, nil, ""); code != 403 {
			t.Errorf("%s without a device = %d %s, want 403", r.path, code, resp)
		}
		if code, _ := h.send(r.method, r.path, unbound, map[string]string{"X-Device-ID": strangers}, strangerBody); code != 403 {
			t.Errorf("%s to a device nobody signed in on = %d, want 403", r.path, code)
		}
		if r.method == "POST" {
			// Naming the person's device without its key.
			if code, _ := h.send(r.method, r.path, unbound, map[string]string{"X-Device-ID": own}, ""); code != 403 || holder() != "" {
				t.Errorf("%s without the device's key = %d, held by %q", r.path, code, holder())
			}
		}
		// What the released apps send, also since before tokens named a device.
		for _, tok := range []string{bound, unbound} {
			code, resp := h.send(r.method, r.path, tok, map[string]string{"X-Device-ID": own}, body)
			if code != 200 || !strings.Contains(open(resp), r.holds) {
				t.Errorf("%s in the app = %d %s", r.path, code, resp)
			}
		}
	}
	if n := h.count("SELECT COUNT(*) FROM audit_logs WHERE action='openvpn.config.download' AND actor_user_id=? AND target_id=? AND target_label='Office'", u, ovpn); n != 2 {
		t.Errorf("%d audit rows for 2 OpenVPN downloads", n)
	}

	// The switch for clients that have trouble with bound tokens opens nothing.
	h.db.MustExec("INSERT INTO settings (`key`, `value`) VALUES ('device_binding', 'off')")
	for _, r := range routes[:3] {
		if code, _ := h.send(r.method, r.path, bound, nil, ""); code != 403 {
			t.Errorf("%s with binding off and no device = %d, want 403", r.path, code)
		}
		if code, _ := h.send(r.method, r.path, bound, map[string]string{"X-Device-ID": strangers}, ""); code != 403 {
			t.Errorf("%s with binding off, to a stranger's device = %d, want 403", r.path, code)
		}
		if code, _ := h.send(r.method, r.path, bound, map[string]string{"X-Device-ID": own}, ""); code != 200 {
			t.Errorf("%s with binding off in the app = %d, want 200", r.path, code)
		}
	}
}

// A users.manage delegate who can't change an account can't take its devices or
// stored profiles away either.
func TestDelegatesCannotRemoveItemsOfStrongerAccounts(t *testing.T) {
	h := newHarness(t)
	delegate := h.user("helper", false, "pw")
	h.member(delegate, h.role("helpdesk", auth.PermUsersManage))
	boss := h.user("boss", true, "pw")
	plain := h.user("plain", false, "pw")
	for _, tc := range []struct {
		who, owner string
		want       int
	}{
		{"a full admin's", boss, 403}, {"an ordinary user's", plain, 200}, {"their own", delegate, 200},
	} {
		device, _, _ := h.device(tc.owner)
		config := uuid.New().String()
		h.db.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, 'c', x'00')", config, tc.owner)
		if code, _ := h.call("DELETE", "/api/v1/admin/installations/"+device, delegate, nil); code != tc.want {
			t.Errorf("revoking %s device = %d, want %d", tc.who, code, tc.want)
		}
		if code, _ := h.call("DELETE", "/api/v1/admin/user-configs/"+config, delegate, nil); code != tc.want {
			t.Errorf("deleting %s profile = %d, want %d", tc.who, code, tc.want)
		}
		if n := h.count("SELECT COUNT(*) FROM installations WHERE id=? AND is_active=1", device); (n == 1) != (tc.want == 403) {
			t.Errorf("%s device: active=%d", tc.who, n)
		}
	}
	unclaimed, _, _ := h.device("")
	h.expect(200, "DELETE", "/api/v1/admin/installations/"+unclaimed, delegate, nil)
	h.expect(404, "DELETE", "/api/v1/admin/user-configs/"+uuid.New().String(), delegate, nil)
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
	h.expect(200, "PUT", path, admin, map[string]any{"name": "Corp", "config": base64.StdEncoding.EncodeToString([]byte("client\n# \xff\xfe\n"))})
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
	tok, err := auth.IssueToken(u, name, false, auth.TokenBinding{Version: h.tokenVersion(u)}, testJWTSecret, time.Hour)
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

func (h *harness) tokenVersion(userID string) int {
	var v int
	_ = h.db.Get(&v, "SELECT token_version FROM users WHERE id=?", userID)
	return v
}

// send issues a request with an explicit token and headers.
func (h *harness) send(method, path, token string, header map[string]string, body string) (int, string) {
	h.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.10:5000"
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

func (h *harness) issue(userID string, binding auth.TokenBinding) string {
	h.t.Helper()
	var name string
	var isAdmin bool
	if err := h.db.QueryRow("SELECT username, is_admin FROM users WHERE id=?", userID).Scan(&name, &isAdmin); err != nil {
		h.t.Fatal(err)
	}
	tok, err := auth.IssueToken(userID, name, isAdmin, binding, testJWTSecret, time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

// C18: changing a credential ends tokens issued before, but not the session
// that made the change.
func TestC18CredentialChangeEndsOlderTokens(t *testing.T) {
	h := newHarness(t)
	u := h.user("rotator", false, "old-password")
	stolen := h.issue(u, auth.TokenBinding{})

	code, resp := h.send("POST", "/api/v1/auth/change-password", stolen, nil, `{"current_password":"old-password","new_password":"new-password-1"}`)
	if code != 200 {
		t.Fatalf("change-password = %d %s", code, resp)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil || out.Token == "" {
		t.Fatalf("no fresh token in %s", resp)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", stolen, nil, ""); code != 401 {
		t.Errorf("old token after a password change = %d, want 401", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", out.Token, nil, ""); code != 200 {
		t.Errorf("fresh token = %d, want 200", code)
	}

	admin := h.user("resetter", true, "pw")
	h.expect(200, "PUT", "/api/v1/admin/users/"+u, admin, map[string]string{"password": "reset-by-admin"})
	if code, _ := h.send("GET", "/api/v1/auth/me", out.Token, nil, ""); code != 401 {
		t.Errorf("token after an admin reset = %d, want 401", code)
	}
}

func TestC18LogoutEndsTheToken(t *testing.T) {
	h := newHarness(t)
	u := h.user("leaver", false, "pw")
	one := h.issue(u, auth.TokenBinding{})
	time.Sleep(1100 * time.Millisecond) // a different iat, so a different token
	two := h.issue(u, auth.TokenBinding{})

	if code, resp := h.send("POST", "/api/v1/auth/logout", one, nil, ""); code != 200 {
		t.Fatalf("logout = %d %s", code, resp)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", one, nil, ""); code != 401 {
		t.Errorf("token after logout = %d, want 401", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", two, nil, ""); code != 200 {
		t.Errorf("the user's other token after logout = %d, want 200", code)
	}
	if code, _ := h.send("POST", "/api/v1/auth/logout", two, nil, `{"everywhere":true}`); code != 200 {
		t.Fatalf("logout everywhere = %d", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", two, nil, ""); code != 401 {
		t.Errorf("token after logout everywhere = %d, want 401", code)
	}
}

// C8: a device-bound token is useless away from its device or after revocation.
func TestC8TokenIsBoundToItsDevice(t *testing.T) {
	h := newHarness(t)
	u := h.user("devuser", false, "pw")
	admin := h.user("devadmin", true, "pw")
	serverPriv, serverPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.New().String()
	h.db.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, is_active)
		VALUES (?, 'phone', ?, ?, ?, 1)`, device, clientPub, h.sealDevice(device, serverPriv), serverPub)
	key, err := devcrypto.DeriveSharedKey(clientPriv, serverPub)
	if err != nil {
		t.Fatal(err)
	}

	// A login that proves it holds the device's key gets a token bound to it.
	seal := func(plain string) string {
		ct, err := devcrypto.Encrypt(key, []byte(plain), []byte(device))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"ct": ct})
		return string(b)
	}
	code, resp := h.send("POST", "/api/v1/auth/login", "", map[string]string{"X-Device-ID": device}, seal(`{"username":"devuser","password":"pw"}`))
	if code != 200 {
		t.Fatalf("encrypted login = %d %s", code, resp)
	}
	var env struct {
		CT string `json:"ct"`
	}
	if err := json.Unmarshal([]byte(resp), &env); err != nil {
		t.Fatal(err)
	}
	plain, err := devcrypto.Decrypt(key, env.CT, []byte(device))
	if err != nil {
		t.Fatal(err)
	}
	var login struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(plain, &login); err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ParseToken(login.Token, testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	if claims.DeviceID != device {
		t.Fatalf("token bound to %q, want the device", claims.DeviceID)
	}

	// Just naming a device, without its key, proves nothing.
	if code, _ := h.send("POST", "/api/v1/auth/login", "", map[string]string{"X-Device-ID": device}, `{"username":"devuser","password":"pw"}`); code == 200 {
		t.Error("plain login naming a device was accepted")
	}

	withDevice := map[string]string{"X-Device-ID": device}
	if code, resp := h.send("GET", "/api/v1/auth/me", login.Token, withDevice, ""); code != 200 {
		t.Errorf("from its device = %d %s, want 200", code, resp)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", login.Token, nil, ""); code != 401 {
		t.Errorf("without the device header = %d, want 401", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", login.Token, map[string]string{"X-Device-ID": uuid.New().String()}, ""); code != 401 {
		t.Errorf("from another device = %d, want 401", code)
	}

	// The admin switch, for a client that has trouble with it.
	h.db.MustExec("INSERT INTO settings (`key`, `value`) VALUES ('device_binding', 'off')")
	if code, _ := h.send("GET", "/api/v1/auth/me", login.Token, nil, ""); code != 200 {
		t.Errorf("with binding off = %d, want 200", code)
	}
	h.db.MustExec("DELETE FROM settings WHERE `key`='device_binding'")

	// Revocation ends it, and frees a WireGuard profile the device was holding.
	profile := uuid.New().String()
	h.db.MustExec(`INSERT INTO wireguard_profiles (id, name, config_encrypted, holder_user_id, holder_installation_id, holder_device_name, held_since, holder_seen)
		VALUES (?, 'held', x'00', ?, ?, 'phone', NOW(), NOW())`, profile, u, device)
	h.expect(200, "DELETE", "/api/v1/admin/installations/"+device, admin, nil)
	code, resp = h.send("GET", "/api/v1/auth/me", login.Token, withDevice, "")
	if code != 401 || !strings.Contains(resp, "device revoked") {
		t.Errorf("after revocation = %d %s, want 401 device revoked", code, resp)
	}
	var holder *string
	_ = h.db.Get(&holder, "SELECT holder_installation_id FROM wireguard_profiles WHERE id=?", profile)
	if holder != nil {
		t.Error("revoked device still holds a WireGuard profile")
	}
}

// C5: a passkey signs in without a password, so a session token alone can't add one.
func TestC5PasskeyEnrolmentNeedsPasswordAnd2FA(t *testing.T) {
	h := newHarness(t)
	const secret = "JBSWY3DPEHPK3PXP"
	u := h.user("passkeyuser", false, "right-password")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, secret), u)
	wa, err := auth.NewWebAuthn("vpn.example.test", "Test", "https://vpn.example.test")
	if err != nil {
		t.Fatal(err)
	}
	h.srv.wa = wa
	const path = "/api/v1/auth/passkey/register/begin"

	h.expect(400, "POST", path, u, nil)
	h.expect(401, "POST", path, u, map[string]string{"password": "wrong", "totp_code": mustCode(t, secret)})
	h.expect(401, "POST", path, u, map[string]string{"password": "right-password", "totp_code": "000000"})
	resp := h.expect(200, "POST", path, u, map[string]string{"password": "right-password", "totp_code": mustCode(t, secret)})
	if !strings.Contains(resp, `"userVerification":"required"`) {
		t.Errorf("registration doesn't require user verification: %s", resp)
	}
}

// C16: parallel guesses can't get past the limit by all checking before any is counted.
func TestC16ParallelGuessesAreCountedUpFront(t *testing.T) {
	h := newHarness(t)
	h.user("racer", false, "right-password")
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := h.send("POST", "/api/v1/auth/login", "", nil, `{"username":"racer","password":"wrong"}`)
			mu.Lock()
			got[code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if got[401] != loginLockThreshold || got[429] != 15-loginLockThreshold {
		t.Fatalf("results = %v, want %d password checks and the rest locked out", got, loginLockThreshold)
	}
}

// Codes from the ProIdentity app are checked over the network. Guesses sent
// while the first ones are still being checked must not all get through.
func TestCodeGuessesAreCountedBeforeTheyAreChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(h *harness, user string) int
	}{
		{"sign-in", func(h *harness, _ string) int {
			code, _ := h.send("POST", "/api/v1/auth/login", "", nil, `{"username":"guessed","password":"pw","totp_code":"000000"}`)
			return code
		}},
		{"turning 2FA off", func(h *harness, user string) int {
			code, _ := h.call("POST", "/api/v1/auth/totp/disable", user, map[string]string{"code": "000000"})
			return code
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			cloud := newFakeCloud(t)
			user := h.pushUser("guessed", false, "pw")
			h.db.MustExec("UPDATE users SET totp_method='proidentity' WHERE id=?", user)
			cloud.codeGate = make(chan struct{})
			var answered, refused atomic.Int32
			var wg sync.WaitGroup
			const guesses = 8
			for i := 1; i <= guesses; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if tc.send(h, user) == 429 {
						refused.Add(1)
					}
					answered.Add(1)
				}()
				// Each one is refused, or waits for its check, before the next.
				for deadline := time.Now().Add(10 * time.Second); int(answered.Load()+cloud.checking.Load()) < i; time.Sleep(5 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Errorf("guess %d got nowhere", i)
						break
					}
				}
			}
			close(cloud.codeGate)
			wg.Wait()
			if checked := cloud.checking.Load(); checked != loginLockThreshold || refused.Load() != guesses-loginLockThreshold {
				t.Fatalf("%d codes were checked and %d refused, want %d checked", checked, refused.Load(), loginLockThreshold)
			}
		})
	}
}

// The fifth attempt may still be the right one.
func TestARightCodeAfterWrongOnesWorks(t *testing.T) {
	h := newHarness(t)
	const secret = "JBSWY3DPEHPK3PXP"
	u := h.user("fumbler", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, secret), u)
	login := func(code string) int {
		got, _ := h.call("POST", "/api/v1/auth/login", "", map[string]string{"username": "fumbler", "password": "pw", "totp_code": code})
		return got
	}
	disable := func(code string) int {
		got, _ := h.call("POST", "/api/v1/auth/totp/disable", u, map[string]string{"code": code})
		return got
	}
	for i := 0; i < loginLockThreshold-1; i++ {
		if login("000000") != 401 || disable("000000") != 401 {
			t.Fatal("a wrong code was not refused")
		}
	}
	// Asking which second step there is doesn't use up the last attempt.
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "fumbler", "password": "pw"})
	if got := disable(mustCode(t, secret)); got != 200 {
		t.Errorf("turning 2FA off with the right code = %d", got)
	}
	resetTOTPUse()
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(u, secret), u)
	if got := login(mustCode(t, secret)); got != 200 {
		t.Errorf("sign-in with the right code = %d", got)
	}
}

func resetTOTPUse() {
	totpUsedMu.Lock()
	totpUsed = map[string]int64{}
	totpUsedMu.Unlock()
}

func TestLockoutStillClearsOnSuccess(t *testing.T) {
	h := newHarness(t)
	h.user("forgetful", false, "right-password")
	for i := 0; i < loginLockThreshold-1; i++ {
		h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": "forgetful", "password": "wrong"})
	}
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "forgetful", "password": "right-password"})
	for i := 0; i < loginLockThreshold-1; i++ {
		h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": "forgetful", "password": "wrong"})
	}
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "forgetful", "password": "right-password"})
}

// C10: what an attacker puts in a field must not keep the event out of the log.
func TestC10AuditRowsSurviveHostileValues(t *testing.T) {
	h := newHarness(t)
	long := strings.Repeat("a", 200)
	h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": long, "password": "x"})
	var n int
	_ = h.db.Get(&n, "SELECT COUNT(*) FROM audit_logs WHERE action='auth.login.fail'")
	if n != 1 {
		t.Errorf("failed sign-in with a long name: %d audit rows, want 1", n)
	}
	// People type their password into the name field, and the log is read by others.
	h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": "MySecretPassw0rd!", "password": "x"})
	_ = h.db.Get(&n, "SELECT COUNT(*) FROM audit_logs WHERE CONCAT_WS(' ', actor_username, target_label, error_message, detail) LIKE '%MySecret%'")
	if n != 0 {
		t.Errorf("an unknown sign-in name was logged as typed")
	}
	// The name of a disabled account is known, and admins look for it here.
	gone := h.user("leaver", false, "pw")
	h.db.MustExec("UPDATE users SET is_active=0 WHERE id=?", gone)
	for _, name := range []string{"leaver", "leaver@example.test"} {
		if body := h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": name, "password": "pw"}); !strings.Contains(body, "invalid credentials") {
			t.Errorf("a disabled account is told apart from an unknown name: %s", body)
		}
	}
	_ = h.db.Get(&n, "SELECT COUNT(*) FROM audit_logs WHERE action='auth.login.fail' AND target_label='leaver' AND error_message='account disabled'")
	if n != 2 {
		t.Errorf("%d of 2 sign-ins to a disabled account name it in the audit log", n)
	}

	h.srv.audit.Log(audit.Entry{
		Method: "POST", Path: "/x", Action: "test.badutf8", StatusCode: 200, Success: true,
		ActorUsername: "bad\xff\xfename", TargetLabel: strings.Repeat("é", 500), ErrorMessage: strings.Repeat("\xf0\x9f\x98\x80", 400),
	})
	_ = h.db.Get(&n, "SELECT COUNT(*) FROM audit_logs WHERE action='test.badutf8'")
	if n != 1 {
		t.Errorf("event with invalid UTF-8 and overlong values: %d rows, want 1", n)
	}

	// A failed sign-in to a real account names the account.
	u := h.user("target", false, "pw")
	h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": "target", "password": "wrong"})
	var actor *string
	_ = h.db.Get(&actor, "SELECT actor_user_id FROM audit_logs WHERE action='auth.login.fail' AND actor_username='target'")
	if actor == nil || *actor != u {
		t.Errorf("failed sign-in row actor = %v, want the account", actor)
	}
}

// C17: one account can't fill the table.
func TestC17StoredProfileQuota(t *testing.T) {
	h := newHarness(t)
	u := h.user("hoarder", false, "pw")
	other := h.user("neighbour", false, "pw")
	for i := 0; i < maxUserConfigs; i++ {
		h.db.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, 'c', x'00')", uuid.New().String(), u)
	}
	body := map[string]string{"name": "one more", "encrypted_content": b64("x")}
	h.expect(409, "POST", "/api/v1/user/configs", u, body)
	h.expect(200, "POST", "/api/v1/user/configs", other, body)

	// By size as well as by count.
	big := h.user("bigfiles", false, "pw")
	blob := strings.Repeat("x", maxStoredConfigBytes)
	for used := 0; used+maxStoredConfigBytes <= maxUserConfigsBytes; used += maxStoredConfigBytes {
		h.db.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, 'c', ?)", uuid.New().String(), big, []byte(blob))
	}
	h.expect(409, "POST", "/api/v1/user/configs", big, map[string]string{"name": "over", "encrypted_content": b64(blob)})
}

// A new install has no servers or resources: these must be empty lists, which
// the topology page can read, not null.
func TestTopologyOfAnEmptyInstallHasLists(t *testing.T) {
	h := newHarness(t)
	admin := h.user("topo", true, "pw")
	body := h.expect(200, "GET", "/api/v1/admin/topology", admin, nil)
	for _, key := range []string{"bundles", "people", "resources", "servers"} {
		if strings.Contains(body, `"`+key+`":null`) {
			t.Errorf("%s is null in %s", key, body)
		}
	}
}
