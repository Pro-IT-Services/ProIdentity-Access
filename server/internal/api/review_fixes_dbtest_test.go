//go:build dbtest

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"proidentity/internal/auth"
	"proidentity/internal/devcrypto"
)

// A token refreshed earlier is the same sign-in: logging out ends it too. A
// thief holding an older copy would otherwise keep access until it expires.
func TestLogoutEndsTokensFromBeforeARefresh(t *testing.T) {
	h := newHarness(t)
	u := h.user("refresher", false, "pw")
	before := h.issue(u, auth.TokenBinding{})
	other := h.issue(u, auth.TokenBinding{}) // another sign-in of the same user

	claims, err := auth.ParseToken(before, testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	claims.IssuedAt.Time = time.Now().Add(-2 * time.Hour)
	after, refreshed, err := auth.RefreshIfNeeded(claims, testJWTSecret, time.Hour, 0)
	if err != nil || !refreshed {
		t.Fatalf("refresh: %v %v", refreshed, err)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", before, nil, ""); code != 200 {
		t.Fatalf("older token before logout = %d, want 200", code)
	}

	if code, resp := h.send("POST", "/api/v1/auth/logout", after, nil, ""); code != 200 {
		t.Fatalf("logout = %d %s", code, resp)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", after, nil, ""); code != 401 {
		t.Errorf("token used to log out = %d, want 401", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", before, nil, ""); code != 401 {
		t.Errorf("token from before the refresh = %d, want 401", code)
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", other, nil, ""); code != 200 {
		t.Errorf("another sign-in = %d, want 200", code)
	}
}

// Another spelling of a revoked token's signature must not count as a new token.
func TestAlteredSpellingOfARevokedTokenIsRefused(t *testing.T) {
	h := newHarness(t)
	u := h.user("speller", false, "pw")
	tok := h.issue(u, auth.TokenBinding{})
	if code, _ := h.send("POST", "/api/v1/auth/logout", tok, nil, ""); code != 200 {
		t.Fatal("logout failed")
	}
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" {
		altered := tok[:len(tok)-1] + string(c)
		if code, _ := h.send("GET", "/api/v1/auth/me", altered, nil, ""); code != 401 {
			t.Errorf("last character %q = %d, want 401", c, code)
		}
	}
}

// A copied device-bound token, with the did read out of it, has no device key:
// without a body to decrypt, nothing shows that. Admin and passkey changes stay
// closed to it; a user's own web sign-in has no device and isn't affected.
func TestBoundTokenWithoutDeviceKeyCantDoAdminOrPasskeyChanges(t *testing.T) {
	h := newHarness(t)
	admin := h.user("boundadmin", true, "pw")
	victim := h.user("boundvictim", false, "pw")
	_, clientPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, serverPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.New().String()
	h.db.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, is_active)
		VALUES (?, 'phone', ?, ?, ?, ?, 1)`, device, clientPub, h.sealDevice(device, serverPriv), serverPub, admin)
	bound := h.issue(admin, auth.TokenBinding{DeviceID: device})
	header := map[string]string{"X-Device-ID": device}

	for _, path := range []string{
		"/api/v1/auth/passkeys/" + uuid.New().String(),
		"/api/v1/admin/users/" + victim,
		"/api/v1/admin/installations/" + device,
	} {
		if code, resp := h.send("DELETE", path, bound, header, ""); code != 403 {
			t.Errorf("DELETE %s = %d %s, want 403", path, code, resp)
		}
	}
	var n int
	if err := h.db.Get(&n, "SELECT COUNT(*) FROM users WHERE id=?", victim); err != nil || n != 1 {
		t.Fatalf("victim gone: %d %v", n, err)
	}

	// Reading is unaffected: the reply is encrypted to the device.
	if code, _ := h.send("GET", "/api/v1/auth/me", bound, header, ""); code != 200 {
		t.Errorf("GET with a bound token = %d, want 200", code)
	}
	// The same admin signed in on the web, with no device.
	web := h.issue(admin, auth.TokenBinding{})
	if code, resp := h.send("DELETE", "/api/v1/auth/passkeys/"+uuid.New().String(), web, nil, ""); code == 403 {
		t.Errorf("web sign-in refused: %s", resp)
	}
}

func TestPasswordChecksAreLimitedAndSeparateFromConnecting(t *testing.T) {
	h := newHarness(t)
	u := h.user("guessed", false, "real-password")
	tok := h.issue(u, auth.TokenBinding{})

	last := 0
	for i := 0; i < 8; i++ {
		last, _ = h.send("POST", "/api/v1/auth/change-password", tok, nil, `{"current_password":"wrong","new_password":"new-password-1"}`)
	}
	if last != 429 {
		t.Fatalf("after 8 wrong passwords = %d, want 429", last)
	}
	// Even the right one now waits.
	if code, _ := h.send("POST", "/api/v1/auth/change-password", tok, nil, `{"current_password":"real-password","new_password":"new-password-1"}`); code != 429 {
		t.Errorf("right password during the lock = %d, want 429", code)
	}
	if _, locked := loginLocked(secondFactorKey(u)); locked {
		t.Error("wrong passwords locked the 2FA attempts used to connect")
	}

	// Passkey registration counts passwords the same way, and leaves 2FA alone.
	other := h.user("guessed2", false, "real-password")
	otherTok := h.issue(other, auth.TokenBinding{})
	for i := 0; i < 8; i++ {
		last, _ = h.send("POST", "/api/v1/auth/passkey/register/begin", otherTok, nil, `{"password":"wrong"}`)
	}
	if last != 429 {
		t.Fatalf("passkey begin after 8 wrong passwords = %d, want 429", last)
	}
	if _, locked := loginLocked(secondFactorKey(other)); locked {
		t.Error("wrong passwords at passkey registration locked connecting")
	}
}

func TestRetentionNeedsAFullAdminAndHasAFloor(t *testing.T) {
	h := newHarness(t)
	role := h.role("settings", auth.PermSystemSettings)
	delegate := h.user("purger", false, "pw")
	h.member(delegate, role)
	admin := h.user("keeper", true, "admin-pw")

	for _, key := range []string{
		"retention_audit_days", "retention_connection_events_days",
		"retention_traffic_days", "retention_denials_days", "retention_unclaimed_device_days",
	} {
		h.expect(403, "PUT", "/api/v1/admin/settings", delegate, map[string]string{key: "365"})
		h.expect(401, "PUT", "/api/v1/admin/settings", admin, map[string]string{key: "365"})
		h.expect(400, "PUT", "/api/v1/admin/settings", admin, map[string]string{key: "1", "admin_password": "admin-pw"})
		h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{key: "365", "admin_password": "admin-pw"})
		h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{key: "0", "admin_password": "admin-pw"})
	}
	h.expect(400, "PUT", "/api/v1/admin/settings", admin, map[string]string{"retention_audit_days": "7", "admin_password": "admin-pw"})
	if !strings.Contains(h.expect(200, "GET", "/api/v1/admin/settings", admin, nil), "retention_audit_days") {
		t.Error("setting not listed")
	}
}
