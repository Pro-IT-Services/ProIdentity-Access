//go:build dbtest

package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"proidentity/internal/api/admin"
	"proidentity/internal/auth"
)

// The database finds an account by its ID in capital letters or with a trailing
// space too. A delegate must not pass for someone else that way.
func TestAnotherSpellingOfOnesOwnIDIsStillOneself(t *testing.T) {
	h := newHarness(t)
	helper := h.user("helper", false, "pw")
	h.member(helper, h.role("Helpdesk", auth.PermUsersManage))
	server := h.officeServer("Office")
	for _, id := range []string{helper, strings.ToUpper(helper), helper + "%20"} {
		h.expect(403, "PUT", adminUsers+"/"+id, helper, map[string]any{"email": "helper@else.example.test"})
		h.expect(403, "POST", adminUsers+"/"+id+"/servers", helper, map[string]any{"server_id": server})
	}
	if n := h.count("SELECT COUNT(*) FROM user_server_access WHERE user_id=?", helper); n != 0 {
		t.Error("a delegate gave themselves access to a server")
	}

	// For a full admin it is their own account as well: they keep their passkeys.
	boss := h.user("boss", true, "boss-password")
	h.passkey(boss, "Boss laptop")
	h.expect(200, "PUT", adminUsers+"/"+strings.ToUpper(boss), boss, map[string]any{"password": "boss-password-2", "admin_password": "boss-password"})
	if n := h.count("SELECT COUNT(*) FROM passkeys WHERE user_id=?", boss); n != 1 {
		t.Error("an admin's own password change removed their passkeys")
	}
}

// Approvals and 2FA in the ProIdentity app follow the email, so whoever changes a
// full admin's could take the account over, with or without 2FA on it.
func TestAFullAdminsEmailNeedsConfirmation(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	other := h.user("other", true, "pw")
	for _, target := range []string{boss, other} {
		before := h.account(target)
		h.expect(401, "PUT", adminUsers+"/"+target, boss, map[string]any{"email": "intruder@example.test"})
		if h.account(target) != before {
			t.Fatal("a full admin's email was changed without confirmation")
		}
		h.expect(200, "PUT", adminUsers+"/"+target, boss, map[string]any{"email": before.Email, "first_name": "Same"})
	}
	h.expect(200, "PUT", adminUsers+"/"+other, boss, map[string]any{"email": "new@example.test", "admin_password": "boss-password"})
	user := h.user("plain", false, "pw")
	h.expect(200, "PUT", adminUsers+"/"+user, boss, map[string]any{"email": "plain2@example.test"})
}

func TestRemovingAPasskeyEndsThePersonsVPN(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "pw")
	user := h.user("holder", false, "pw")
	id, _ := h.passkey(user, "Laptop")
	var ended []string
	uh := &admin.UserHandler{DB: h.db, EndSessions: func(id string) { ended = append(ended, id) }}
	router := chi.NewRouter()
	router.Delete("/{id}/{pid}", uh.RemovePasskey)
	r := httptest.NewRequest("DELETE", "/"+user+"/"+id, nil)
	r = r.WithContext(context.WithValue(r.Context(), auth.ClaimsCtxKey, &auth.Claims{UserID: boss, Username: "boss", IsAdmin: true}))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != 200 || len(ended) != 1 || ended[0] != user {
		t.Fatalf("%d %s, ended the sessions of %v", w.Code, w.Body, ended)
	}
}

// A registration that is under way when an admin resets the account must not
// leave a passkey behind.
func TestAPasskeyIsNotSavedAfterAReset(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	user := h.user("holder", false, "pw")
	cred := func() *webauthn.Credential {
		return &webauthn.Credential{ID: []byte(uuid.New().String()), PublicKey: []byte("key")}
	}
	claims := &auth.Claims{UserID: user, Username: "holder", TokenVersion: h.tokenVersion(user)}
	if err := h.srv.storePasskey(claims, uuid.New().String(), "Before", cred()); err != nil {
		t.Fatal(err)
	}
	h.expect(200, "PUT", adminUsers+"/"+user, boss, map[string]any{"password": "new-password"})
	if err := h.srv.storePasskey(claims, uuid.New().String(), "After", cred()); !errors.Is(err, errSignedOut) {
		t.Errorf("storing after the reset = %v, want refused", err)
	}
	if n := h.count("SELECT COUNT(*) FROM passkeys WHERE user_id=?", user); n != 0 {
		t.Errorf("%d passkeys left after the reset", n)
	}
}

// Setting up a required 2FA asks for no password, as it follows the sign-in. A
// sign-in from before the requirement must not do.
func TestRequiring2FAEndsOlderSignInsThatStillHaveToSetItUp(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	never := h.user("never", false, "pw")
	h.db.MustExec("UPDATE users SET setup_complete=0 WHERE id=?", never)
	off := h.user("turned-off", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(off, confirmSecret), off)
	h.expect(200, "POST", "/api/v1/auth/totp/disable", off, map[string]string{"code": mustCode(t, confirmSecret)})
	done := h.user("done", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(done, confirmSecret), done)

	before := map[string]int{}
	for _, id := range []string{boss, never, off, done} {
		before[id] = h.tokenVersion(id)
	}
	// Not by an admin without 2FA: they might not be able to set it up either,
	// and then nobody could turn it off again.
	on := map[string]string{"require_2fa": "true", "admin_password": "boss-password"}
	h.expect(409, "PUT", "/api/v1/admin/settings", boss, on)
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=?, setup_complete=1 WHERE id=?", h.sealTOTP(boss, confirmSecret), boss)
	h.expect(200, "PUT", "/api/v1/admin/settings", boss, map[string]string{"require_2fa": "true", "admin_totp_code": mustCode(t, confirmSecret)})
	for id, want := range map[string]int{boss: 0, never: 1, off: 1, done: 0} {
		if got := h.tokenVersion(id) - before[id]; got != want {
			t.Errorf("sign-ins of %s ended %d times, want %d", id, got, want)
		}
	}
	// Saving the same again signs nobody out.
	h.expect(200, "PUT", "/api/v1/admin/settings", boss, map[string]string{"require_2fa": "true"})
	if got := h.tokenVersion(never) - before[never]; got != 1 {
		t.Error("saving an unchanged setting signed people out")
	}
}

// The same for every other change of one's own credentials: a request that was
// already on its way must neither undo a reset nor end up with a valid token.
func TestAResetWinsOverAChangeOnItsWay(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	user := h.user("person", false, "pw")
	stale := &auth.Claims{UserID: user, Username: "person", TokenVersion: h.tokenVersion(user)}
	h.expect(200, "PUT", adminUsers+"/"+user, boss, map[string]any{"password": "reset-password"})
	before := h.account(user)
	for _, set := range []string{"password_hash='x'", "totp_enabled=1, totp_secret='x'", ""} {
		w := httptest.NewRecorder()
		if token, ok := h.srv.changeOwnCredentials(w, stale, "failed", set); ok || token != "" || w.Code != 401 {
			t.Errorf("%q after the reset: %d, token %v", set, w.Code, token != "")
		}
	}
	if h.account(user) != before {
		t.Error("a request on its way changed the account after the reset")
	}
	now := &auth.Claims{UserID: user, Username: "person", TokenVersion: before.Version}
	if token, ok := h.srv.changeOwnCredentials(httptest.NewRecorder(), now, "failed", ""); !ok || token == "" || h.tokenVersion(user) != before.Version+1 {
		t.Error("a change with a valid sign-in was refused")
	}
}

func TestOnlyTheHolderReleasesAWireGuardProfile(t *testing.T) {
	h := newHarness(t)
	holder, other := h.user("holder", false, "pw"), h.user("other", false, "pw")
	device := uuid.New().String()
	profile := uuid.New().String()
	h.db.MustExec("INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id) VALUES (?, 'PC', '', '', '', ?)", device, holder)
	h.db.MustExec(`INSERT INTO wireguard_profiles (id, name, config_encrypted, holder_user_id, holder_installation_id, holder_device_name, held_since, holder_seen)
		VALUES (?, 'Branch', '', ?, ?, 'PC', NOW(), NOW() - INTERVAL 60 SECOND)`, profile, holder, device)
	for _, id := range []string{holder, other} {
		h.db.MustExec("INSERT INTO wireguard_profile_assignments (id, profile_id, user_id) VALUES (?, ?, ?)", uuid.New().String(), profile, id)
	}
	call := func(user, action string) {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("X-Device-ID", device)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", profile)
		ctx := context.WithValue(r.Context(), auth.ClaimsCtxKey, &auth.Claims{UserID: user})
		r = r.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rc))
		if action == "release" {
			h.srv.handleReleaseWGProfile(httptest.NewRecorder(), r)
		} else {
			h.srv.handleHeartbeatWGProfile(httptest.NewRecorder(), r)
		}
	}
	held := func() int {
		return h.count("SELECT COUNT(*) FROM wireguard_profiles WHERE id=? AND holder_user_id=?", profile, holder)
	}
	fresh := func() int {
		return h.count("SELECT COUNT(*) FROM wireguard_profiles WHERE id=? AND holder_seen > NOW() - INTERVAL 30 SECOND", profile)
	}
	call(other, "heartbeat")
	if fresh() != 0 {
		t.Error("someone else kept the profile alive")
	}
	call(other, "release")
	if held() != 1 {
		t.Fatal("someone else released the profile")
	}
	if call(holder, "heartbeat"); fresh() != 1 {
		t.Error("the holder's heartbeat didn't count")
	}
	if call(holder, "release"); held() != 0 {
		t.Error("the holder couldn't release the profile")
	}
}

// Apps up to 0.7.36 repeat a DELETE until it succeeds, so a session that is gone
// already has to count as ended.
func TestEndingASessionThatIsGoneSucceeds(t *testing.T) {
	h := newHarness(t)
	user, other := h.user("person", false, "pw"), h.user("other", false, "pw")
	h.expect(200, "DELETE", "/api/v1/sessions/"+uuid.New().String(), user, nil)
	id := uuid.New().String()
	h.db.MustExec("INSERT INTO sessions (id, user_id, client_public_key, assigned_ip) VALUES (?, ?, 'k', '10.99.0.9')", id, other)
	h.expect(404, "DELETE", "/api/v1/sessions/"+id, user, nil)
	if h.count("SELECT COUNT(*) FROM sessions WHERE id=?", id) != 1 {
		t.Error("someone else's session was ended")
	}
}
