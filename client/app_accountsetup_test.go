package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wg-client/internal/managed"
)

func TestQRDataURL(t *testing.T) {
	u, err := qrDataURL("otpauth://totp/ProIdentity:alice?secret=JBSWY3DPEHPK3PXP&issuer=ProIdentity")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, "data:image/png;base64,iVBORw0KGgo") {
		t.Fatalf("not a PNG data URL: %.40s", u)
	}
}

// A sign-in that needs setup keeps the session but doesn't count as signed in,
// and keeps the sign-in password only when the password step is due.
func TestLoginWithSetupRequired(t *testing.T) {
	a := &App{mSettings: &managed.Settings{Token: "t"}}
	a.mMu.Lock()
	r := a.finishLoginLocked(&managed.LoginResponse{
		Token: "t", Username: "alice", SetupRequired: true,
		Setup: &managed.SetupNeeds{Password: true, TwoFactor: true, Method: "totp"},
	}, "temp-pass", nil)
	if !r.SetupRequired || r.Setup == nil || !r.Setup.TwoFactor {
		t.Fatalf("result = %+v", r)
	}
	s := a.ManagedGetSettings()
	if s.LoggedIn || !s.SetupRequired {
		t.Fatalf("settings: logged_in=%v setup_required=%v", s.LoggedIn, s.SetupRequired)
	}
	if a.mSetupPassword != "temp-pass" {
		t.Fatalf("sign-in password not kept for the password step")
	}

	a.mMu.Lock()
	a.finishLoginLocked(&managed.LoginResponse{Token: "t", SetupRequired: true, Setup: &managed.SetupNeeds{TwoFactor: true}}, "pw", nil)
	if a.mSetupPassword != "" {
		t.Fatalf("password kept although no password step is due")
	}

	a.mMu.Lock()
	a.finishLoginLocked(&managed.LoginResponse{Token: "t"}, "pw", nil)
	if s := a.ManagedGetSettings(); !s.LoggedIn || s.SetupRequired || a.mSetupPassword != "" {
		t.Fatalf("normal sign-in: %+v pw=%q", s, a.mSetupPassword)
	}
}

// The password step uses the sign-in password, stores the new token and then
// forgets the password.
func TestSetupChangePasswordUsesSignInPassword(t *testing.T) {
	var gotCurrent string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/change-password" {
			http.NotFound(w, r)
			return
		}
		var b struct {
			Current string `json:"current_password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		gotCurrent = b.Current
		_, _ = w.Write([]byte(`{"ok":true,"token":"new-token"}`))
	}))
	defer ts.Close()

	useTempUserConfig(t) // Save writes settings and the token under the temp config dir
	a := &App{mSettings: &managed.Settings{ServerURL: ts.URL, Token: "old"}, mClient: managed.NewClient(ts.URL, "old")}
	a.mSetupPending = true
	a.mSetupPassword = "temp-pass"

	if err := a.ManagedSetupChangePassword("", "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := a.ManagedSetupChangePassword("", "temp-pass"); err == nil {
		t.Fatal("unchanged password accepted")
	}
	if err := a.ManagedSetupChangePassword("", "a-new-password"); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if gotCurrent != "temp-pass" {
		t.Errorf("current_password sent = %q", gotCurrent)
	}
	if a.mSettings.Token != "new-token" || a.mClient.Token != "new-token" {
		t.Errorf("token not replaced: settings=%q client=%q", a.mSettings.Token, a.mClient.Token)
	}
	if a.mSetupPassword != "" {
		t.Error("sign-in password not cleared")
	}
}
