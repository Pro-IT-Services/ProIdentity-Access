package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"wg-client/internal/managed"
	"wg-client/internal/secretstore"
)

// savedFor returns the IDs of the profiles that something is saved for to connect them.
func savedFor(t *testing.T) string {
	t.Helper()
	names, err := secretstore.Names()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range names {
		for _, saved := range []string{ovpnPwKey(""), ovpnUserKey(""), ovpnKeyPassKey("")} {
			if id, ok := strings.CutPrefix(name, saved); ok {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return strings.Join(slices.Compact(ids), " ")
}

// passwordApp is signed in as anna, who had the password remembered for the assigned
// profile o1 and for one she imported, whose ID is returned. An earlier version of the
// app did it for "gone", which isn't assigned to her any more.
func passwordApp(t *testing.T) (*App, *profileServer, string) {
	t.Helper()
	a, _, srv := profileApp(t)
	own, err := a.ImportOpenVPNProfile("Home", "dev tun\nauth-user-pass", false)
	if err != nil {
		t.Fatal(err)
	}
	for id, source := range map[string]string{"o1": "assigned", own.ID: "local"} {
		if _, err := a.ManagedConnectOpenVPN(id, source, "anna", "secret", "", "", "phrase", true); err != nil {
			t.Fatal(err)
		}
	}
	part := ovpnPwKey(own.ID) + ".0a1b.0" // of a long password, on macOS
	for _, name := range []string{ovpnPwKey("gone"), ovpnUserKey("gone"), ovpnKeyPassKey("gone"), part} {
		if err := secretstore.Put(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.mSettings.Save(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(savedFor(t)); len(got) != 4 {
		t.Fatalf("saved for %s", got)
	}
	return a, srv, own.ID
}

// onlyOwn is what savedFor returns when only what belongs to the profile own is left.
func onlyOwn(own string) string { return own + " " + own + ".0a1b.0" }

// restart is the app after it was closed and opened again. An unregistered device, as
// here, isn't signed in again by itself.
func restart(t *testing.T, a *App) *App {
	t.Helper()
	next := NewApp()
	next.client.Dial, next.mClient = a.client.Dial, a.mClient
	t.Cleanup(next.client.Close)
	return next
}

// Passwords of assigned profiles go with the person, not only when the sign-in runs out.
// The own ones stay.
func TestPasswordsOfAssignedProfilesGoWithThePerson(t *testing.T) {
	signIn := func(name string) func(*App, string) error {
		return func(a *App, _ string) error { _, err := a.ManagedLogin(name, "x", ""); return err }
	}
	runOut := func(a *App, _ string) error { a.softLogout(a.mClient); return nil }
	refused := func(signIn func(*App) error) func(*App, string) error {
		return func(a *App, _ string) error {
			if signIn(a) == nil {
				return errors.New("the server refused it")
			}
			return nil
		}
	}
	withPassword := func(a *App) error { _, err := a.ManagedLogin("anna", "x", ""); return err }
	withPush := func(a *App) error { _, err := a.ManagedLoginWithPush("anna", "x", "p1"); return err }
	for name, c := range map[string]struct {
		steps   []func(a *App, other string) error
		refuses string       // what the server says to a sign-in
		during  func(a *App) // what happens while it is asked
		stay    bool
	}{
		"signed out":          {steps: []func(*App, string) error{func(a *App, _ string) error { return a.ManagedLogout() }}},
		"server changed":      {steps: []func(*App, string) error{(*App).ManagedSaveServerURL}},
		"registered":          {steps: []func(*App, string) error{func(a *App, other string) error { return a.ManagedRegisterDevice(other, "PC") }}},
		"device removed":      {steps: []func(*App, string) error{func(a *App, _ string) error { a.handleRevoked(a.mClient); return nil }}},
		"someone else":        {steps: []func(*App, string) error{signIn("ben")}},
		"ran out":             {steps: []func(*App, string) error{runOut}, stay: true},
		"ran out, same again": {steps: []func(*App, string) error{runOut, signIn("anna")}, stay: true},
		"ran out, then ben":   {steps: []func(*App, string) error{runOut, signIn("ben")}},
		"ran out, then away":  {steps: []func(*App, string) error{runOut, (*App).ManagedSaveServerURL}},
		// The app hears that the device was removed only at the next sign-in.
		"ran out, then removed":             {steps: []func(*App, string) error{runOut, refused(withPassword)}, refuses: "device revoked"},
		"ran out, then removed, push":       {steps: []func(*App, string) error{runOut, refused(withPush)}, refuses: "device revoked"},
		"ran out, then unknown":             {steps: []func(*App, string) error{runOut, refused(withPassword)}, refuses: "unknown device"},
		"ran out, then a wrong password":    {steps: []func(*App, string) error{runOut, refused(withPassword)}, refuses: "invalid credentials", stay: true},
		"ran out, and registered meanwhile": {steps: []func(*App, string) error{runOut, refused(withPassword)}, refuses: "device revoked", during: func(a *App) { a.mSettings.DeviceID = "d3" }, stay: true},
		"ran out, and moved meanwhile":      {steps: []func(*App, string) error{runOut, refused(withPassword)}, refuses: "device revoked", during: func(a *App) { a.mSettings.ServerURL = "https://other.example" }, stay: true},
	} {
		for _, restarted := range []bool{false, true} {
			a, srv, own := passwordApp(t)
			before := savedFor(t)
			srv.before = func(call string) {
				if call == "POST /auth/login" && c.during != nil {
					a.mMu.Lock()
					defer a.mMu.Unlock()
					c.during(a)
				}
			}
			srv.refuse = func(call string) (int, string) {
				if call == "POST /auth/login" && c.refuses != "" {
					return 401, c.refuses
				}
				return 0, ""
			}
			other := httptest.NewServer(&profileServer{importOK: true})
			for _, step := range c.steps {
				if restarted {
					a = restart(t, a)
				}
				if err := step(a, other.URL); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			other.Close()
			want := onlyOwn(own)
			if c.stay {
				want = before
			}
			if got := savedFor(t); got != want {
				t.Errorf("%s, restarted %v: saved for %q, want %q", name, restarted, got, want)
			}
		}
	}
}

// Each user of the computer has a store of their own. (On macOS it is the login
// keychain, which has no stand-in here.)
func TestPasswordsOfAnotherUserOfTheComputer(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the tests keep secrets in memory here")
	}
	passwordApp(t)
	theirs, before := os.Getenv("APPDATA"), savedFor(t)
	a, _, own := passwordApp(t)
	if os.Getenv("APPDATA") == theirs {
		t.Fatal("the same user")
	}
	if err := a.ManagedLogout(); err != nil || savedFor(t) != onlyOwn(own) {
		t.Errorf("saved for %s (%v)", savedFor(t), err)
	}
	if err := removeUserData(false); err != nil || savedFor(t) != "" {
		t.Errorf("after an uninstall: %s (%v)", savedFor(t), err)
	}
	t.Setenv("APPDATA", theirs)
	if got := savedFor(t); got != before {
		t.Errorf("the other user has %q, had %q", got, before)
	}
}

// Up to 0.7.38 signing out left them. The app takes care of that when it starts.
func TestPasswordsLeftByAnEarlierVersion(t *testing.T) {
	for _, c := range []struct {
		name     string
		settings func(a *App) error
		stay     bool
	}{
		{"signed out", func(a *App) error { a.mSettings.Username, a.mSettings.Token = "", ""; return a.mSettings.Save() }, false},
		{"signed in", func(a *App) error { return a.mSettings.Save() }, true},
		{"the sign-in ran out", func(a *App) error { a.mSettings.Token = ""; return a.mSettings.Save() }, true},
		{"unreadable", func(a *App) error {
			path := filepath.Join(managed.DataDir(), "managed.json")
			_ = os.Remove(path)
			return os.MkdirAll(path, 0o700)
		}, true},
	} {
		a, _, own := passwordApp(t)
		before := savedFor(t)
		if err := c.settings(a); err != nil {
			t.Fatal(err)
		}
		restart(t, a)
		want := onlyOwn(own)
		if c.stay {
			want = before
		}
		if got := savedFor(t); got != want {
			t.Errorf("%s: saved for %q, want %q", c.name, got, want)
		}
	}
}

// Another program can have a password's file open just when somebody else signs in, so
// that Windows doesn't delete it. They must not get to use it, and it goes later.
func TestPasswordInUseWhenSomeoneElseSignsIn(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows doesn't delete a file that is open")
	}
	a, _, own := passwordApp(t)
	secrets := filepath.Join(managed.DataDir(), "secrets")
	var inUse []*os.File
	for _, id := range []string{"o1", "gone"} {
		f, err := os.Open(filepath.Join(secrets, ovpnPwKey(id)+".bin"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		inUse = append(inUse, f)
	}
	if _, err := a.ManagedLogin("ben", "x", ""); err != nil {
		t.Fatal(err)
	}
	if got := savedFor(t); got != onlyOwn(own) {
		t.Errorf("ben has what is saved for %q", got)
	}
	for _, f := range inUse {
		f.Close()
	}
	if a = restart(t, a); a.mSettings.Username != "ben" {
		t.Fatalf("signed in as %q", a.mSettings.Username)
	}
	files, err := os.ReadDir(secrets)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f.Name(), "o1") || strings.Contains(f.Name(), "gone") {
			t.Errorf("%s is still there", f.Name())
		}
	}
}

// Signing out while a connection comes up whose password is to be remembered: at any
// moment from when the server is asked for the profile, a bit later in each round.
func TestRememberingOvertakenBySigningOut(t *testing.T) {
	a, srv, own := passwordApp(t)
	mc := a.mClient
	for i := range 150 {
		// So that there is something to read between asking the server and saving.
		for _, name := range []string{ovpnPwKey("o1"), ovpnUserKey("o1")} {
			if err := secretstore.Put(name, []byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan struct{})
		srv.before = func(call string) {
			if strings.HasPrefix(call, "GET /openvpn/profiles/") {
				go func() {
					defer close(done)
					for start := time.Now(); time.Since(start) < time.Duration(i)*10*time.Microsecond; { // sleeping isn't as exact
					}
					a.mMu.Lock()
					defer a.mMu.Unlock()
					a.endSignInLocked(false)
				}()
			}
		}
		_, _ = a.ManagedConnectOpenVPN("o1", "assigned", "", "", "", "", "phrase", true)
		<-done
		if got := savedFor(t); got != onlyOwn(own) {
			t.Fatalf("round %d: saved for %q", i, got)
		}
		a.mMu.Lock()
		a.mClient = mc
		a.mMu.Unlock()
	}
}

func TestDeletingAProfileDeletesItsPassword(t *testing.T) {
	a, _, own := passwordApp(t)
	if runtime.GOOS == "windows" {
		// While another program has the password's file open, it can't be deleted.
		f, err := os.Open(filepath.Join(managed.DataDir(), "secrets", ovpnPwKey(own)+".bin"))
		if err != nil {
			t.Fatal(err)
		}
		err = a.DeleteLocalOpenVPNProfile(own)
		f.Close()
		if err == nil || len(loadLocalOVPNIndex()) != 1 {
			t.Errorf("the profile is gone, but its password isn't (%v)", err)
		}
	}
	if err := a.DeleteLocalOpenVPNProfile(own); err != nil || len(loadLocalOVPNIndex()) != 0 {
		t.Error(err)
	}
	for _, name := range []string{ovpnCfgKey(own), ovpnPwKey(own), ovpnUserKey(own), ovpnKeyPassKey(own)} {
		if hasSecret(name) {
			t.Errorf("%s is still stored", name)
		}
	}
}

func TestForgetOpenVPNPassword(t *testing.T) {
	a, _, own := passwordApp(t)
	if err := a.ForgetOpenVPNPassword("o1"); err != nil {
		t.Error(err)
	}
	if got := savedFor(t); strings.Contains(got, "o1") || !strings.Contains(got, own) || !strings.Contains(got, "gone") {
		t.Errorf("saved for %s", got)
	}
}
