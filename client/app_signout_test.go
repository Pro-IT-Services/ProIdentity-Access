package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/managed"
)

// connectedApp has one of each: a VPN session, an assigned profile and a shared one,
// and "home", which is only on this device. All are connected, and two OpenVPN profiles
// from before the app was restarted: an assigned one and one the person imported.
func connectedApp(t *testing.T) (*App, *profileService, *profileServer) {
	t.Helper()
	a, svc, srv := profileApp(t)
	svc.add("home", ipc.StatusConnected, testProfile)
	if err := a.ConnectTunnel(shared(t, a, srv, "p1")); err != nil {
		t.Fatal(err)
	}
	if err := a.ConnectTunnel(wgpPrefix + "w1"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ManagedConnectServer("srv", "Office VPN", ""); err != nil {
		t.Fatal(err)
	}
	if svc.count() != 4 || len(shown(t, a)) != 4 {
		t.Fatalf("%d tunnels, list %v", svc.count(), shown(t, a))
	}
	svc.openVPN = []string{"assigned:o1", "local:o2"}
	return a, svc, srv
}

func shortTellAgain(t *testing.T) {
	d := tellAgain
	tellAgain = 5 * time.Millisecond
	t.Cleanup(func() { tellAgain = d })
}

// callsAfter returns the calls to the server from the nth on.
func (s *profileServer) callsAfter(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.calls[n:], ", ")
}

// Whoever leaves, by signing out or by going to another server, leaves nothing: later
// nothing could end it on the old server any more. What is only on this device stays.
func TestLeavingEndsEverythingOfTheSignIn(t *testing.T) {
	for name, leave := range map[string]func(a *App, other string) error{
		"signed out":         func(a *App, _ string) error { return a.ManagedLogout() },
		"server changed":     (*App).ManagedSaveServerURL,
		"registered":         func(a *App, other string) error { return a.ManagedRegisterDevice(other, "PC") },
		"someone else comes": func(a *App, _ string) error { _, err := a.ManagedLogin("ben", "x", ""); return err },
	} {
		t.Run(name, func(t *testing.T) {
			a, svc, srv := connectedApp(t)
			other := &profileServer{importOK: true}
			ts := httptest.NewServer(other)
			defer ts.Close()
			poll, cancel := context.WithCancel(context.Background())
			a.mPollCancel = cancel
			a.mSetupPending, a.mSetupPassword = true, "typed"
			a.mSettings.TOTPEnabled = true
			a.mLastWGP, a.mLastOVPN = []managed.WGProfileInfo{{}}, []managed.OpenVPNProfileInfo{{}}
			a.setServerDown(502)
			before := len(srv.calls)

			if err := leave(a, ts.URL); err != nil {
				t.Fatal(err)
			}
			if list := shown(t, a); len(list) != 1 || list["home"] != ipc.StatusConnected {
				t.Errorf("list %v", list)
			}
			eventually(t, "the tunnels are gone, only the one of this device stays", func() bool { return svc.count() == 1 && svc.has("home") })
			eventually(t, "the person's own OpenVPN profile stays", func() bool { return svc.openVPNs() == "local:o2" })
			if a.mClient != nil || a.mSetupPending || a.mSetupPassword != "" || a.mLastWGP != nil || a.mLastOVPN != nil || a.anyTunnelOfTheSignIn() {
				t.Error("something of the old sign-in is left")
			}
			if a.ManagedGetSettings().TOTPEnabled {
				t.Error("the window says that the next person has two-factor sign-in")
			}
			if poll.Err() == nil {
				t.Error("the background check goes on")
			}
			eventually(t, "no warning about a server that nothing checks", func() bool { return a.ManagedServerStatus().Reachable })
			eventually(t, "the server is told", func() bool { return srv.called("POST /auth/logout") == 1 })
			told := srv.callsAfter(before)
			for _, call := range []string{"DELETE /sessions/s1", "POST /wireguard/profiles/w1/release"} {
				// After the sign-in has ended there the server ends nothing any more.
				if i := strings.Index(told, call); i < 0 || i > strings.Index(told, "POST /auth/logout") {
					t.Errorf("%s: the server got %s", call, told)
				}
			}
			if got := other.callsAfter(0); strings.Contains(got, "/sessions") || strings.Contains(got, "/wireguard") || strings.Contains(got, "logout") {
				t.Errorf("the new server got %s", got)
			}
		})
	}
}

func (a *App) anyTunnelOfTheSignIn() bool {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return len(a.mSessions)+len(a.mWGP)+len(a.mUserConfigTunnels)+len(a.mUserConfigs) > 0
}

// A server that no longer answers, which can be why it is changed, holds up nothing.
func TestLeavingAServerThatHangs(t *testing.T) {
	a, svc, _ := connectedApp(t)
	hung := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hung }))
	defer ts.Close()
	defer close(hung)
	a.mClient = managed.NewClient(ts.URL, "tok")
	other := httptest.NewServer(&profileServer{importOK: true})
	defer other.Close()
	start := time.Now()
	if err := a.ManagedSaveServerURL(other.URL); err != nil || svc.count() != 1 {
		t.Errorf("%d tunnels, %v", svc.count(), err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// The server can be away for a moment, as when the tunnel to it has just gone. It is
// told again then, but not forever.
func TestTheServerIsToldAgain(t *testing.T) {
	shortTellAgain(t)
	_, _, srv := profileApp(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	mc := managed.NewClient(ts.URL, "tok")
	srv.refuse = func(call string) (int, string) {
		if call == "DELETE /sessions/s1" && len(srv.calls) < 3 || strings.HasPrefix(call, "POST /auth") {
			return 503, "x"
		}
		return 0, ""
	}
	leaveServer(mc, []string{"s1"}, nil)
	want := "DELETE /sessions/s1, DELETE /sessions/s1, DELETE /sessions/s1, POST /auth/logout, POST /auth/logout, POST /auth/logout"
	if got := srv.callsAfter(0); got != want {
		t.Errorf("the server got %s", got)
	}
}

// Taking a connection down takes a moment. The next person must not see it meanwhile,
// under whatever name.
func TestSomeoneElseSeesNothingOfTheLastPerson(t *testing.T) {
	a, svc, srv := profileApp(t)
	if err := a.ConnectTunnel(shared(t, a, srv, "p1")); err != nil {
		t.Fatal(err)
	}
	a.softLogout(a.mClient)
	svc.slowDown = 300 * time.Millisecond
	srv.remove("p1")
	if _, err := a.ManagedLogin("ben", "x", ""); err != nil {
		t.Fatal(err)
	}
	if list := shown(t, a); len(list) != 0 {
		t.Errorf("ben sees %v", list)
	}
	eventually(t, "the connection ends", func() bool { return svc.count() == 0 })
}

// A server can take long to connect. Its tunnel isn't known as a session until then,
// and the main view would say "not connected" if it weren't on the list. The next
// person doesn't see it.
func TestTunnelThatComesUp(t *testing.T) {
	a, svc, _ := profileApp(t)
	svc.silent = true
	connected := make(chan error, 1)
	go func() { _, err := a.ManagedConnectServer("srv", "Office VPN", ""); connected <- err }()
	eventually(t, "it is on the list while it waits for the server", func() bool { return shown(t, a)["t1"] == ipc.StatusConnected })
	if err := a.ManagedLogout(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ManagedLogin("ben", "x", ""); err != nil {
		t.Fatal(err)
	}
	for _, ben := range []*managed.Client{nil, managed.NewClient(a.mSettings.ServerURL, "new")} {
		a.mMu.Lock()
		a.mClient = ben
		a.mMu.Unlock()
		if list := shown(t, a); len(list) != 0 || svc.count() != 1 {
			t.Errorf("ben sees %v, %d tunnels", list, svc.count())
		}
	}
	svc.mu.Lock()
	svc.silent = false
	svc.mu.Unlock()
	if err := <-connected; err == nil || svc.count() != 0 {
		t.Errorf("%v, %d tunnels", err, svc.count())
	}
}

// The sign-in runs out: a VPN session and an assigned profile need it, a shared
// profile that is connected doesn't.
func TestWhatNeedsTheSignInEndsWithIt(t *testing.T) {
	a, svc, _ := connectedApp(t)
	a.softLogout(a.mClient)
	list := shown(t, a)
	if len(list) != 2 || list["home"] != ipc.StatusConnected || list["uconf:p1"] != ipc.StatusConnected || svc.count() != 2 {
		t.Errorf("%d tunnels, list %v", svc.count(), list)
	}
	if got := svc.openVPNs(); got != "local:o2" {
		t.Errorf("OpenVPN: %s", got)
	}
}

// The wizard can sign the same person in again: nothing ends or disappears.
func TestSigningInAgainEndsNothing(t *testing.T) {
	a, svc, _ := connectedApp(t)
	if _, err := a.ManagedLogin("anna", "x", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // what signing in starts in the background
	if list := shown(t, a); len(list) != 4 || svc.count() != 4 || svc.openVPNs() != "assigned:o1 local:o2" {
		t.Errorf("list %v, OpenVPN %s", list, svc.openVPNs())
	}
}

// The service goes on with OpenVPN connections while the app isn't running. They stay
// as long as the sign-in does.
func TestAssignedOpenVPNAfterARestart(t *testing.T) {
	a, svc, srv := profileApp(t)
	svc.openVPN = []string{"assigned:o1", "local:o2"}
	a.tryConnect()
	eventually(t, "the app is running", func() bool { return srv.called("GET /user/configs") > 0 })
	if got := svc.openVPNs(); got != "assigned:o1 local:o2" {
		t.Errorf("still signed in: %s", got)
	}
	a.softLogout(a.mClient)
	if got := svc.openVPNs(); got != "local:o2" {
		t.Errorf("the sign-in ran out: %s", got)
	}

	// It ended while the service couldn't be asked.
	svc.openVPN = []string{"assigned:o1", "local:o2"}
	a.tryConnect()
	eventually(t, "nobody is signed in", func() bool { return svc.openVPNs() == "local:o2" })
}

// Taking down what the last person left takes a moment. What the next one connects
// meanwhile has the same ID when both have the profile.
func TestNextPersonsOpenVPNStays(t *testing.T) {
	a, svc, _ := profileApp(t)
	connect := func() error {
		_, err := a.ManagedConnectOpenVPN("o1", "assigned", "", "", "", "", "", false)
		return err
	}
	if err := connect(); err != nil {
		t.Fatal(err)
	}
	a.mMu.Lock()
	finish := a.endSignInLocked(false)
	a.mMu.Unlock()
	if _, err := a.ManagedLogin("ben", "x", ""); err != nil {
		t.Fatal(err)
	}
	ben := managed.NewClient(a.mSettings.ServerURL, "new") // this device isn't registered
	a.mClient = ben
	if err := connect(); err != nil {
		t.Fatal(err)
	}
	finish()
	if got := svc.openVPNs(); got != "assigned:o1" {
		t.Errorf("OpenVPN: %q", got)
	}
}

// An answer that is on its way while the server is changed is about the old sign-in.
// It must not sign the person out of the new one, nor bring anything into it.
func TestLateAnswersAreIgnored(t *testing.T) {
	const (
		revoked  = `{"error":"unknown device"}`
		expired  = `{"error":"invalid token"}`
		setup    = `{"error":"x","code":"setup_required","setup":{"two_factor":true}}`
		required = `{"required":true}`
		renewed  = `{"token":"of the old server"}`
	)
	check := func(a *App, mc *managed.Client) error {
		fails := 1 // one more, and it is reported as down
		if _, stop := a.checkServer(context.Background(), mc, &fails); !stop {
			t.Error("the check of the old server goes on")
		}
		return nil
	}
	for name, c := range map[string]struct {
		status int
		body   string
		call   func(a *App, mc *managed.Client) error
		fails  bool
	}{
		"check, device removed":   {401, revoked, check, false},
		"check, sign-in over":     {401, expired, check, false},
		"check, token renewed":    {200, renewed, check, false},
		"check, server down":      {502, `x`, check, false},
		"servers, device removed": {401, revoked, func(a *App, _ *managed.Client) error { _, err := a.ManagedListServers(); return err }, true},
		"servers":                 {200, `[{"id":"s"}]`, func(a *App, _ *managed.Client) error { _, err := a.ManagedListServers(); return err }, true},
		"servers, set up first":   {403, setup, func(a *App, _ *managed.Client) error { _, err := a.ManagedListServers(); return err }, true},
		"shared profiles":         {200, `[{"id":"p","name":"Old"}]`, func(a *App, mc *managed.Client) error { return a.syncServerConfigs(mc) }, false},
		"setup":                   {200, required, func(a *App, _ *managed.Client) error { _, err := a.ManagedGetAccountSetup(); return err }, true},
		"setup, password": {200, renewed, func(a *App, _ *managed.Client) error {
			return a.ManagedSetupChangePassword("old-password", "new-password")
		}, true},
		"setup, authenticator": {200, renewed, func(a *App, _ *managed.Client) error { return a.ManagedSetupConfirmTOTP("1") }, true},
		"setup, finished":      {200, `{}`, func(a *App, _ *managed.Client) error { return a.ManagedFinishAccountSetup() }, true},
		"OpenVPN config": {200, `{}`, func(a *App, _ *managed.Client) error {
			_, err := a.ManagedConnectOpenVPN("o", "assigned", "", "", "", "", "", false)
			return err
		}, true},
		"check is started": {200, `{}`, func(a *App, mc *managed.Client) error {
			_, err := mc.CheckAuth()
			a.startPollLoop(mc)
			return err
		}, false},
		"assigned OpenVPN": {200, `[{"id":"o"}]`, func(a *App, _ *managed.Client) error {
			l, err := a.ManagedListOpenVPNProfiles()
			return some(len(l), err)
		}, false},
		"assigned WireGuard": {200, `[{"id":"w"}]`, func(a *App, _ *managed.Client) error {
			l, err := a.ManagedListWireGuardProfiles()
			return some(len(l), err)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			a, svc, _ := profileApp(t)
			next := httptest.NewServer(&profileServer{importOK: true})
			defer next.Close()
			var signIn *managed.Client
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/auth/logout" && signIn == nil {
					signIn = managed.NewClient(next.URL, "new")
					if err := a.ManagedSaveServerURL(next.URL); err != nil {
						t.Error(err)
					}
					a.mMu.Lock()
					a.mClient, a.mSettings.Token, a.mSettings.Username, a.mSetupPassword = signIn, "new", "anna", "typed"
					a.mMu.Unlock()
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer ts.Close()
			a.mClient, a.mSettings.ServerURL = managed.NewClient(ts.URL, "tok"), ts.URL
			managed.SetSetupRequiredHandler(a.onSetupRequired)
			defer managed.SetSetupRequiredHandler(nil)

			if err := c.call(a, a.mClient); err != nil != c.fails {
				t.Errorf("error %v", err)
			}
			if signIn == nil {
				t.Fatal("the server wasn't asked")
			}
			time.Sleep(20 * time.Millisecond) // what an answer starts in the background
			a.mMu.Lock()
			defer a.mMu.Unlock()
			if s := a.mSettings; a.mClient != signIn || s.Token != "new" || s.ServerURL != next.URL || s.Username != "anna" {
				t.Errorf("the new sign-in is gone: %+v", *a.mSettings)
			}
			if a.mSetupPending || a.mSetupPassword != "typed" || a.mLastOVPN != nil || a.mLastWGP != nil || len(a.mUserConfigs) != 0 || a.mPollCancel != nil || !a.mServerDownSince.IsZero() || svc.count() != 0 {
				t.Error("something of the old server came into the new sign-in")
			}
		})
	}
}

// some is an error when there are any.
func some(n int, err error) error {
	if err == nil && n > 0 {
		return errNotSignedIn
	}
	return err
}

// Dashboards that are kept for a person are shown while the server is away, but not
// to the next one.
func TestLateAnswerShowsNoKeptDashboards(t *testing.T) {
	a, _, srv := profileApp(t)
	if err := a.dashStore.SaveReply(a.mSettings.ServerURL, "anna", &managed.Dashboards{Version: "annas"}); err != nil {
		t.Fatal(err)
	}
	srv.fail("GET /dashboards")
	if d, err := a.ManagedGetDashboards(""); err != nil || d.Version != "annas" {
		t.Fatalf("kept: %+v, %v", d, err)
	}
	srv.before = func(call string) {
		if call == "GET /dashboards" {
			a.softLogout(a.mClient)
			if _, err := a.ManagedLogin("ben", "x", ""); err != nil {
				t.Error(err)
			}
		}
	}
	if d, err := a.ManagedGetDashboards(""); err != nil || d.Version != "" || a.mDashboards != nil {
		t.Errorf("ben gets %+v, %v", d, err)
	}
}

// Also an answer to the sign-in itself: its token is another server's.
func TestSignInThatComesTooLate(t *testing.T) {
	for name, signIn := range map[string]func(*App) (*ManagedLoginResult, error){
		"password": func(a *App) (*ManagedLoginResult, error) { return a.ManagedLogin("anna", "x", "") },
		"approval": func(a *App) (*ManagedLoginResult, error) { return a.ManagedLoginWithPush("anna", "x", "r1") },
	} {
		a, _, srv := profileApp(t)
		other := httptest.NewServer(&profileServer{importOK: true})
		defer other.Close()
		srv.before = func(call string) {
			if call == "POST /auth/login" {
				_ = a.ManagedSaveServerURL(other.URL)
			}
		}
		if _, err := signIn(a); err == nil || a.mSettings.Token != "" || a.mSettings.Username != "" {
			t.Errorf("%s: %v, signed in as %q", name, err, a.mSettings.Username)
		}
	}
}

// Signing out while a connection comes up: nothing would end it any more.
func TestConnectOvertakenBySigningOut(t *testing.T) {
	for told, connect := range map[string]func(*App) error{
		"DELETE /sessions/s1":                 func(a *App) error { _, err := a.ManagedConnectServer("srv", "Office VPN", ""); return err },
		"POST /wireguard/profiles/w1/release": func(a *App) error { return a.ConnectTunnel(wgpPrefix + "w1") },
	} {
		a, svc, srv := profileApp(t)
		svc.onImport = func() {
			a.mMu.Lock()
			finish := a.endSignInLocked(true) // the server isn't told anything by this
			a.mMu.Unlock()
			go finish() // it asks the service too, which answers one call at a time
		}
		if err := connect(a); err == nil || err.Error() != "not logged in" {
			t.Errorf("%s: %v", told, err)
		}
		if svc.count() != 0 || a.anyTunnelOfTheSignIn() {
			t.Errorf("%s: %d tunnels", told, svc.count())
		}
		eventually(t, told, func() bool { return srv.called(told) == 1 })
	}
}

// The sign-in ends while an assigned OpenVPN profile is connected, and what it left was
// taken down before the service had this connection. It has to end too, but not the one
// the next person has meanwhile, which has the same ID.
func TestOpenVPNConnectOvertaken(t *testing.T) {
	for _, next := range []bool{false, true} {
		a, svc, _ := profileApp(t)
		svc.onOpenVPN = func() {
			a.mMu.Lock()
			defer a.mMu.Unlock()
			a.endSignInLocked(true)
			if next {
				a.mClient = managed.NewClient("http://127.0.0.1:1", "new")
				a.mStarted["assigned:o1"] = a.mClient
			}
		}
		_, err := a.ManagedConnectOpenVPN("o1", "assigned", "", "", "", "", "", false)
		if err == nil || err.Error() != "not logged in" {
			t.Errorf("next person %v: %v", next, err)
		}
		if got := svc.openVPNs(); got == "" == next {
			t.Errorf("next person %v: %q", next, got)
		}
	}
}

// It has nothing to do with the sign-in.
func TestConnectOwnOpenVPNProfile(t *testing.T) {
	a, svc, _ := profileApp(t)
	own, err := a.ImportOpenVPNProfile("Home", "dev tun", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ManagedConnectOpenVPN(own.ID, "local", "", "", "", "", "", false); err != nil || svc.openVPNs() != "local:"+own.ID {
		t.Errorf("%v, %q", err, svc.openVPNs())
	}
}

// The person signed in again, so the token of this session's keepalives is an old
// one. The new sign-in is good, but nothing keeps the session any more.
func TestKeepaliveOfAnEarlierSignIn(t *testing.T) {
	shortKeepalives(t, 10*time.Millisecond, 10*time.Millisecond)
	a, f := sleepApp(t, 0)
	_, done := keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		a.mMu.Lock()
		a.mClient, a.mSettings.Token = managed.NewClient("http://127.0.0.1:1", "new"), "new"
		a.mMu.Unlock()
		http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
	})
	<-done
	if a.mSettings.Token != "new" || a.hasSession("srv") || f.up("t1") {
		t.Errorf("token %q, session %v, tunnel %v", a.mSettings.Token, a.hasSession("srv"), f.up("t1"))
	}
}

// An answer about a claim that was given back is not about the one taken since.
func TestHeartbeatAnswerAfterDisconnecting(t *testing.T) {
	defer func(d time.Duration) { wgpHeartbeatEvery = d }(wgpHeartbeatEvery)
	wgpHeartbeatEvery = 20 * time.Millisecond
	a, svc, srv := profileApp(t)
	const key = wgpPrefix + "w1"
	again := make(chan error, 1)
	srv.before = func(call string) {
		if strings.HasSuffix(call, "/heartbeat") {
			srv.before = nil
			wgpHeartbeatEvery = time.Hour
			_ = a.DisconnectTunnel(key)
			again <- a.ConnectTunnel(key)
		}
	}
	srv.refuse = func(call string) (int, string) {
		if strings.HasSuffix(call, "/heartbeat") {
			return 404, "not assigned"
		}
		return 0, ""
	}
	if err := a.ConnectTunnel(key); err != nil {
		t.Fatal(err)
	}
	if err := <-again; err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if svc.count() != 1 || shown(t, a)[key] != ipc.StatusConnected {
		t.Errorf("the new connection was ended: %v", shown(t, a))
	}
}
