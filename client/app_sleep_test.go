package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/localnet"
	"wg-client/internal/managed"
)

// fakeTunnels stands in for the service and the network.
type fakeTunnels struct {
	mu      sync.Mutex
	list    []ipc.TunnelInfo
	stats   map[string]*ipc.StatsInfo // missing: the service gives no numbers
	listErr error
	netDown bool
	onStats func()
}

func (f *fakeTunnels) access() tunnelAccess {
	return tunnelAccess{
		list: func() ([]ipc.TunnelInfo, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return append([]ipc.TunnelInfo(nil), f.list...), f.listErr
		},
		stats: func(id string) (*ipc.StatsInfo, error) {
			if f.onStats != nil {
				f.onStats()
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if st := f.stats[id]; st != nil {
				c := *st
				return &c, nil
			}
			return nil, errors.New("no numbers")
		},
		remove: func(id string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			for i, t := range f.list {
				if t.ID == id {
					f.list = append(f.list[:i:i], f.list[i+1:]...)
					break
				}
			}
		},
		networkUp: func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return !f.netDown
		},
	}
}

func (f *fakeTunnels) up(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.list {
		if t.ID == id {
			return true
		}
	}
	return false
}

func (f *fakeTunnels) receive(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats[id].RxBytes += 32
}

func (f *fakeTunnels) setNetDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netDown = down
}

// sleepApp has one VPN session "s1" on server "srv" over tunnel "t1", which
// the server last heard from sinceOK ago.
func sleepApp(t *testing.T, sinceOK time.Duration) (*App, *fakeTunnels) {
	t.Helper()
	useTempUserConfig(t) // signing out saves the settings
	f := &fakeTunnels{
		list:  []ipc.TunnelInfo{{ID: "t1", Status: ipc.StatusConnected, Ephemeral: true}},
		stats: map[string]*ipc.StatsInfo{"t1": {RxBytes: 1000, LastHandshake: time.Now().Add(-sinceOK).Unix()}},
	}
	a := &App{
		client:             ipc.NewClient(),
		mSettings:          &managed.Settings{},
		mSessions:          map[string]*activeSession{"srv": {sessionID: "s1", tunnelID: "t1", limit: sessionLimit(0), lastOK: wallNow().Add(-sinceOK)}},
		mUserConfigs:       map[string]string{},
		mUserConfigTunnels: map[string]string{},
		mWGP:               map[string]*wgpSession{},
		mConnecting:        map[string]bool{},
		mStarted:           map[string]*managed.Client{},
		pollKick:           make(chan struct{}, 1),
		localNetKick:       make(chan struct{}, 1),
		localNet:           &localnet.Checker{},
		tun:                f.access(),
	}
	// Never the service of this computer: signing out would end its OpenVPN connections.
	a.client.Dial = func() (net.Conn, error) { return nil, errors.New("no service") }
	return a, f
}

// looks looks at the tunnels n times, a tick apart, the first time as if the
// computer had just woken up. before runs ahead of each look.
func looks(a *App, n int, woke bool, before func(i int)) {
	now := wallNow()
	for i := range n {
		if before != nil {
			before(i)
		}
		gap := sleepTick
		if woke && i == 0 {
			gap = time.Hour
		}
		a.lookAfterTunnels(now.Add(time.Duration(i)*sleepTick), gap, woke && i == 0)
	}
	time.Sleep(50 * time.Millisecond) // tunnels are taken down in the background
}

func endSignIn(a *App) {
	a.mMu.Lock()
	finish := a.endSignInLocked(false)
	a.mMu.Unlock()
	finish()
}

func (a *App) hasSession(serverID string) bool {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	return a.mSessions[serverID] != nil
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

func TestWakeLiveTunnelSilentServerIsKept(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	// The server's keepalive comes every 25 s; nothing answers the app's.
	looks(a, 60, true, func(i int) {
		if i%3 == 2 {
			f.receive("t1")
		}
	})
	if !f.up("t1") || !a.hasSession("srv") {
		t.Fatal("a tunnel that still receives was removed because the server didn't answer")
	}
	if a.mWatch["t1"].woke {
		t.Fatal("a sign of life must end the check after waking")
	}
}

func TestWakeNewHandshakeIsASignOfLife(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	looks(a, 3, true, func(i int) {
		if i == 2 {
			f.mu.Lock()
			f.stats["t1"].LastHandshake = time.Now().Unix()
			f.mu.Unlock()
		}
	})
	if a.mWatch["t1"].woke || a.mWatch["t1"].silent != 0 {
		t.Fatalf("watch = %+v", a.mWatch["t1"])
	}
}

func TestWakeDeadTunnelIsRemovedAfterTheWait(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	looks(a, 3, true, nil) // watched for 20 s
	if !f.up("t1") {
		t.Fatal("removed before the tunnel had 30 s to show a sign of life")
	}
	looks(a, 1, false, nil)
	if f.up("t1") || a.hasSession("srv") {
		t.Fatal("a dead tunnel stayed up after a long sleep")
	}
}

func TestWakeKeepsTunnelWithinSessionLimit(t *testing.T) {
	// Silent, but the server may still have the session: 100 s < 90 s + 30 s.
	a, f := sleepApp(t, 100*time.Second)
	now := wallNow()
	a.lookAfterTunnels(now, time.Minute, true)
	for range 10 {
		a.lookAfterTunnels(now, sleepTick, false)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("removed before the session limit was over")
	}

	// The limit is the server's own: 200 s < 180 s + 30 s.
	a, f = sleepApp(t, 200*time.Second)
	a.mSessions["srv"].limit = sessionLimit(180)
	f.stats["t1"].LastHandshake = time.Now().Add(-4 * time.Minute).Unix()
	now = wallNow()
	a.lookAfterTunnels(now, time.Minute, true)
	for range 10 {
		a.lookAfterTunnels(now, sleepTick, false)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("the server's longer session limit was ignored")
	}
	looks(a, 3, false, nil)
	if f.up("t1") {
		t.Fatal("still up after the server's session limit was over")
	}
}

// Whatever its session limit, the server ends sessions without a handshake for
// 3 minutes.
func TestWakeDeadTunnelWithLongSessionLimit(t *testing.T) {
	a, f := sleepApp(t, 10*time.Minute)
	a.mSessions["srv"].limit = sessionLimit(24 * 3600)
	looks(a, 3, true, nil)
	if !f.up("t1") {
		t.Fatal("removed before the tunnel had 30 s to show a sign of life")
	}
	looks(a, 1, false, nil)
	if f.up("t1") || a.hasSession("srv") {
		t.Fatal("a dead tunnel stays up for as long as the session limit")
	}

	// With a handshake 4 minutes ago the server may still have the session.
	a, f = sleepApp(t, 10*time.Minute)
	a.mSessions["srv"].limit = sessionLimit(24 * 3600)
	f.stats["t1"].LastHandshake = time.Now().Add(-4 * time.Minute).Unix()
	now := wallNow()
	for range 10 {
		a.lookAfterTunnels(now, sleepTick, false)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("removed before the server's own check for dead tunnels")
	}
}

// A tunnel that works but isn't used can receive nothing between handshakes,
// which come every 2 minutes. It must survive a server that doesn't answer.
func TestUnusedLiveTunnelIsKept(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	start := time.Now()
	looks(a, 120, true, func(i int) {
		if i%13 == 2 {
			f.mu.Lock()
			f.stats["t1"].LastHandshake = start.Add(time.Duration(i) * sleepTick).Unix()
			f.mu.Unlock()
		}
	})
	if !f.up("t1") || !a.hasSession("srv") {
		t.Fatal("removed a tunnel that works, because it was silent for 30 s")
	}
}

func TestWakeFlappingNetworkIsKept(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	looks(a, 30, true, func(i int) { f.setNetDown(i%3 == 0) }) // never up for 30 s
	if !f.up("t1") {
		t.Fatal("removed although no other network was up long enough")
	}
	f.setNetDown(false)
	looks(a, 5, false, nil)
	if f.up("t1") {
		t.Fatal("still up after the network was back for good")
	}
}

func TestWakeUnknownNumbersAreKept(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	delete(f.stats, "t1")
	looks(a, 60, true, nil)
	if !f.up("t1") {
		t.Fatal("removed although the service gave no numbers")
	}
	f.listErr = errors.New("not connected to daemon")
	looks(a, 60, true, nil)
	if !a.hasSession("srv") {
		t.Fatal("session dropped although the service couldn't be asked")
	}
}

func TestShortSleepDoesNotCountAsSilence(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	looks(a, 2, true, nil)
	a.lookAfterTunnels(wallNow(), 55*time.Second, false) // too short to be seen as sleep
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("the time asleep was counted as silence")
	}
}

func TestWakeSignOutDuringCheck(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	looks(a, 3, true, nil)
	// Signed out while the tunnel is being looked at, and signed in again with
	// a new connection to the same server.
	f.onStats = func() {
		f.onStats = nil
		endSignIn(a)
		a.mMu.Lock()
		a.mSessions["srv"] = &activeSession{sessionID: "s2", tunnelID: "t2", limit: sessionLimit(0), lastOK: wallNow()}
		a.mMu.Unlock()
	}
	looks(a, 1, false, nil)
	if s := a.mSessions["srv"]; s == nil || s.sessionID != "s2" {
		t.Fatalf("the check ended the new session: %+v", s)
	}
}

// The same a moment later: already found dead, then signed out and connected
// again before it is taken down.
func TestDeadTunnelEndedElsewhere(t *testing.T) {
	a, f := sleepApp(t, time.Hour)
	a.mWGP["p"] = &wgpSession{tunnelID: "t3"}
	a.mUserConfigTunnels["uconf:x"] = "t4"
	a.mMu.Lock()
	tracked := a.trackedTunnelsLocked()
	a.mSessions["srv"] = &activeSession{sessionID: "s2", tunnelID: "t2"}
	a.mWGP["p"] = &wgpSession{tunnelID: "t5"}
	a.mUserConfigTunnels["uconf:x"] = "t6"
	a.mMu.Unlock()
	for id, tr := range tracked {
		if tr.close() {
			t.Errorf("%s: ended although it was replaced", id)
		}
	}
	if !a.hasSession("srv") || a.mWGP["p"] == nil || a.mUserConfigTunnels["uconf:x"] == "" || !f.up("t1") {
		t.Fatal("the new connection was ended")
	}
}

func TestDeadTunnelWithoutSleep(t *testing.T) {
	// Awake, but without a network for 10 minutes.
	a, f := sleepApp(t, 10*time.Second)
	f.setNetDown(true)
	start := wallNow()
	look := func(i int) {
		a.lookAfterTunnels(start.Add(time.Duration(i)*sleepTick), sleepTick, false)
	}
	for i := range 60 {
		look(i)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("removed although no other network was up")
	}
	f.setNetDown(false)
	for i := 60; i < 63; i++ { // back for 20 s
		look(i)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("removed before the tunnel had 30 s to show a sign of life")
	}
	look(63)
	time.Sleep(50 * time.Millisecond)
	if f.up("t1") || a.hasSession("srv") {
		t.Fatal("a dead tunnel blocks the computer after the network is back")
	}

	// Not while the server says the session is there.
	a, f = sleepApp(t, 0)
	looks(a, 5, true, nil)
	now := wallNow()
	for range 60 {
		a.lookAfterTunnels(now, sleepTick, false)
	}
	time.Sleep(50 * time.Millisecond)
	if !f.up("t1") {
		t.Fatal("removed although the server had just accepted a keepalive")
	}
}

func TestDeadProfileTunnel(t *testing.T) {
	a, f := sleepApp(t, 0)
	a.mSessions = map[string]*activeSession{}
	a.mUserConfigTunnels["uconf:x"] = "t1"
	looks(a, 30, true, nil)
	if !f.up("t1") {
		t.Fatal("personal profile removed in less than 5 minutes")
	}
	looks(a, 2, false, nil)
	if f.up("t1") || a.mUserConfigTunnels["uconf:x"] != "" {
		t.Fatal("dead personal profile stayed up")
	}
}

func TestLeftoverTunnels(t *testing.T) {
	a, f := sleepApp(t, 0)
	f.list = append(f.list,
		ipc.TunnelInfo{ID: "forgotten", Status: ipc.StatusConnected, Ephemeral: true},
		ipc.TunnelInfo{ID: "failed", Status: ipc.StatusError, Ephemeral: true},
		ipc.TunnelInfo{ID: "imported", Status: ipc.StatusDisconnected})
	a.mUserConfigTunnels["uconf:x"] = "failed"
	looks(a, 12, false, nil) // 110 s
	if !f.up("forgotten") || !f.up("failed") {
		t.Fatal("removed too early: a connect may still be in progress")
	}
	looks(a, 13, false, nil)
	if f.up("forgotten") || f.up("failed") {
		t.Fatal("tunnels nothing uses stay in the service with their keys")
	}
	if !f.up("t1") || !f.up("imported") {
		t.Fatal("removed a tunnel that is in use, or a saved one")
	}
}

// lose takes the tunnel out of the service, as if that had been restarted.
func (f *fakeTunnels) lose(id string) { f.access().remove(id) }

// The service was restarted, and one-time tunnels don't survive that. The app
// and the server showed the connection as up until the server gave up on it.
func TestTunnelTheServiceLostEndsTheSession(t *testing.T) {
	a, f := sleepApp(t, 0)
	told := make(chan string, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		told <- r.Method + " " + r.URL.Path
	}))
	defer ts.Close()
	a.mClient = managed.NewClient(ts.URL, "tok")
	a.mUserConfigTunnels["uconf:x"] = "t2" // a personal profile, lost as well

	f.lose("t1")
	if ends := a.tunnelsToEnd(wallNow(), sleepTick, false); len(ends) != 0 {
		t.Fatalf("ended after one look: %+v", ends)
	}
	if silent, undecided := a.silentTunnels(wallNow()); len(silent) != 0 || undecided {
		t.Fatal("a connect would wait for a tunnel that isn't there")
	}
	ends := a.tunnelsToEnd(wallNow(), sleepTick, false)
	if len(ends) != 2 {
		t.Fatalf("after two looks: %+v", ends)
	}
	events := map[string]int{}
	for _, e := range ends {
		events[e.event]++
		if !a.endTunnel(e) {
			t.Error("not ended")
		}
	}
	if events["session.lost"] != 1 || events[""] != 1 {
		t.Errorf("events = %v, want session.lost for the session only", events)
	}
	if len(a.ManagedActiveServers()) != 0 || a.mUserConfigTunnels["uconf:x"] != "" {
		t.Error("still shown as connected")
	}
	select {
	case got := <-told:
		if got != "DELETE /api/v1/sessions/s1" {
			t.Errorf("the server got %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Error("the server wasn't told")
	}
	if len(a.localNetKick) == 0 {
		t.Error("the local network isn't checked again")
	}
}

func TestTunnelMissingOnceIsKept(t *testing.T) {
	// Imported after the list was read, but in use before it was gone through:
	// it isn't in that list, but in the next one.
	a, f := sleepApp(t, 0)
	all := f.list
	looks(a, 9, false, func(i int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.list = nil; i%2 == 1 {
			f.list = all
		}
	})
	if !a.hasSession("srv") {
		t.Fatal("ended although the tunnel was never missing twice in a row")
	}

	// Connected again between the two looks.
	a, f = sleepApp(t, 0)
	f.lose("t1")
	looks(a, 1, false, nil)
	a.mSessions["srv"] = &activeSession{sessionID: "s2", tunnelID: "t2", limit: sessionLimit(0), lastOK: wallNow()}
	looks(a, 1, false, nil)
	if !a.hasSession("srv") {
		t.Fatal("ended the new connection")
	}
}

// Nothing is known while the service can't be asked.
func TestUnreachableServiceKeepsTheSession(t *testing.T) {
	a, f := sleepApp(t, 0)
	f.lose("t1")
	looks(a, 10, false, func(i int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.listErr = errors.New("not connected to daemon"); i == 4 {
			f.listErr = nil // one look in between
		}
	})
	if !a.hasSession("srv") {
		t.Fatal("ended although the service couldn't be asked")
	}
	f.listErr = nil
	looks(a, 2, false, nil)
	if a.hasSession("srv") {
		t.Fatal("still there after the service was back without the tunnel")
	}
}

func TestSessionLimit(t *testing.T) {
	for reply, want := range map[string]time.Duration{
		`{"session_id":"s","session_timeout":300}`: 5 * time.Minute,
		`{"session_id":"s"}`:                       90 * time.Second, // servers up to 0.7.36
	} {
		var resp managed.SessionResponse
		if err := json.Unmarshal([]byte(reply), &resp); err != nil {
			t.Fatal(err)
		}
		createdAt := wallNow()
		s := newActiveSession(&resp, "t1", createdAt, func() {})
		if s.limit != want || !s.lastOK.Equal(createdAt) || s.sessionID != "s" || s.tunnelID != "t1" || s.stopKA == nil {
			t.Errorf("%s: session = %+v, want a limit of %s", reply, s, want)
		}
	}
}

func shortKeepalives(t *testing.T, every, gap time.Duration) {
	e, g := keepaliveEvery, keepaliveGap
	keepaliveEvery, keepaliveGap = every, gap
	t.Cleanup(func() { keepaliveEvery, keepaliveGap = e, g })
}

// keepalives runs the session's keepalive loop against answer until the test ends.
func keepalives(t *testing.T, a *App, answer http.HandlerFunc) (cancel context.CancelFunc, done chan struct{}) {
	t.Helper()
	ts := httptest.NewServer(answer)
	ctx, cancel := context.WithCancel(context.Background())
	a.mSessions["srv"].stopKA = cancel
	mc := managed.NewClient(ts.URL, "tok")
	a.mClient = mc
	done = make(chan struct{})
	go func() { a.keepaliveLoop(ctx, mc, "srv", "s1", "t1"); close(done) }()
	t.Cleanup(func() { cancel(); <-done; ts.Close() })
	return cancel, done
}

func TestKeepaliveServerSaysGone(t *testing.T) {
	shortKeepalives(t, 20*time.Millisecond, 10*time.Millisecond)
	a, f := sleepApp(t, time.Hour)
	keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
	})
	eventually(t, "session removed", func() bool { return !a.hasSession("srv") && !f.up("t1") })
}

func TestKeepaliveOtherAnswersKeepTheSession(t *testing.T) {
	shortKeepalives(t, 10*time.Millisecond, 5*time.Millisecond)
	for _, status := range []int{400, 403, 409, 429, 500, 503} {
		a, f := sleepApp(t, time.Hour)
		var asked atomic.Int32
		cancel, _ := keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			http.Error(w, `{"error":"not now"}`, status)
		})
		eventually(t, "several keepalives", func() bool { return asked.Load() >= 4 })
		if !a.hasSession("srv") || !f.up("t1") {
			t.Errorf("status %d ended the session", status)
		}
		cancel()
	}

	// A proxy's own "not found" page isn't the server's answer either.
	a, f := sleepApp(t, time.Hour)
	var asked atomic.Int32
	keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	})
	eventually(t, "several keepalives", func() bool { return asked.Load() >= 4 })
	if !a.hasSession("srv") || !f.up("t1") {
		t.Error("a proxy's 404 page ended the session")
	}
}

// Servers up to 0.7.36 answer a second keepalive in the same second with 404.
func TestKeepalivesAreNeverSentTogether(t *testing.T) {
	const gap = 60 * time.Millisecond
	shortKeepalives(t, 70*time.Millisecond, gap)
	a, f := sleepApp(t, 0)
	var mu sync.Mutex
	var last time.Time
	n, tooClose := 0, 0
	keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if !last.IsZero() && time.Since(last) < gap {
			tooClose++
		}
		n++
		slow := n%2 == 0
		mu.Unlock()
		if slow {
			time.Sleep(100 * time.Millisecond) // held up longer than the interval
		}
		mu.Lock()
		last = time.Now()
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	for range 10 { // waking up sends none of its own
		a.onWake(time.Hour)
		a.lookAfterTunnels(wallNow(), time.Hour, true)
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if n < 3 || tooClose > 0 {
		t.Fatalf("%d of %d keepalives came right after another", tooClose, n)
	}
	if !f.up("t1") {
		t.Fatal("working tunnel removed")
	}
}

// One that was held up on the way can still arrive together with the next.
func TestSingleNotFoundIsAskedAgain(t *testing.T) {
	shortKeepalives(t, 20*time.Millisecond, 10*time.Millisecond)
	a, f := sleepApp(t, time.Hour)
	var asked atomic.Int32
	keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1)%2 == 1 {
			http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	eventually(t, "several keepalives", func() bool { return asked.Load() >= 6 })
	if !a.hasSession("srv") || !f.up("t1") {
		t.Fatal("working tunnel removed")
	}
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if since := wallNow().Sub(a.mSessions["srv"].lastOK); since > time.Minute {
		t.Fatalf("accepted keepalive not recorded: %s ago", since)
	}
}

// An answer that arrives after signing out belongs to the old session: it must
// not sign out whoever is signed in now.
func TestKeepaliveAnswerAfterSignOut(t *testing.T) {
	shortKeepalives(t, 10*time.Millisecond, 10*time.Millisecond)
	a, _ := sleepApp(t, time.Hour)
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	_, done := keepalives(t, a, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			return
		}
		once.Do(func() { close(asked) })
		<-answer
		http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
	})
	<-asked
	endSignIn(a)
	a.mSettings.Token = "new sign-in"
	close(answer)
	<-done
	if a.mSettings.Token != "new sign-in" {
		t.Fatal("a late answer about the old session signed the user out")
	}
}

func TestSessionGoneEvent(t *testing.T) {
	a, _ := sleepApp(t, 0)
	if e := a.sessionGoneEvent("srv", "t1"); e != "session.revoked" {
		t.Fatalf("ended by an admin: %s", e)
	}
	a, _ = sleepApp(t, time.Hour)
	if e := a.sessionGoneEvent("srv", "t1"); e != "session.lost" {
		t.Fatalf("ran out while offline: %s", e)
	}
	a.mSessions["srv"].limit = 24 * time.Hour
	if e := a.sessionGoneEvent("srv", "t1"); e != "session.lost" {
		t.Fatalf("offline for an hour with a long limit: %s", e)
	}
	a.mWatch = map[string]*tunnelWatch{"t1": {woke: true}}
	if e := a.sessionGoneEvent("srv", "t1"); e != "session.slept" {
		t.Fatalf("ran out while asleep: %s", e)
	}
}

// blockedServer can only be reached when tunnel t1 isn't up, like a server
// whose address is routed into a dead tunnel.
func blockedServer(t *testing.T, a *App, f *fakeTunnels) *atomic.Int32 {
	t.Helper()
	var answered atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
			return
		}
		if f.up("t1") {
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
			return
		}
		answered.Add(1)
		if strings.HasSuffix(r.URL.Path, "/sessions") {
			_, _ = w.Write([]byte(`{"session_id":"s2","wg_config":"x"}`))
			return
		}
		if strings.Contains(r.URL.Path, "/auth/push/") {
			_, _ = w.Write([]byte(`{"status":"approved"}`))
			return
		}
		_, _ = w.Write([]byte(`{"request_id":"p1","status":"pending"}`))
	}))
	t.Cleanup(ts.Close)
	a.mSettings.ServerURL = ts.URL
	a.mClient = managed.NewClient(ts.URL, "tok")
	return &answered
}

// The bug fixed in 0.7.36: after sleep, "waiting for approval" never ended,
// because the old tunnel was in the way.
func TestDeadTunnelDoesNotBlockPushConnect(t *testing.T) {
	wait, poll := makeWayWait, makeWayPoll
	makeWayWait, makeWayPoll = 5*time.Second, 5*time.Millisecond
	defer func() { makeWayWait, makeWayPoll = wait, poll }()

	calls := map[string]func(a *App) error{
		"ask for approval": func(a *App) error { _, err := a.ManagedCreatePushAuth("Connect"); return err },
		"wait for approval": func(a *App) error {
			st, err := a.ManagedPollPushAuth("p1")
			if err == nil && st != "approved" {
				return errors.New("status " + st)
			}
			return err
		},
		"start the session": func(a *App) error {
			for _, pushID := range []string{"", "p1"} { // with a code, with an approval
				sess, err := a.requestSession(a.mClient, "srv2", "key", "123456", pushID)
				if err != nil {
					return err
				}
				if sess.SessionID != "s2" {
					return errors.New("session " + sess.SessionID)
				}
			}
			return nil
		},
	}
	for name, call := range calls {
		// Also while the server may still have the session.
		a, f := sleepApp(t, 200*time.Second)
		a.mSessions["srv"].limit = 24 * time.Hour
		answered := blockedServer(t, a, f)
		stop := make(chan struct{})
		looking := make(chan struct{})
		go func() { // the looks go on while the call waits
			defer close(looking)
			for i := 0; ; i++ {
				a.lookAfterTunnels(wallNow(), sleepTick, i == 0)
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()
		err := call(a)
		close(stop)
		<-looking
		if err != nil || answered.Load() == 0 {
			t.Errorf("%s: %v", name, err)
		}
		if f.up("t1") || a.hasSession("srv") {
			t.Errorf("%s: the dead tunnel is still up", name)
		}
	}
}

func TestConnectDoesNotRemoveLiveTunnel(t *testing.T) {
	a, f := sleepApp(t, 0) // handshake just now, no sleep
	blockedServer(t, a, f)
	looks(a, 5, false, nil)
	start := time.Now()
	if _, err := a.ManagedCreatePushAuth("Connect"); err == nil {
		t.Fatal("the server can't be reached here")
	}
	if !f.up("t1") {
		t.Fatal("a tunnel with a fresh handshake was removed")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the error must come right away when no tunnel can be in the way")
	}
}

// Without any network, waiting for the tunnel leads nowhere.
func TestConnectWithoutNetworkFailsSoon(t *testing.T) {
	wait, poll, network := makeWayWait, makeWayPoll, makeWayNetwork
	makeWayWait, makeWayPoll, makeWayNetwork = 5*time.Second, 5*time.Millisecond, 100*time.Millisecond
	defer func() { makeWayWait, makeWayPoll, makeWayNetwork = wait, poll, network }()

	a, f := sleepApp(t, time.Hour)
	blockedServer(t, a, f)
	f.setNetDown(true)
	looks(a, 1, true, nil)
	start := time.Now()
	if _, err := a.ManagedCreatePushAuth("Connect"); err == nil {
		t.Fatal("the server can't be reached here")
	}
	if took := time.Since(start); took < makeWayNetwork || took > 2*time.Second {
		t.Fatalf("the error came after %s", took)
	}
	if !f.up("t1") {
		t.Fatal("tunnel removed although no other network was up")
	}
}

// A server that answers with an error is not blocked by a tunnel.
func TestConnectErrorAnswerKeepsTunnels(t *testing.T) {
	a, f := sleepApp(t, 200*time.Second)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"database down"}`, http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	a.mClient = managed.NewClient(ts.URL, "tok")
	a.mSessions["srv"].limit = 24 * time.Hour
	looks(a, 5, true, nil)
	if silent, _ := a.silentTunnels(wallNow()); len(silent) != 1 {
		t.Fatal("the tunnel should count as blocked here")
	}
	_, _ = a.ManagedCreatePushAuth("Connect")
	if !f.up("t1") {
		t.Fatal("tunnel removed although the server answered")
	}
}

func TestRetryDeleteSessionStopsWhenGone(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
	}))
	defer ts.Close()
	done := make(chan struct{})
	go func() { retryDeleteSession(managed.NewClient(ts.URL, "tok"), "s1"); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("keeps asking to delete a session the server doesn't have")
	}
}
