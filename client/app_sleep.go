package main

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/ipc"
	"wg-client/internal/localnet"
	"wg-client/internal/managed"
)

// Dead tunnels, above all after waking from sleep. While the computer sleeps
// it sends no keepalives, so the server ends its VPN sessions after its session
// limit and removes their peers. The tunnels stay up on this side though, with
// their routes and DNS, and can block the way to the server. But a silent
// server alone doesn't mean a session is over, and removing a tunnel that
// works sends its traffic over the normal network. So, for each session:
//
//  1. The server accepts a keepalive: the tunnel stays.
//  2. The server says the session doesn't exist (404): the tunnel goes.
//  3. Any other answer, or none: look at the tunnel. Something came through it
//     since waking: it stays.
//  4. Nothing did: it goes only when the server must have ended the session by
//     now, and another network was up while the tunnel stayed silent. Otherwise
//     look again later.
//
// The same goes for a tunnel that died without a sleep, for example while the
// network was gone.
//
// keepaliveLoop does 1 and 2 and is the only one that sends keepalives;
// lookAfterTunnels does 3 and 4. The service removes one-time tunnels only
// while this app isn't running (internal/daemon/ephemeral.go), so the app also
// clears away dead and forgotten ones that have nothing to do with sleep.

const (
	sleepTick = 10 * time.Second
	// A wall-clock jump this much larger than the tick means the computer slept.
	sleepGap = 60 * time.Second

	// The server's session limit when it doesn't tell us (up to 0.7.36), and
	// what to add to it: the server checks for ended sessions every 30 s.
	defaultSessionLimit = 90 * time.Second
	sessionLimitMargin  = 30 * time.Second
	// Whatever the limit, the server also ends sessions without a handshake for
	// 3 minutes, and checks that every minute.
	deadPeerLimit = 4 * time.Minute

	// How long a session's tunnel must stay silent to count as dead.
	silentSession = 30 * time.Second
	// The same for a profile, which has no session that could be over.
	silentProfile = 5 * time.Minute
	// WireGuard stops using keys this old: without a newer handshake nothing
	// can pass through the tunnel. Silence alone doesn't show that. An unused
	// tunnel that works can receive nothing between two handshakes, because the
	// packets this side sends put off the server's own.
	keysExpired = 3 * time.Minute
	// One-time tunnels nothing uses any more (failed, stopped, or not known to
	// this app) go after this long; a connect in progress takes less.
	leftoverAfter = 2 * time.Minute
)

// How long a connect waits for lookAfterTunnels to tell whether a tunnel is
// dead. Variables so tests can shorten them.
var (
	makeWayWait = silentSession + sleepTick
	makeWayPoll = time.Second
	// Without another network no tunnel can be found dead, and the server can't
	// be reached anyway. Wi-Fi needs a few seconds to come back after waking.
	makeWayNetwork = 15 * time.Second
)

// tunnelAccess is what looking after the tunnels needs from the service and
// the system. Tests replace it.
type tunnelAccess struct {
	list      func() ([]ipc.TunnelInfo, error)
	stats     func(id string) (*ipc.StatsInfo, error)
	remove    func(id string)
	networkUp func() bool
}

func newTunnelAccess(c *ipc.Client) tunnelAccess {
	return tunnelAccess{
		list:  c.ListTunnels,
		stats: c.GetStats,
		remove: func(id string) {
			c.DisconnectTunnel(id)
			c.DeleteTunnel(id)
		},
		networkUp: localnet.NetworkUp,
	}
}

// watchSleep notices the computer waking up and looks after the tunnels. It
// compares wall-clock time, which keeps running while the computer sleeps.
func (a *App) watchSleep(ctx context.Context) {
	t := time.NewTicker(sleepTick)
	defer t.Stop()
	last := wallNow()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := wallNow()
		gap := now.Sub(last)
		last = now
		woke := gap > sleepTick+sleepGap
		if woke {
			a.onWake(gap)
		}
		a.lookAfterTunnels(now, gap, woke)
	}
}

// wallNow is the time without Go's monotonic reading, which may stand still
// while the computer sleeps.
func wallNow() time.Time { return time.Now().Round(0) }

func (a *App) onWake(gap time.Duration) {
	log.Printf("woke after about %s asleep", gap.Round(time.Second))
	managed.CloseIdleConnections() // they died while asleep
	a.localNet.Expire()            // may be on another network now
	a.ManagedCheckServerNow()
	a.kickLocalNet()
}

// sessionLimit is how long the server keeps a session without keepalives.
func sessionLimit(seconds int) time.Duration {
	if seconds <= 0 {
		return defaultSessionLimit
	}
	return time.Duration(seconds) * time.Second
}

// tunnelWatch is what was last seen of a one-time tunnel. Guarded by mMu.
type tunnelWatch struct {
	seen      bool // rx, handshake and netUp are from a look since waking
	rx        int64
	handshake int64
	netUp     bool
	silent    time.Duration // nothing came through, while another network was up
	woke      bool          // no sign of life since the computer woke up
	leftSince time.Time     // since when nothing has used the tunnel
	missing   bool          // in use, but not in the service's last list
}

// look takes in the tunnel's numbers (nil: unknown, which never counts against
// it), elapsed after the previous look.
func (w *tunnelWatch) look(st *ipc.StatsInfo, netUp bool, elapsed time.Duration, woke bool) {
	w.missing = false
	if woke {
		w.woke, w.seen, w.silent, w.leftSince = true, false, 0, time.Time{}
	}
	if st == nil {
		w.seen, w.silent = false, 0
		return
	}
	switch {
	case w.seen && (st.RxBytes != w.rx || st.LastHandshake != w.handshake):
		w.silent, w.woke = 0, false
	case !netUp:
		w.silent = 0
	case w.seen && w.netUp:
		w.silent += min(elapsed, sleepTick) // a short sleep doesn't count
	}
	w.seen, w.rx, w.handshake, w.netUp = true, st.RxBytes, st.LastHandshake, netUp
}

// dead reports whether the tunnel can go although the server didn't say so.
// s is nil for profiles, which have no session the server would end.
func (w *tunnelWatch) dead(s *activeSession, now time.Time) bool {
	if s == nil {
		return w.silent >= silentProfile
	}
	handshake := now.Sub(time.Unix(w.handshake, 0))
	limit := s.limit
	if handshake > deadPeerLimit+sessionLimitMargin {
		limit = min(limit, deadPeerLimit)
	}
	return w.silent >= silentSession &&
		handshake > keysExpired+sessionLimitMargin && // a new one can take a moment
		now.Sub(s.lastOK) > limit+sessionLimitMargin
}

// trackedTunnel is a one-time tunnel of a connection this app holds.
type trackedTunnel struct {
	session *activeSession // nil for assigned and personal profiles
	close   func() bool    // false when it was already gone
}

func (a *App) trackedTunnelsLocked() map[string]trackedTunnel {
	tracked := make(map[string]trackedTunnel, len(a.mSessions)+len(a.mWGP)+len(a.mUserConfigTunnels))
	mc := a.mClient
	for serverID, s := range a.mSessions {
		tracked[s.tunnelID] = trackedTunnel{session: s, close: func() bool {
			if !a.endSession(serverID, s.sessionID, s.tunnelID) {
				return false
			}
			if mc != nil {
				go retryDeleteSession(mc, s.sessionID) // it may still have it
			}
			return true
		}}
	}
	for id, s := range a.mWGP {
		tracked[s.tunnelID] = trackedTunnel{close: func() bool {
			if a.wgpTunnelID(wgpPrefix+id) != s.tunnelID {
				return false
			}
			a.teardownWGProfile(id, true)
			return true
		}}
	}
	for key, tunnelID := range a.mUserConfigTunnels {
		tracked[tunnelID] = trackedTunnel{close: func() bool { return a.endUserConfigTunnel(key, tunnelID) }}
	}
	return tracked
}

// tunnelEnd is a tunnel to remove and the event that tells the user, if any.
type tunnelEnd struct {
	reason string
	event  string
	close  func() bool
}

func (a *App) endTunnel(e tunnelEnd) bool {
	if !e.close() {
		return false // disconnected or signed out meanwhile
	}
	log.Printf("removed a VPN tunnel: %s", e.reason)
	managed.CloseIdleConnections() // the ones through it are dead
	if e.event != "" && a.ctx != nil {
		runtime.EventsEmit(a.ctx, e.event)
	}
	return true
}

func lostEvent(w *tunnelWatch) string {
	if w != nil && w.woke {
		return "session.slept"
	}
	return "session.lost"
}

// lookAfterTunnels looks at the one-time tunnels, elapsed after the last time,
// and removes the ones that are dead or that nothing uses any more. It also
// ends the connections whose tunnel the service lost.
func (a *App) lookAfterTunnels(now time.Time, elapsed time.Duration, woke bool) {
	for _, e := range a.tunnelsToEnd(now, elapsed, woke) {
		go a.endTunnel(e) // taking a tunnel down can take seconds
	}
}

func (a *App) tunnelsToEnd(now time.Time, elapsed time.Duration, woke bool) (ends []tunnelEnd) {
	tunnels, err := a.tun.list()
	stats := map[string]*ipc.StatsInfo{}
	for _, t := range tunnels {
		if t.Ephemeral && t.Status == ipc.StatusConnected {
			if st, err := a.tun.stats(t.ID); err == nil {
				stats[t.ID] = st
			}
		}
	}
	netUp := len(stats) > 0 && a.tun.networkUp()

	a.mMu.Lock()
	defer a.mMu.Unlock()
	if err != nil { // the service can't be asked: nothing is known
		for _, w := range a.mWatch {
			w.look(nil, false, elapsed, woke)
		}
		return nil
	}
	tracked := a.trackedTunnelsLocked()
	watches := make(map[string]*tunnelWatch, len(tunnels))
	for _, t := range tunnels {
		tr, mine := tracked[t.ID]
		delete(tracked, t.ID)
		if !t.Ephemeral {
			continue
		}
		w := a.mWatch[t.ID]
		if w == nil {
			w = &tunnelWatch{}
		}
		watches[t.ID] = w
		w.look(stats[t.ID], netUp, elapsed, woke)

		if mine && (t.Status == ipc.StatusConnected || t.Status == ipc.StatusConnecting) {
			w.leftSince = time.Time{}
			if w.dead(tr.session, now) {
				ends = append(ends, tunnelEnd{"nothing comes through it any more", lostEvent(w), tr.close})
			}
			continue
		}
		if w.leftSince.IsZero() {
			w.leftSince = now
		}
		if now.Sub(w.leftSince) < leftoverAfter {
			continue
		}
		e := tunnelEnd{reason: "nothing uses it any more", close: tr.close}
		if !mine {
			e.close = func() bool { a.tun.remove(t.ID); return true }
		} else if tr.session != nil {
			e.event = lostEvent(w)
		}
		ends = append(ends, e)
	}
	// What is left in tracked is not in the service: it was restarted, and
	// one-time tunnels don't survive that. Only the second look in a row
	// counts, because a tunnel may have been imported after the list was read.
	for id, tr := range tracked {
		w := a.mWatch[id]
		if w == nil {
			w = &tunnelWatch{}
		}
		watches[id] = w
		if !w.missing {
			w.missing = true
			continue
		}
		e := tunnelEnd{reason: "the service no longer has it", close: func() bool {
			if !tr.close() {
				return false
			}
			// The service reports no change for a tunnel it doesn't have.
			signalTrayRefresh()
			a.kickLocalNet()
			return true
		}}
		if tr.session != nil {
			e.event = "session.lost"
		}
		ends = append(ends, e)
	}
	a.mWatch = watches
	return ends
}

// reachServer runs a server call the user waits for while connecting. When
// nothing answers, a dead tunnel of ours may be in the way: it is removed and
// the call made once more. Without this a connect right after waking, or its
// push approval, would wait for a server it can't reach.
func (a *App) reachServer(mc *managed.Client, call func() error) error {
	err := call()
	var unavailable *managed.UnavailableError
	if !errors.As(err, &unavailable) || unavailable.Status != 0 || !a.makeWay() {
		return err
	}
	a.mMu.Lock()
	current := a.mClient == mc
	a.mMu.Unlock()
	if !current {
		return err // signed out meanwhile
	}
	return call()
}

// makeWay removes the tunnels nothing can pass through, and reports whether
// trying again makes sense. The user is starting a connection, so the session
// limit doesn't matter here. Right after waking it waits until it is clear
// whether a tunnel is dead.
func (a *App) makeWay() bool {
	deadline := time.Now().Add(makeWayWait)
	lastNet := time.Now()
	for waited := false; ; waited = true {
		silent, undecided := a.silentTunnels(wallNow())
		removed := false
		for _, e := range silent {
			removed = a.endTunnel(e) || removed
		}
		if removed || !undecided {
			return removed || waited
		}
		if a.tun.networkUp() {
			lastNet = time.Now()
		}
		if time.Now().After(deadline) || time.Since(lastNet) > makeWayNetwork {
			return false
		}
		time.Sleep(makeWayPoll)
	}
}

// silentTunnels returns the tunnels nothing can pass through, and whether there
// are others that may turn out to be dead.
func (a *App) silentTunnels(now time.Time) (silent []tunnelEnd, undecided bool) {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	for id, tr := range a.trackedTunnelsLocked() {
		w := a.mWatch[id]
		if w == nil || w.missing {
			continue
		}
		expired := now.Sub(time.Unix(w.handshake, 0)) > keysExpired
		if expired && w.silent >= silentSession {
			silent = append(silent, tunnelEnd{"it blocked the way to the server", lostEvent(w), tr.close})
		} else if expired || w.woke {
			undecided = true
		}
	}
	return silent, undecided
}

// endSession removes a session's tunnel here and forgets it. It reports
// false when the session was already gone (another path ended it first).
func (a *App) endSession(serverID, sessionID, tunnelID string) bool {
	a.mMu.Lock()
	s, ok := a.mSessions[serverID]
	if !ok || s.sessionID != sessionID {
		a.mMu.Unlock()
		return false
	}
	delete(a.mSessions, serverID)
	if s.stopKA != nil {
		s.stopKA()
	}
	a.mMu.Unlock()
	a.tun.remove(tunnelID)
	return true
}

// endUserConfigTunnel is endSession for a personal profile.
func (a *App) endUserConfigTunnel(key, tunnelID string) bool {
	a.mMu.Lock()
	if a.mUserConfigTunnels[key] != tunnelID {
		a.mMu.Unlock()
		return false
	}
	delete(a.mUserConfigTunnels, key)
	name := a.mUserConfigs[key]
	a.mMu.Unlock()
	a.tun.remove(tunnelID)
	if a.ctx != nil {
		// The service forgot the tunnel; tell the UI under the profile's ID.
		runtime.EventsEmit(a.ctx, ipc.EventTunnelChanged, ipc.TunnelInfo{
			ID: key, Name: name, Status: ipc.StatusDisconnected,
			Addresses: []string{}, DNS: []string{}, Peers: []ipc.PeerInfo{},
		})
	}
	return true
}
