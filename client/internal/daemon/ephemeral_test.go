package daemon

import (
	"testing"
	"time"

	"wg-client/internal/ipc"
)

func TestEphemeralExpired(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	hs := func(d time.Duration) int64 { return now.Add(-d).Unix() }

	cases := []struct {
		name          string
		status        ipc.TunnelStatus
		created, up   time.Time
		lastHandshake int64
		want          bool
	}{
		{"just imported, not connected yet", ipc.StatusDisconnected, ago(30 * time.Second), time.Time{}, 0, false},
		{"disconnected and left behind", ipc.StatusDisconnected, ago(10 * time.Minute), time.Time{}, 0, true},
		{"failed and left behind", ipc.StatusError, ago(3 * time.Minute), time.Time{}, 0, true},
		{"connecting normally", ipc.StatusConnecting, ago(1 * time.Minute), time.Time{}, 0, false},
		{"stuck connecting", ipc.StatusConnecting, ago(10 * time.Minute), time.Time{}, 0, true},
		{"healthy, recent handshake", ipc.StatusConnected, ago(2 * time.Hour), ago(2 * time.Hour), hs(90 * time.Second), false},
		{"server removed the peer", ipc.StatusConnected, ago(2 * time.Hour), ago(2 * time.Hour), hs(6 * time.Minute), true},
		{"up, waiting for first handshake", ipc.StatusConnected, ago(1 * time.Minute), ago(1 * time.Minute), 0, false},
		{"up, never handshaked", ipc.StatusConnected, ago(5 * time.Minute), ago(4 * time.Minute), 0, true},
	}
	for _, c := range cases {
		if got := ephemeralExpired(c.status, c.created, c.up, c.lastHandshake, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// While the owner's app runs, only the app decides: to the service a server
// outage looks like the end of the session.
func TestReapLeavesTunnelsOfARunningApp(t *testing.T) {
	f := installFakeSystem(t)
	m, err := NewTunnelManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	running := map[string]bool{"u1": true}
	SetOwnerConnected(func(ownerID string) bool { return running[ownerID] })
	t.Cleanup(func() { ownerConnected.Store(nil) })

	dead := func(user string) string { // connected, never a handshake
		p := ipc.Principal{Platform: "test", UserID: user, Username: user}
		n := user[1:]
		info, err := m.ImportEphemeralTunnel(p, "Office "+user, wgConfigText(t, wgKey(t), "10.99."+n+".2/32", "10.99."+n+".0/24"))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.ConnectTunnel(p, info.ID); err != nil {
			t.Fatal(err)
		}
		m.mu.RLock()
		tn := m.tunnels[info.ID]
		m.mu.RUnlock()
		waitFor(t, "the tunnel to come up", func() bool { return tn.Status() == ipc.StatusConnected })
		return info.ID
	}
	exists := func(id string) bool {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.tunnels[id] != nil
	}
	mine, other := dead("u1"), dead("u2")
	later := time.Now().Add(time.Hour)

	m.reapEphemeral(later)
	if !exists(mine) {
		t.Fatal("the service took down a tunnel while its owner's app was running")
	}
	if exists(other) {
		t.Fatal("a dead tunnel stayed although its owner's app isn't running")
	}

	// The app was killed or the user signed out of the computer: the tunnel and
	// its keys must not stay behind.
	running["u1"] = false
	m.reapEphemeral(later)
	if exists(mine) {
		t.Fatal("a dead tunnel stayed after its owner's app was gone")
	}
	f.assertClean(t)
}
