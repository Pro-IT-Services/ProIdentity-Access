//go:build linux && lab

package remote

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// vpnHears waits until the VPN has heard exactly this. Whatever has changed, nobody has to wait for the look every ten seconds.
func (m *machine) vpnHears(why string, at uint16, people, sessions []string) {
	m.t.Helper()
	want := remotehook.Opening{People: people, Sessions: sessions}
	if at != 0 {
		want.At = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("192.168.213.78"), at)}
	}
	m.until(why, func() bool {
		o := m.vpn.opened.Load()
		return o == nil && reflect.DeepEqual(want, remotehook.Opening{}) || o != nil && reflect.DeepEqual(*o, want)
	})
}

// Who reaches the private port through the VPN: whoever may use remote management at all, and computers that were let in.
func TestThroughVPN(t *testing.T) {
	m := newMachine(t)
	setAddress(t, "lo:8", "192.168.213.78")
	defer setAddress(t, "lo:8", "0.0.0.0")
	m.on("127.0.0.1")
	relay := m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	port := m.c.setup.Port
	m.vpnHears("no VPN server", 0, []string{"u0"}, nil)
	*m.vpn.names = []string{"lo"}
	m.c.check()
	m.vpnHears("the VPN server is there, and there the relay's own address", port, []string{"u0"}, nil)
	check(t, relay.Process.Kill())
	m.vpnHears("the relay doesn't run, and anybody on the server could take its port", 0, []string{"u0"}, nil)
	m.run("relay", relayUser)
	m.vpnHears("it runs again", port, []string{"u0"}, nil)

	boss := m.boss()
	m.vpnHears("another person", port, []string{"u0", "u5"}, nil)
	carla := m.newcomer("u3")
	m.vpnHears("somebody is invited", port, []string{"u0", "u3", "u5"}, nil)
	m.lets(carla, false, text.SessionTerminal)
	m.vpnHears("and let in", port, []string{"u0", "u3", "u5"}, nil)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u3")} }, nil))
	m.vpnHears("taken out, and the invitation with it", port, []string{"u0", "u5"}, nil)

	// A computer. In this test everybody asks from 127.0.0.1.
	d := m.joined("computer")
	says := func(address, want string, sessions ...vpnSession) {
		t.Helper()
		m.people.mu.Lock()
		m.people.vpn = sessions
		m.people.mu.Unlock()
		if said, err := d.InVPN(address); err != nil || said != want {
			t.Errorf("%s with %v: %q %v", address, sessions, said, err)
		}
	}
	its := vpnSession{ID: "s1", Source: "127.0.0.1"}
	says("192.168.213.5", "unknown", its)
	check(t, m.add(d.Code(), "PC-ANNA"))
	says("192.168.213.5", "unknown")
	says("192.168.213.5", "unknown", vpnSession{ID: "s2", Source: "198.51.100.9"}) // somebody else's, elsewhere
	says("192.168.213.5", "unknown", its, vpnSession{ID: "s2", Source: "127.0.0.1"})
	says("10.1.1.1", "unknown", its)
	says("nonsense", "unknown", its)
	m.vpnHears("still only the people", port, []string{"u0", "u5"}, nil)
	says("192.168.213.5", "ok", its, vpnSession{ID: "s2", Source: "198.51.100.9"})
	m.vpnHears("the computer, whoever works there", port, []string{"u0", "u5"}, []string{"s1"})
	says("192.168.213.5", "ok", vpnSession{ID: "s3", Source: "127.0.0.1"})
	m.vpnHears("connected anew", port, []string{"u0", "u5"}, []string{"s3"})
	m.people.vpn = []vpnSession{{ID: "s4", Source: "198.51.100.9"}}
	pc := m.c.device(func(d *device) bool { return d.Name == "PC-ANNA" })
	if there, err := m.c.isAt(pc.sum, "192.168.213.5", "192.168.213.5"); !there || err != nil {
		t.Error("an agent of 0.8.0 whose question has come through the VPN:", there, err)
	}
	m.vpnHears("an agent of 0.8.0", port, []string{"u0", "u5"}, []string{"s4"})
	m.takeOut("PC-ANNA")
	m.vpnHears("the computer is taken out", port, []string{"u0", "u5"}, nil)

	other := freePort(t)
	moves := func(port uint16) {
		t.Helper()
		check(t, m.c.startWith(func(s *setup) { s.listen(s.Listen, port) }, "", store.Event{Username: "root"}))
		m.c.check()
	}
	moves(other)
	m.vpnHears("another port", other, []string{"u0", "u5"}, nil)
	taken, err := net.Listen("tcp", "192.168.213.78:0")
	check(t, err)
	defer taken.Close()
	moves(uint16(taken.Addr().(*net.TCPAddr).Port))
	m.vpnHears("another program has this port, and nobody is let to it", 0, []string{"u0", "u5"}, nil)
	moves(port)
	m.vpnHears("back", port, []string{"u0", "u5"}, nil)

	check(t, m.c.switchOff(store.Event{Username: "root"}))
	m.vpnHears("off", 0, nil, nil)
	moves(port)
	m.vpnHears("on again", port, []string{"u0", "u5"}, nil)
	m.c.work.Go("test", func() { panic("on purpose") })
	m.vpnHears("it has failed", 0, nil, nil)
}

// slowVPN needs a while for each pass over all sessions, and may fail.
type slowVPN struct {
	fakeVPN
	mu    sync.Mutex
	fails bool
	bad   bool // each pass ends with a panic
	heard []remotehook.Opening
}

func (v *slowVPN) Open(o remotehook.Opening) error {
	time.Sleep(50 * time.Millisecond)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.heard = append(v.heard, o)
	if v.bad {
		panic("on purpose")
	}
	if v.fails {
		return errors.New("the database is starting")
	}
	return nil
}

func (v *slowVPN) failing(on bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.fails = on
}

// passes waits until no more come, and says how many there were and whether the port is open now.
func (v *slowVPN) passes() (n int, open bool) {
	for before, i := -1, 0; n != before && i < 20; i++ {
		before = n
		time.Sleep(300 * time.Millisecond)
		v.mu.Lock()
		n = len(v.heard)
		open = n > 0 && len(v.heard[n-1].At) > 0
		v.mu.Unlock()
	}
	return n, open
}

// If the VPN couldn't bring every session in line, it is told again, also if everything is as before by then. And many changes at once don't
// make it go through all sessions for each of them.
func TestToldAgain(t *testing.T) {
	m := newMachine(t)
	setAddress(t, "lo:8", "192.168.213.78")
	defer setAddress(t, "lo:8", "0.0.0.0")
	v := &slowVPN{fakeVPN: fakeVPN{names: &[]string{"lo"}}}
	m.c.vpn = v
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.until("the port is open", func() bool { return len(m.c.opened.At) == 1 })
	before, open := v.passes()
	if !open {
		t.Fatal("the VPN hasn't heard that it is open")
	}
	m.c.check()
	if n, _ := v.passes(); n != before {
		t.Error("it is told although nothing is new")
	}

	invite := func(on bool) { // somebody more
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		if m.c.access.Invited = nil; on {
			m.c.access.Invited = map[string]int64{"u9": time.Now().Add(time.Hour).Unix()}
		}
		m.c.update()
	}
	has := func(n int) bool { return slices.Contains(v.heard[n-1].People, "u9") }
	invite(true)
	v.passes()
	v.failing(true)
	invite(false)
	n, _ := v.passes()
	v.failing(false)
	m.c.check() // the next look, and nothing has changed since
	if again, _ := v.passes(); again <= n || has(again) {
		t.Errorf("a right that was taken away while the VPN couldn't: %d passes, then %d", n, again)
	}
	v.failing(true)
	invite(true)
	v.passes()
	v.failing(false)
	invite(false) // as it was told before that
	if n, _ := v.passes(); has(n) {
		t.Error("given and taken away at such a moment: it stays")
	}

	before, _ = v.passes()
	m.c.mu.Lock()
	for i := range 60 {
		m.c.setup.Agents = append(m.c.setup.Agents, &device{State: accepted, Name: fmt.Sprint(i)})
	}
	m.c.mu.Unlock()
	for i := range 60 { // after a start of the server all computers come at once
		m.c.mu.Lock()
		m.c.setup.Agents[i].vpn = fmt.Sprintf("s%02d", i)
		m.c.update()
		m.c.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	n, _ = v.passes()
	if last := v.heard[n-1]; len(last.Sessions) != 60 {
		t.Error("the newest state hasn't come:", last)
	}
	if n -= before; n > 10 {
		t.Errorf("60 changes, and %d times through all sessions", n)
	}

	before, _ = v.passes()
	v.mu.Lock()
	v.bad = true
	v.mu.Unlock()
	invite(true)
	time.Sleep(time.Second)
	if n, open := v.passes(); n-before != 2 || open { // the change, and that everything is closed now
		t.Errorf("an error in the program: told %d times, open: %v", n-before, open)
	}
}

// Whoever has switched the filter off is told that this port is open there, too.
func TestNoFilter(t *testing.T) {
	c := New("config.yaml", nil, nil)
	c.vpn, c.host.State = fakeVPN{names: &[]string{}}, t.TempDir()
	filter := func() (n papers.Need, there bool) {
		list, _ := c.needs(nil, papers.DefaultPort)
		i := slices.IndexFunc(list, func(n papers.Need) bool { return n.What == papers.NeedFilter })
		if i < 0 {
			return n, false
		}
		return list[i], true
	}
	if n, there := filter(); there {
		t.Error(n)
	}
	t.Setenv("PROIDENTITY_WG_INPUT_FILTER", "off")
	if n, there := filter(); !there || n.OK || n.Must {
		t.Error(n, there)
	}
}

func TestSamePlace(t *testing.T) {
	for _, x := range []struct {
		a, b string
		same bool
	}{{"192.0.2.7", "192.0.2.7", true}, {"::ffff:192.0.2.7", "192.0.2.7", true}, {"192.0.2.7", "192.0.2.8", false}, {"2001:db8::1", "2001:db8::2:3", true},
		{"2001:db8::1", "2001:db8:0:1::1", false}, {"192.0.2.7", "2001:db8::1", false}, {"", "", false}} {
		if samePlace(x.a, x.b) != x.same {
			t.Error(x)
		}
	}
}
