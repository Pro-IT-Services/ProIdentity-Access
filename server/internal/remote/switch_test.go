//go:build linux && lab

package remote

import (
	"cmp"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/update/updatetest"
)

// gives puts a release of the agent with test keys into this server, and returns its folder.
func (m *machine) gives(version string, contents map[string][]byte) string {
	m.t.Helper()
	dir := updatetest.Folder(m.t, version, "0.0.0", contents)
	m.t.Setenv("PROIDENTITY_AGENTS_DIR", dir)
	before := releaseKeys
	releaseKeys = func() *relsig.Keys { return updatetest.Keys(m.t) }
	m.t.Cleanup(func() { releaseKeys = before })
	m.c.mu.Lock()
	m.c.agents.pack, m.c.agents.trouble = nil, ""
	m.c.mu.Unlock()
	m.c.openAgents()
	if m.c.agents.trouble != "" {
		m.t.Fatal(m.c.agents.trouble)
	}
	return dir
}

// panel is a full admin in a browser, behind a proxy on this machine that says https. The server has a permit for its domain.
func (m *machine) panel(who remotehook.Caller) func(method, path string, body, answer any) error {
	m.t.Setenv("PROIDENTITY_TRUST_LOOPBACK_PROXY", "1")
	m.verified()
	web := m.web(who)
	return func(method, path string, body, answer any) error {
		return client.Call(&http.Client{Transport: proxied{}}, method, web+path, body, answer)
	}
}

type proxied struct{ from, origin string } // the browser's address, and that of the panel

func (p proxied) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", p.from)
	r.Header.Set("Origin", cmp.Or(p.origin, "https://vpn.example.com"))
	return http.DefaultTransport.RoundTrip(r)
}

// The server has put the browser's address in the place of the proxy's before, if it believes that proxy.
func TestSecure(t *testing.T) {
	for what, c := range map[string]struct {
		from, named, proto string
		ok                 bool
	}{
		"behind a proxy that the server knows":        {"192.168.1.50", "192.168.1.50", "https", true},
		"the same without https":                      {"192.168.1.50", "192.168.1.50", "http", false},
		"behind a proxy that it doesn't know":         {"192.168.1.2:4711", "192.168.1.50", "https", false},
		"without a proxy, and the browser's own word": {"192.168.1.50:4711", "", "https", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.from
		r.Header.Set("X-Forwarded-For", c.named)
		r.Header.Set("X-Forwarded-Proto", c.proto)
		if n := secure(r, false); n.OK != c.ok {
			t.Errorf("%s: %+v", what, n)
		}
	}
}

func lacks(x papers.Switch) (list []string) {
	for _, n := range x.Needs {
		if !n.OK {
			list = append(list, n.What)
		}
		if n.OK == (n.Do != "") {
			list = append(list, "wrong words for "+n.What)
		}
	}
	return list
}

func TestSwitch(t *testing.T) {
	m := newMachine(t)
	m.c.raise = func() error { m.c.guardRelay(0); return nil }
	setAddress(t, "lo:9", "192.168.213.1")
	defer setAddress(t, "lo:9", "0.0.0.0")
	home := netip.MustParseAddr("192.168.213.1")
	told := m.tells()
	free, space := freeSpace, int64(30<<30)
	freeSpace = func(string) (int64, error) { return space, nil }
	defer func() { freeSpace = free }()

	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	ask := m.panel(petra)
	port := freePort(t) // above the range that may be chosen
	for port > 32767 || port < 1024 {
		port = port/2 + 1024
	}
	on := papers.SwitchOn{Addresses: []netip.Addr{home}, Port: port}
	var x papers.Switch
	check(t, ask("GET", "/switch", nil, &x))
	if l := lacks(x); x.State != papers.StateOff || !slices.Equal(l, []string{papers.NeedAgents}) || !slices.Contains(x.Found, home) || x.Port != papers.DefaultPort || !x.Ready() {
		t.Fatalf("%+v %v", x, l)
	}
	// Whatever is missing, the server finds it itself.
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("GET", "/switch", nil, nil))
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/switch/on", on, nil))
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/switch/off", nil, nil))
	refused(t, papers.CodeNotReady, m.panel(remotehook.Caller{Person: "u1", Admin: true})("POST", "/switch/on", on, nil)) // without 2FA
	refused(t, papers.CodeNotReady, client.Call(http.DefaultClient, "POST", m.web(petra)+"/switch/on", on, nil))          // without https
	for _, a := range []string{"192.168.213.2", "127.0.0.1", "0.0.0.0", "203.0.113.5"} {
		refused(t, papers.CodeNotReady, ask("POST", "/switch/on", papers.SwitchOn{Addresses: []netip.Addr{netip.MustParseAddr(a)}, Port: port}, nil))
	}
	space = 1 << 30
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", on, nil))
	space = 30 << 30
	other, err := net.Listen("tcp", netip.AddrPortFrom(home, port).String())
	check(t, err)
	refused(t, papers.CodeNotReady, ask("POST", "/switch/on", on, nil))
	other.Close()
	if m.c.setup != nil {
		t.Fatal("it was switched on")
	}

	check(t, ask("POST", "/switch/on", on, nil))
	if s := told.one(t, "Remote management was switched"); !strings.Contains(s, "petra") || !strings.Contains(s, "192.168.213.1") {
		t.Error(s)
	}
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("the relay has its port, and the tunnel none", func() bool { return len(m.c.relay.has) == 1 && m.c.tunnel.conn != nil && len(m.c.tunnel.has) == 0 })
	check(t, ask("GET", "/switch", nil, &x))
	if l := lacks(x); x.State != papers.StateSetup || x.Port != port || !slices.Equal(l, []string{papers.NeedAgents}) {
		t.Errorf("%+v %v", x, l)
	}
	m.setUp()
	mainKey := m.c.keys.server.MainKey
	m.stop()
	m.start()
	if m.c.state() != papers.StateOn {
		t.Error("after a new start it isn't on")
	}

	m.until("the relay is back", func() bool { return len(m.c.relay.has) == 1 })
	ask = m.panel(petra)
	check(t, ask("POST", "/switch/off", nil, nil))
	m.until("off means off", func() bool { return len(m.c.relay.has) == 0 && len(m.c.relay.copies) == 0 })
	if c, err := net.DialTimeout("tcp", netip.AddrPortFrom(home, port).String(), time.Second); err == nil {
		c.Close()
		t.Error("the port is open")
	}
	m.stop()
	m.start()
	ask = m.panel(petra)
	m.c.raise = func() error { m.c.guardRelay(0); return nil }
	if m.c.state() != papers.StateOff {
		t.Error("after a new start it is on again")
	}
	check(t, ask("POST", "/switch/on", on, nil))
	if m.c.keys == nil || m.c.keys.server.MainKey != mainKey || m.c.state() != papers.StateOn {
		t.Error("the keys from before aren't back")
	}
}

// Without its firewall rules the relay gets no port, and loses those that it has.
func TestWall(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.until("the relay has its port", func() bool { return len(m.c.relay.has) == 1 })
	m.stop()
	m.start()
	m.until("a new start changes nothing", func() bool { return len(m.c.relay.has) == 1 })
	rule := os.ErrPermission
	m.c.wall.set = func(int, uint16, bool) (int, error) { return 0, rule }
	m.c.guardRelay(0)
	m.until("the ports are closed", func() bool { return len(m.c.relay.has) == 0 && len(m.c.relay.copies) == 0 })
	if text, code := m.c.status(); code != 1 || !strings.Contains(text, "firewall rules") {
		t.Error(code, text)
	}
	rule = nil
	m.c.guardRelay(0)
	m.until("they are open again", func() bool { return len(m.c.relay.has) == 1 })

	// What a router sends on comes from outside, whatever address it has.
	m.c.wall.find = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil }
	m.c.guardRelay(0)
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.c.setup.Port).String()
	closes := func() bool {
		c, err := net.Dial("tcp", at)
		check(t, err)
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err = c.Read(make([]byte, 1))
		return err != nil && !os.IsTimeout(err)
	}
	for end := time.Now().Add(5 * time.Second); !closes(); {
		if time.Now().After(end) {
			t.Fatal("a router gets in")
		}
	}
	m.c.wall.find = func() ([]netip.Addr, error) { return nil, nil }
	m.c.guardRelay(0)
	for end := time.Now().Add(5 * time.Second); closes(); {
		if time.Now().After(end) {
			t.Fatal("nobody gets in any more")
		}
	}
}

// In Docker another container sets the rules, and names the address that root has chosen.
func TestGuard(t *testing.T) {
	m := newMachine(t)
	m.c.host.Containers = true
	m.c.began = time.Now().Add(-time.Hour)
	m.on("192.168.213.7")
	if why := m.c.paused(); !strings.Contains(why, "sudo proidentity remote on") {
		t.Errorf("without the guard it goes on: %q", why)
	}
	says := func(change func(*local.Message)) (answer string) {
		c, err := local.Dial(local.Path(m.host().Run))
		check(t, err)
		defer c.Close()
		msg := local.Message{Do: "guard", Build: m.c.build, Args: []string{"192.168.213.8:7555"}, Routers: []netip.Addr{netip.MustParseAddr("192.168.213.254")}}
		if change != nil {
			change(&msg)
		}
		check(t, c.Send(msg))
		c.GiveUpAfter(5 * time.Second)
		a, _, err := c.Receive()
		check(t, err)
		time.Sleep(50 * time.Millisecond)
		return a.Do
	}
	if a := says(nil); a != "answer" || m.c.paused() != "" || !slices.Equal(m.c.wall.routers, []netip.Addr{netip.MustParseAddr("192.168.213.254")}) {
		t.Error(a, m.c.paused(), m.c.wall.routers)
	}
	if l := m.c.relayAddresses(); !slices.Equal(l, []string{"192.168.213.8:7555"}) {
		t.Error("devices don't hear the address in .env:", l)
	}
	if says(func(m *local.Message) { m.Text = "no iptables" }); !strings.Contains(m.c.paused(), "no iptables") {
		t.Error(m.c.paused())
	}
	old := func(m *local.Message) { m.Build = "00000000000000ff" }
	if a, b := says(old), says(old); a != "restart" || b != "answer" || !strings.Contains(m.c.paused(), "another version") {
		t.Error(a, b, m.c.paused())
	}
	says(nil)
	if m.c.paused() != "" {
		t.Error(m.c.paused())
	}
	m.c.host.Containers = false
}
