package localnet

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolp(b bool) *bool { return &b }

var errNo = errors.New("no")

// fakeEnv: the device has the given interfaces; TCP answers on open, ping on
// pingable.
type fakeEnv struct {
	ifaces   []Iface
	open     map[string]bool
	pingable map[string]bool
	noPing   bool
	pings    atomic.Int32
	dials    atomic.Int32
}

func (f *fakeEnv) env() Env {
	return Env{
		Interfaces: func() ([]Iface, error) { return f.ifaces, nil },
		DialTCP: func(_ context.Context, ap netip.AddrPort, _ time.Duration) error {
			f.dials.Add(1)
			if f.open[ap.String()] {
				return nil
			}
			return errNo
		},
		Ping: func(_ context.Context, a netip.Addr, _ time.Duration) error {
			f.pings.Add(1)
			if f.noPing {
				return ErrPingUnsupported
			}
			if f.pingable[a.String()] {
				return nil
			}
			return errNo
		},
	}
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

var office = []Iface{
	{Name: "Wi-Fi", Up: true, Addrs: addrs("192.168.100.23", "fe80::1")},
	{Name: "Loopback", Up: true, Loopback: true, Addrs: addrs("127.0.0.1", "::1")},
	{Name: "Office VPN", Up: true, Tunnel: true, Addrs: addrs("10.8.0.5")},
	{Name: "Ethernet", Up: false, Addrs: addrs("172.16.5.9")},
}

func TestEvaluate(t *testing.T) {
	f := &fakeEnv{
		ifaces:   office,
		open:     map[string]bool{"192.168.100.1:443": true, "[fd00::1]:22": true},
		pingable: map[string]bool{"192.168.100.1": true},
	}
	env := f.env()
	a := LocalAddrs(f.ifaces)
	cases := []struct {
		name      string
		rule      Rule
		requestOK bool
		want      bool
	}{
		{"all three pass", Rule{PublicIP: boolp(true), Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"}, true, true},
		{"public ip from elsewhere", Rule{PublicIP: boolp(false), Subnets: []string{"192.168.100.0/24"}}, true, false},
		{"public ip only", Rule{PublicIP: boolp(true)}, true, true},
		{"null public ip, subnet", Rule{PublicIP: nil, Subnets: []string{"192.168.100.0/24"}}, true, true},
		{"subnet not here", Rule{Subnets: []string{"192.168.200.0/24"}}, true, false},
		{"one of several subnets", Rule{Subnets: []string{"10.0.0.0/8", "192.168.0.0/16"}}, true, true},
		{"tunnel address doesn't count", Rule{Subnets: []string{"10.8.0.0/24"}}, true, false},
		{"loopback doesn't count", Rule{Subnets: []string{"127.0.0.0/8"}}, true, false},
		{"interface down doesn't count", Rule{Subnets: []string{"172.16.0.0/12"}}, true, false},
		{"bad subnet ignored, other matches", Rule{Subnets: []string{"nonsense", "192.168.100.0/24"}}, true, true},
		{"only bad subnets", Rule{Subnets: []string{"nonsense"}}, true, false},
		{"unmasked prefix", Rule{Subnets: []string{"192.168.100.77/24"}}, true, true},
		{"empty lists and probe: no check made", Rule{Subnets: []string{}, Probe: ""}, true, false},
		{"blank subnet entries: no check made", Rule{Subnets: []string{" "}}, true, false},
		{"tcp probe answers", Rule{Probe: "192.168.100.1:443"}, true, true},
		{"tcp probe refused", Rule{Probe: "192.168.100.1:444"}, true, false},
		{"ipv6 tcp probe", Rule{Probe: "[fd00::1]:22"}, true, true},
		{"ping answers", Rule{Probe: "192.168.100.1"}, true, true},
		{"ping no answer", Rule{Probe: "192.168.100.2"}, true, false},
		{"host name probe refused", Rule{Probe: "router.office:443"}, true, false},
		{"zone probe refused", Rule{Probe: "fe80::1%eth0"}, true, false},
		{"subnet ok but probe fails", Rule{Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.9:443"}, true, false},
		{"request failed: public ip set fails", Rule{PublicIP: boolp(true), Subnets: []string{"192.168.100.0/24"}}, false, false},
		{"request failed: no public ip, subnet still checked", Rule{Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Evaluate(context.Background(), tc.rule, tc.requestOK, a, env); got != tc.want {
				t.Fatalf("Evaluate = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluateSkipsProbeWhenEarlierCheckFails(t *testing.T) {
	f := &fakeEnv{ifaces: office, open: map[string]bool{"192.168.100.1:443": true}}
	Evaluate(context.Background(), Rule{PublicIP: boolp(false), Probe: "192.168.100.1:443"}, true, LocalAddrs(office), f.env())
	if f.dials.Load() != 0 {
		t.Fatal("probe ran although the public address check failed")
	}
}

func TestPingTriesTwiceAndUnsupported(t *testing.T) {
	f := &fakeEnv{}
	if Evaluate(context.Background(), Rule{Probe: "10.0.0.1"}, true, nil, f.env()) {
		t.Fatal("local without answer")
	}
	if f.pings.Load() != 2 {
		t.Fatalf("pings = %d, want 2", f.pings.Load())
	}
	f = &fakeEnv{noPing: true, pingable: map[string]bool{"10.0.0.1": true}}
	if Evaluate(context.Background(), Rule{Probe: "10.0.0.1"}, true, nil, f.env()) {
		t.Fatal("port-less probe passed where ping is unsupported")
	}
	if f.pings.Load() != 1 {
		t.Fatalf("pings = %d, want 1 (unsupported is not retried)", f.pings.Load())
	}
}

func TestParseProbe(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.1":       "192.168.1.1/0",
		" 192.168.1.1:443 ": "192.168.1.1/443",
		"[fd00::1]:22":      "fd00::1/22",
		"fd00::1":           "fd00::1/0",
		"::ffff:10.0.0.1":   "10.0.0.1/0",
	} {
		a, p, err := ParseProbe(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := a.String() + "/" + itoa(p); got != want {
			t.Fatalf("%q = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "host", "host:443", "1.2.3.4:0", "1.2.3.4:99999", "fd00::1:22x", "fe80::1%eth0", "[fe80::1%eth0]:22", "http://1.2.3.4"} {
		if _, _, err := ParseProbe(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func itoa(p uint16) string {
	if p == 0 {
		return "0"
	}
	s := ""
	for p > 0 {
		s = string(rune('0'+p%10)) + s
		p /= 10
	}
	return s
}

func TestVPNAdapterNames(t *testing.T) {
	for _, s := range []string{"WireGuard Tunnel", "Wintun Userspace Tunnel", "ProIdentity OpenVPN TAP 2", "OpenVPN Data Channel Offload", "TAP-Windows Adapter V9"} {
		if !vpnAdapterText(s) {
			t.Fatalf("%q not seen as VPN", s)
		}
	}
	for _, s := range []string{"Intel(R) Wi-Fi 6 AX201 160MHz", "Realtek PCIe GbE Family Controller", "Ethernet", "Wi-Fi"} {
		if vpnAdapterText(s) {
			t.Fatalf("%q seen as VPN", s)
		}
	}
	for _, s := range []string{"utun3", "ipsec0", "ppp0", "tun0", "wg0"} {
		if !tunnelNamePrefix(s) {
			t.Fatalf("%q not seen as tunnel", s)
		}
	}
	if tunnelNamePrefix("en0") {
		t.Fatal("en0 seen as tunnel")
	}
}

// checker builds a Checker over a fake server reply.
type fakeServer struct {
	mu    sync.Mutex
	rules []Rule
	err   error
	calls int
}

func (s *fakeServer) fetch(context.Context) ([]Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.rules, s.err
}

func TestCheckerRequestFailureReusesLastReply(t *testing.T) {
	f := &fakeEnv{ifaces: office, open: map[string]bool{"192.168.100.1:443": true}}
	srv := &fakeServer{rules: []Rule{
		{ServerID: "with-ip", PublicIP: boolp(true), Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"},
		{ServerID: "no-ip", PublicIP: nil, Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"},
	}}
	c := &Checker{Fetch: srv.fetch, Env: f.env()}
	r := c.Check(context.Background())
	if !r.Servers["with-ip"].Local || !r.Servers["no-ip"].Local || r.CheckedAt == 0 {
		t.Fatalf("first check = %+v", r)
	}

	srv.mu.Lock()
	srv.rules, srv.err = nil, errors.New("offline")
	srv.mu.Unlock()
	r = c.Check(context.Background())
	if r.Servers["with-ip"].Local {
		t.Fatal("public address check counted although the server couldn't be asked")
	}
	if !r.Servers["no-ip"].Local {
		t.Fatal("subnets/probe of the last reply were not reused")
	}
}

func TestCheckerNoReplyYetAndEmptyList(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{err: errors.New("offline")}
	c := &Checker{Fetch: srv.fetch, Env: f.env()}
	if r := c.Check(context.Background()); len(r.Servers) != 0 {
		t.Fatalf("servers without any reply = %+v", r.Servers)
	}
	srv.err, srv.rules = nil, []Rule{}
	if r := c.Check(context.Background()); len(r.Servers) != 0 {
		t.Fatalf("servers for an empty reply = %+v", r.Servers)
	}
}

func TestCheckerSkipsWhileTunnelUp(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{rules: []Rule{{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}}}}
	var up atomic.Bool
	var changes atomic.Int32
	c := &Checker{Fetch: srv.fetch, Env: f.env(), TunnelActive: up.Load, OnChange: func(Result) { changes.Add(1) }}

	if r := c.Check(context.Background()); !r.Servers["s1"].Local {
		t.Fatalf("not local: %+v", r)
	}
	up.Store(true)
	calls := srv.calls
	r := c.Check(context.Background())
	if !r.Paused || r.Servers["s1"].Local {
		t.Fatalf("while a tunnel is up = %+v", r)
	}
	if srv.calls != calls {
		t.Fatal("server asked while a tunnel is up")
	}
	// Fresh doesn't check either, even with a recent result.
	if r := c.Fresh(time.Hour, time.Second); !r.Paused || r.Servers["s1"].Local {
		t.Fatalf("fresh while a tunnel is up = %+v", r)
	}
	// The tunnel goes down: a check runs again even though the last result is recent.
	up.Store(false)
	if r := c.Fresh(time.Hour, time.Second); r.Paused || !r.Servers["s1"].Local {
		t.Fatalf("after the tunnel went down = %+v", r)
	}
	if changes.Load() < 3 {
		t.Fatalf("changes = %d", changes.Load())
	}
}

func TestCheckerTunnelComesUpDuringCheck(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	var up atomic.Bool
	srv := func(context.Context) ([]Rule, error) {
		up.Store(true) // connected while the request ran
		return []Rule{{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}}}, nil
	}
	c := &Checker{Fetch: srv, Env: f.env(), TunnelActive: up.Load}
	if r := c.Check(context.Background()); r.Servers["s1"].Local || !r.Paused {
		t.Fatalf("result = %+v", r)
	}
}

func TestCheckerFreshReusesRecentResult(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{rules: []Rule{{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}}}}
	now := time.Unix(1000, 0)
	c := &Checker{Fetch: srv.fetch, Env: f.env(), Now: func() time.Time { return now }}
	c.Fresh(30*time.Second, time.Second)
	c.Fresh(30*time.Second, time.Second)
	if srv.calls != 1 {
		t.Fatalf("calls = %d, want 1 (second result was recent)", srv.calls)
	}
	now = now.Add(31 * time.Second)
	c.Fresh(30*time.Second, time.Second)
	if srv.calls != 2 {
		t.Fatalf("calls = %d, want 2 (result older than 30 s)", srv.calls)
	}
}

func TestCheckerFreshWaitsAtMost(t *testing.T) {
	release := make(chan struct{})
	slow := func(ctx context.Context) ([]Rule, error) {
		<-release
		return []Rule{{ServerID: "s1", PublicIP: boolp(true)}}, nil
	}
	c := &Checker{Fetch: slow, Env: (&fakeEnv{}).env()}
	start := time.Now()
	r := c.Fresh(30*time.Second, 50*time.Millisecond)
	if time.Since(start) > 2*time.Second || len(r.Servers) != 0 {
		t.Fatalf("fresh = %+v after %v", r, time.Since(start))
	}
	close(release)
	// The check finishes in the background; the next call sees it.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Current().Servers["s1"].Local {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background check never landed")
}

func TestCheckerResetDropsRunningCheck(t *testing.T) {
	release := make(chan struct{})
	slow := func(ctx context.Context) ([]Rule, error) {
		<-release
		return []Rule{{ServerID: "s1", PublicIP: boolp(true)}}, nil
	}
	c := &Checker{Fetch: slow, Env: (&fakeEnv{}).env()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	c.Check(ctx)
	c.Reset() // signed out while the request ran
	close(release)
	time.Sleep(100 * time.Millisecond)
	if len(c.Current().Servers) != 0 {
		t.Fatalf("result of the old account kept: %+v", c.Current())
	}
}

func TestDuplicateServerEntries(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	got := evaluateAll(context.Background(), []Rule{
		{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}},
		{ServerID: "s1", Subnets: []string{"10.99.0.0/16"}},
		{ServerID: "", Subnets: []string{"192.168.100.0/24"}},
	}, true, f.env())
	if len(got) != 1 || got["s1"].local {
		t.Fatalf("got %+v", got)
	}
}

func TestOnlyTheServerConfirms(t *testing.T) {
	f := &fakeEnv{ifaces: office, open: map[string]bool{"192.168.100.1:443": true}}
	srv := &fakeServer{rules: []Rule{
		{ServerID: "public", PublicIP: boolp(true)},
		{ServerID: "all", PublicIP: boolp(true), Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"},
		{ServerID: "lookalike", Subnets: []string{"192.168.100.0/24"}, Probe: "192.168.100.1:443"},
		{ServerID: "public but not here", PublicIP: boolp(true), Subnets: []string{"10.99.0.0/16"}},
		{ServerID: "twice", PublicIP: boolp(true)},
		{ServerID: "twice", Subnets: []string{"192.168.100.0/24"}},
	}}
	c := &Checker{Fetch: srv.fetch, Env: f.env()}
	r := c.Check(context.Background())
	for id, want := range map[string][2]bool{ // local, confirmed
		"public": {true, true}, "all": {true, true}, "lookalike": {true, false},
		"public but not here": {false, false}, "twice": {true, false},
	} {
		if s := r.Servers[id]; s.Local != want[0] || s.Confirmed != want[1] {
			t.Errorf("%s: local=%v confirmed=%v, want %v", id, s.Local, s.Confirmed, want)
		}
	}
}

// A change from "confirmed" to "only looks like it" must reach the UI.
func TestCheckerReportsLostConfirmation(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{rules: []Rule{{ServerID: "s1", PublicIP: boolp(true)}}}
	var changes atomic.Int32
	c := &Checker{Fetch: srv.fetch, Env: f.env(), OnChange: func(Result) { changes.Add(1) }}
	c.Check(context.Background())
	srv.rules = []Rule{{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}}}
	c.Check(context.Background())
	if changes.Load() != 2 {
		t.Fatalf("changes = %d, want 2", changes.Load())
	}
}

// The office answered a while ago; now the device is elsewhere and the check
// can't finish in time: nothing counts as local, and nothing old is shown.
func TestCheckerOldResultIsNotLocal(t *testing.T) {
	var hang atomic.Bool
	release := make(chan struct{})
	fetch := func(context.Context) ([]Rule, error) {
		if hang.Load() {
			<-release
		}
		return []Rule{{ServerID: "s1", PublicIP: boolp(true)}}, nil
	}
	var mu sync.Mutex
	now := time.Unix(1000, 0)
	var changes atomic.Int32
	c := &Checker{Fetch: fetch, Env: (&fakeEnv{ifaces: office}).env(), OnChange: func(Result) { changes.Add(1) },
		Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	if r := c.Fresh(30*time.Second, time.Second); !r.Servers["s1"].Confirmed {
		t.Fatalf("at the office: %+v", r)
	}

	hang.Store(true)
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	if r := c.Fresh(30*time.Second, 50*time.Millisecond); r.Servers["s1"].Local {
		t.Fatalf("old result used: %+v", r)
	}
	if c.Current().Servers["s1"].Local {
		t.Fatal("old result still shown")
	}
	before := changes.Load()
	close(release)
	for deadline := time.Now().Add(2 * time.Second); !c.Current().Servers["s1"].Local; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the late check never landed")
		}
	}
	time.Sleep(20 * time.Millisecond)
	if changes.Load() == before {
		t.Fatal("the UI wasn't told about the late result")
	}
}

func TestCheckerCurrentDropsLeftovers(t *testing.T) {
	now := time.Unix(1000, 0)
	c := &Checker{Env: (&fakeEnv{ifaces: office}).env(), Now: func() time.Time { return now },
		Fetch: func(context.Context) ([]Rule, error) { return []Rule{{ServerID: "s1", PublicIP: boolp(true)}}, nil }}
	c.Check(context.Background())
	now = now.Add(4 * time.Minute) // between two background checks
	if !c.Current().Servers["s1"].Local {
		t.Fatal("dropped before the next background check was due")
	}
	now = now.Add(time.Hour)
	if c.Current().Servers["s1"].Local {
		t.Fatal("an hour-old result still counts as local")
	}
	now = time.Unix(500, 0) // the clock was set back
	if c.Current().Servers["s1"].Local {
		t.Fatal("a result from the future counts as local")
	}
}

func TestCheckerNoticesAnotherNetwork(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{rules: []Rule{{ServerID: "s1", PublicIP: boolp(true)}}}
	c := &Checker{Fetch: srv.fetch, Env: f.env()}
	c.Fresh(30*time.Second, time.Second)
	srv.rules = []Rule{{ServerID: "s1", PublicIP: boolp(false)}}
	f.ifaces = []Iface{{Name: "Wi-Fi", Up: true, Addrs: addrs("10.20.30.40")}}
	if r := c.Fresh(30*time.Second, time.Second); r.Servers["s1"].Local || srv.calls != 2 {
		t.Fatalf("result of the last network reused: %+v (asked %d times)", r, srv.calls)
	}
}

func TestExpire(t *testing.T) {
	f := &fakeEnv{ifaces: office}
	srv := &fakeServer{rules: []Rule{{ServerID: "s1", Subnets: []string{"192.168.100.0/24"}}}}
	c := &Checker{Fetch: srv.fetch, Env: f.env()}
	c.Check(context.Background())
	c.Expire()
	if len(c.Current().Servers) != 0 {
		t.Fatal("verdicts kept")
	}
	srv.err = errors.New("offline")
	if !c.Check(context.Background()).Servers["s1"].Local {
		t.Fatal("the last reply must stay usable")
	}
	(*Checker)(nil).Expire()
}

func TestNetworkUp(t *testing.T) {
	if !networkUp(office) {
		t.Fatal("office Wi-Fi not seen as a network")
	}
	for name, i := range map[string]Iface{
		"only a VPN":             {Up: true, Tunnel: true, Addrs: addrs("10.8.0.5")},
		"loopback":               {Up: true, Loopback: true, Addrs: addrs("127.0.0.1")},
		"not up":                 {Addrs: addrs("192.168.1.5")},
		"self-assigned address":  {Up: true, Addrs: addrs("169.254.10.2", "fe80::1")},
		"virtual switch, no way": {Up: true, NoGateway: true, Addrs: addrs("172.20.0.1")},
	} {
		if networkUp([]Iface{i}) {
			t.Errorf("%s counts as a network", name)
		}
	}
}

// PPPoE and modem lines look like the system's own VPN connections.
func TestDialUpLineIsANetwork(t *testing.T) {
	line := Iface{Name: "Provider", Up: true, Tunnel: true, DialUp: true, NoGateway: true, Addrs: addrs("100.64.3.7")}
	port := Iface{Name: "Ethernet", Up: true, NoGateway: true, Addrs: addrs("169.254.10.2")}
	vpn := Iface{Name: "Office", Up: true, Tunnel: true, Addrs: addrs("10.8.0.5")}
	if !networkUp([]Iface{port, vpn, line}) {
		t.Error("the only internet connection doesn't count as a network")
	}
	// Nothing changes for the check whether this is the server's own network.
	if a := LocalAddrs([]Iface{line}); len(a) != 0 {
		t.Errorf("dial-up counts for the local network check: %v", a)
	}
	line.Addrs = nil
	if networkUp([]Iface{line}) {
		t.Error("a line without an address counts as a network")
	}
	line.Up, line.Addrs = false, addrs("100.64.3.7")
	if networkUp([]Iface{line}) {
		t.Error("a line that isn't up counts as a network")
	}
}
