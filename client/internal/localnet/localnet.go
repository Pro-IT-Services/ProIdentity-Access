// Package localnet decides whether this device is on a VPN server's own
// network ("Disable VPN on local network"), from the checks the server lists
// in GET /api/v1/local-network. See docs/local-network-api.md in the server
// repository.
//
// Nothing about the device's networks is sent anywhere or logged.
package localnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ProbeTimeout is how long a probe (TCP connect or one ping) may take.
const ProbeTimeout = 1500 * time.Millisecond

// ErrPingUnsupported: this platform can't send an ICMP echo; a port-less
// probe then counts as not passing.
var ErrPingUnsupported = errors.New("ping not supported here")

// Rule is one server's checks, as the server sent them.
type Rule struct {
	ServerID string
	// PublicIP: nil = no public address set (skipped), else the server's
	// verdict on where the request came from.
	PublicIP *bool
	Subnets  []string
	Probe    string
}

// Iface is a network interface of the device with the addresses on it.
type Iface struct {
	Name     string
	Up       bool
	Loopback bool
	// Tunnel: a VPN adapter (this app's WireGuard/OpenVPN, the system VPN...);
	// its addresses describe the tunnel, not the network the device is on.
	Tunnel bool
	// DialUp: a PPP adapter. PPPoE and modem lines are one, but so are the
	// system's own VPN connections, so Tunnel is set as well.
	DialUp bool
	// NoGateway: the system says it leads nowhere else (a virtual switch, an
	// address without a router). Always false where that isn't known.
	NoGateway bool
	Addrs     []netip.Addr
}

// Env is how the checks reach the system; tests replace it.
type Env struct {
	Interfaces func() ([]Iface, error)
	DialTCP    func(ctx context.Context, ap netip.AddrPort, timeout time.Duration) error
	Ping       func(ctx context.Context, addr netip.Addr, timeout time.Duration) error
}

// SystemEnv uses the real interfaces, TCP and ICMP of this device.
func SystemEnv() Env {
	return Env{Interfaces: systemInterfaces, DialTCP: dialTCP, Ping: ping}
}

// ParseProbe parses a probe target: "ip" or "ip:port" ("[v6]:port"). Host
// names and zones are refused; nothing is ever resolved.
func ParseProbe(s string) (addr netip.Addr, port uint16, err error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return netip.Addr{}, 0, errors.New("bad probe")
		}
		return ap.Addr().Unmap(), ap.Port(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, 0, errors.New("bad probe")
	}
	return a.Unmap(), 0, nil
}

// LocalAddrs returns the device's addresses on interfaces that are up, not
// loopback and not a VPN tunnel.
func LocalAddrs(ifaces []Iface) []netip.Addr {
	var out []netip.Addr
	for _, i := range ifaces {
		if !i.Up || i.Loopback || i.Tunnel {
			continue
		}
		for _, a := range i.Addrs {
			if a.IsValid() {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

// NetworkUp reports whether the device is on a network other than a VPN: some
// interface has an address that isn't self-assigned, and a gateway. A dial-up
// adapter needs only the address.
func NetworkUp() bool {
	ifaces, err := systemInterfaces()
	return err == nil && networkUp(ifaces)
}

func networkUp(ifaces []Iface) bool {
	for _, i := range ifaces {
		if i.DialUp {
			// With another network up the answer is yes either way. With none it
			// is the line itself, because a VPN needs a network to run over.
			i.Tunnel, i.NoGateway = false, false
		}
		if i.NoGateway {
			continue
		}
		for _, a := range LocalAddrs([]Iface{i}) {
			if !a.IsLinkLocalUnicast() {
				return true
			}
		}
	}
	return false
}

func inSubnets(addrs []netip.Addr, subnets []string) bool {
	for _, s := range subnets {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		p = p.Masked()
		for _, a := range addrs {
			if p.Contains(a.WithZone("")) {
				return true
			}
		}
	}
	return false
}

// Evaluate says whether the device is on the network of the server the rule
// belongs to. requestOK is false when the rule comes from an earlier reply
// because the server couldn't be asked now: a public address check then
// fails. addrs are LocalAddrs of the device.
func Evaluate(ctx context.Context, r Rule, requestOK bool, addrs []netip.Addr, env Env) bool {
	checks := 0
	if r.PublicIP != nil {
		if !requestOK || !*r.PublicIP {
			return false
		}
		checks++
	}
	if hasAny(r.Subnets) {
		if !inSubnets(addrs, r.Subnets) {
			return false
		}
		checks++
	}
	if strings.TrimSpace(r.Probe) != "" {
		addr, port, err := ParseProbe(r.Probe)
		if err != nil {
			return false // when in doubt, the app offers the VPN
		}
		if !probe(ctx, addr, port, env) {
			return false
		}
		checks++
	}
	return checks > 0
}

func hasAny(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

func probe(ctx context.Context, addr netip.Addr, port uint16, env Env) bool {
	if port != 0 {
		return env.DialTCP != nil && env.DialTCP(ctx, netip.AddrPortFrom(addr, port), ProbeTimeout) == nil
	}
	if env.Ping == nil {
		return false
	}
	for try := 0; try < 2; try++ { // try twice
		err := env.Ping(ctx, addr, ProbeTimeout)
		if err == nil {
			return true
		}
		if errors.Is(err, ErrPingUnsupported) || ctx.Err() != nil {
			return false
		}
	}
	return false
}

// verdict is the outcome of one server's checks.
type verdict struct {
	local bool
	// confirmed: the server itself saw the request come from its public
	// address. Subnets and probes alone can match on any other network that
	// uses the same private addresses.
	confirmed bool
}

// ServerResult is the verdict for one server.
type ServerResult struct {
	Local     bool  `json:"local"`
	Confirmed bool  `json:"confirmed"`  // local, and the server confirmed the public address
	CheckedAt int64 `json:"checked_at"` // unix milliseconds
}

// Result is the latest verdict for every server that has the feature on. A
// server not listed is never local.
type Result struct {
	Servers   map[string]ServerResult `json:"servers"`
	CheckedAt int64                   `json:"checked_at"` // unix milliseconds, 0 = never
	// Paused: a tunnel of this app is up or connecting, so nothing was
	// checked and no server counts as local.
	Paused bool `json:"paused"`
}

// Checker keeps the last reply and verdicts in memory and runs one check at
// a time.
type Checker struct {
	// Fetch asks the server for the rules (nil, nil when nobody is signed
	// in). An error means the server couldn't be asked.
	Fetch func(ctx context.Context) ([]Rule, error)
	// TunnelActive reports whether any tunnel of this app is up or connecting.
	TunnelActive func() bool
	Env          Env
	// OnChange is called (outside the lock) after a check changed a verdict.
	OnChange func(Result)
	Now      func() time.Time

	mu      sync.Mutex
	rules   []Rule // last reply that came back
	result  Result
	at      time.Time // when result was made
	network string    // the device's addresses when that check started
	running chan struct{}
	gen     uint64 // bumped by Reset: a check started before it is dropped
}

// now is wall-clock time: Go's monotonic clock may stand still while the
// computer sleeps, which would make an old verdict look new.
func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().Round(0)
}

func emptyResult() Result { return Result{Servers: map[string]ServerResult{}} }

// staleAfter: the background checks run every 3 minutes, so a verdict older
// than this is a leftover and no server counts as local.
const staleAfter = 5 * time.Minute

// Current returns the last verdicts without checking.
func (c *Checker) Current() Result {
	if c == nil {
		return emptyResult()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.youngerLocked(staleAfter) {
		return emptyResult()
	}
	return c.copyLocked()
}

func (c *Checker) youngerLocked(maxAge time.Duration) bool {
	age := c.now().Sub(c.at)
	return !c.at.IsZero() && age >= 0 && age <= maxAge
}

// recent: the last check is at most maxAge old and the device is still on the
// network it was made on.
func (c *Checker) recent(maxAge time.Duration) bool {
	network := c.networkNow()
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.result.Paused && c.youngerLocked(maxAge) && c.network == network
}

// networkNow is the device's addresses, to notice a change of network.
func (c *Checker) networkNow() string {
	if c.Env.Interfaces == nil {
		return ""
	}
	ifaces, err := c.Env.Interfaces()
	if err != nil {
		return ""
	}
	return fmt.Sprint(LocalAddrs(ifaces))
}

func (c *Checker) copyLocked() Result {
	r := Result{Servers: make(map[string]ServerResult, len(c.result.Servers)), CheckedAt: c.result.CheckedAt, Paused: c.result.Paused}
	for k, v := range c.result.Servers {
		r.Servers[k] = v
	}
	return r
}

// Reset forgets the reply and verdicts (sign-out, another account).
func (c *Checker) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.rules, c.result, c.at = nil, emptyResult(), time.Time{}
	c.gen++
	c.mu.Unlock()
	if c.OnChange != nil {
		c.OnChange(emptyResult())
	}
}

// Expire forgets the verdicts but keeps the reply: until the next check no
// server counts as local.
func (c *Checker) Expire() Result {
	if c == nil {
		return emptyResult()
	}
	c.mu.Lock()
	changed := len(c.result.Servers) > 0
	c.result, c.at = emptyResult(), time.Time{}
	c.mu.Unlock()
	if changed && c.OnChange != nil {
		c.OnChange(emptyResult())
	}
	return emptyResult()
}

// Fresh returns verdicts no older than maxAge: when the last ones are older
// (or were paused, or made on another network), it checks now and waits up to
// wait for it. Past that no server counts as local, and the check finishes in
// the background.
func (c *Checker) Fresh(maxAge, wait time.Duration) Result {
	if c.recent(maxAge) {
		if c.TunnelActive != nil && c.TunnelActive() {
			return c.pause()
		}
		return c.Current()
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if r := c.Check(ctx); r.Paused {
		return r
	}
	if c.recent(maxAge) {
		return c.Current()
	}
	return c.Expire()
}

// Check runs a check (or joins the one running) and waits for it until ctx
// ends; then it returns the latest verdicts.
func (c *Checker) Check(ctx context.Context) Result {
	if c.TunnelActive != nil && c.TunnelActive() {
		return c.pause()
	}
	c.mu.Lock()
	done := c.running
	if done == nil {
		done = make(chan struct{})
		c.running = done
		gen := c.gen
		go c.run(gen, done)
	}
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return c.Current()
}

// pause: a tunnel is up, so no server counts as local; nothing is checked.
func (c *Checker) pause() Result {
	c.mu.Lock()
	servers := make(map[string]ServerResult, len(c.result.Servers))
	changed := !c.result.Paused
	ts := c.now().UnixMilli()
	for id, s := range c.result.Servers {
		if s.Local {
			changed = true
		}
		servers[id] = ServerResult{Local: false, CheckedAt: ts}
	}
	c.result = Result{Servers: servers, CheckedAt: ts, Paused: true}
	c.at = c.now()
	r := c.copyLocked()
	c.mu.Unlock()
	if changed && c.OnChange != nil {
		c.OnChange(r)
	}
	return r
}

// runTimeout bounds one whole check (request + probes) in the background.
const runTimeout = 20 * time.Second

func (c *Checker) run(gen uint64, done chan struct{}) {
	defer func() {
		c.mu.Lock()
		if c.running == done {
			c.running = nil
		}
		c.mu.Unlock()
		close(done)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()

	network := c.networkNow()
	var rules []Rule
	requestOK := false
	if c.Fetch != nil {
		r, err := c.Fetch(ctx)
		if err == nil {
			rules, requestOK = r, true
		}
	}
	c.mu.Lock()
	if gen != c.gen {
		c.mu.Unlock()
		return
	}
	if requestOK {
		c.rules = rules
	} else {
		rules = c.rules // reuse the last reply; public address checks fail
	}
	c.mu.Unlock()

	servers := evaluateAll(ctx, rules, requestOK, c.Env)

	// A tunnel came up meanwhile: what was seen may describe it.
	if c.TunnelActive != nil && c.TunnelActive() {
		c.pause()
		return
	}
	ts := c.now()
	res := Result{Servers: make(map[string]ServerResult, len(servers)), CheckedAt: ts.UnixMilli()}
	for id, v := range servers {
		res.Servers[id] = ServerResult{Local: v.local, Confirmed: v.confirmed, CheckedAt: ts.UnixMilli()}
	}
	c.mu.Lock()
	if gen != c.gen {
		c.mu.Unlock()
		return
	}
	changed := c.result.Paused || !sameVerdicts(c.result.Servers, res.Servers)
	c.result, c.at, c.network = res, ts, network
	out := c.copyLocked()
	c.mu.Unlock()
	if changed && c.OnChange != nil {
		c.OnChange(out)
	}
}

// evaluateAll checks every rule (probes in parallel). When the interfaces
// can't be listed, subnet checks fail.
func evaluateAll(ctx context.Context, rules []Rule, requestOK bool, env Env) map[string]verdict {
	out := make(map[string]verdict, len(rules))
	if len(rules) == 0 {
		return out
	}
	var addrs []netip.Addr
	if env.Interfaces != nil {
		if ifaces, err := env.Interfaces(); err == nil {
			addrs = LocalAddrs(ifaces)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range rules {
		if r.ServerID == "" {
			continue
		}
		wg.Add(1)
		go func(r Rule) {
			defer wg.Done()
			v := verdict{local: Evaluate(ctx, r, requestOK, addrs, env)}
			v.confirmed = v.local && requestOK && r.PublicIP != nil && *r.PublicIP
			mu.Lock()
			// The same server twice: local only if every entry says so.
			if prev, seen := out[r.ServerID]; seen {
				v = verdict{v.local && prev.local, v.confirmed && prev.confirmed}
			}
			out[r.ServerID] = v
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	return out
}

func sameVerdicts(a, b map[string]ServerResult) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w.Local != v.Local || w.Confirmed != v.Confirmed {
			return false
		}
	}
	return true
}
