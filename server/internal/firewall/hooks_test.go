package firewall

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeHost keeps whole chains in order, as iptables -S prints them.
type fakeHost struct {
	chains map[string][]string // rules without "-A <chain> "
	after  func()              // called after every change
}

func (h *fakeHost) changed() error {
	if h.after != nil {
		h.after()
	}
	return nil
}

// refuses is an error if a chain that iptables would need isn't there.
func (h *fakeHost) refuses(c string, spec []string) error {
	names := []string{c}
	if target := spec[len(spec)-1]; strings.HasPrefix(target, "WG-") {
		names = append(names, target)
	}
	for _, name := range names {
		if _, ok := h.chains[name]; !ok {
			return fmt.Errorf("chain %s does not exist", name)
		}
	}
	return nil
}

func (h *fakeHost) Append(_, c string, spec ...string) error {
	if err := h.refuses(c, spec); err != nil {
		return err
	}
	h.chains[c] = append(h.chains[c], strings.Join(spec, " "))
	return h.changed()
}

func (h *fakeHost) Insert(_, c string, pos int, spec ...string) error {
	if err := h.refuses(c, spec); err != nil {
		return err
	}
	if pos < 1 || pos > len(h.chains[c])+1 {
		return fmt.Errorf("no position %d in %s", pos, c)
	}
	h.chains[c] = slices.Insert(h.chains[c], pos-1, strings.Join(spec, " "))
	return h.changed()
}

func (h *fakeHost) AppendUnique(table, c string, spec ...string) error {
	if ok, err := h.Exists(table, c, spec...); err != nil || ok {
		return err
	}
	return h.Append(table, c, spec...)
}

func (h *fakeHost) Exists(_, c string, spec ...string) (bool, error) {
	if err := h.refuses(c, spec); err != nil {
		return false, err
	}
	return slices.Contains(h.chains[c], strings.Join(spec, " ")), nil
}

func (h *fakeHost) Delete(_, c string, spec ...string) error {
	i := slices.Index(h.chains[c], strings.Join(spec, " "))
	if n, err := strconv.Atoi(spec[0]); err == nil && len(spec) == 1 {
		i = n - 1
	}
	if i < 0 || i >= len(h.chains[c]) {
		return fmt.Errorf("no such rule in %s: %v", c, spec)
	}
	h.chains[c] = slices.Delete(h.chains[c], i, i+1)
	return h.changed()
}

func (h *fakeHost) DeleteIfExists(table, c string, spec ...string) error {
	if ok, err := h.Exists(table, c, spec...); err != nil || !ok {
		return err
	}
	return h.Delete(table, c, spec...)
}

func (h *fakeHost) List(_, c string) ([]string, error) {
	if _, ok := h.chains[c]; !ok {
		return nil, fmt.Errorf("chain %s does not exist", c)
	}
	out := []string{"-N " + c}
	for _, r := range h.chains[c] {
		out = append(out, "-A "+c+" "+r)
	}
	return out, nil
}

func (h *fakeHost) ChainExists(_, c string) (bool, error) { _, ok := h.chains[c]; return ok, nil }
func (h *fakeHost) NewChain(_, c string) error            { h.chains[c] = nil; return h.changed() }
func (h *fakeHost) ClearChain(_, c string) error          { h.chains[c] = nil; return h.changed() }

type packet struct {
	iface, src, proto string
	dport             int
	reply             bool // belongs to an open connection
}

// allows runs a packet through a chain. What no rule decides is allowed.
func (h *fakeHost) allows(c string, p packet) bool { return h.verdict(c, p) != "DROP" }

func (h *fakeHost) verdict(c string, p packet) string {
	for _, rule := range h.chains[c] {
		f, match, target := strings.Fields(rule), true, ""
		for i := 0; i+1 < len(f); i++ {
			switch v := f[i+1]; f[i] {
			case "-i":
				prefix, wild := strings.CutSuffix(v, "+")
				match = match && (v == p.iface || wild && strings.HasPrefix(p.iface, prefix))
			case "-s":
				match = match && v == p.src+"/32"
			case "-p":
				match = match && v == p.proto
			case "--dport":
				match = match && v == strconv.Itoa(p.dport)
			case "--ctstate":
				match = match && p.reply
			case "-j":
				target = v
			}
		}
		if !match || target == "NFLOG" {
			continue
		}
		if target == "ACCEPT" || target == "DROP" {
			return target
		}
		if v := h.verdict(target, p); v != "" {
			return v
		}
	}
	return ""
}

// hostWithOldHooks is a host with its own rules, as version 0.7.36 left it.
func hostWithOldHooks() *fakeHost {
	return &fakeHost{chains: map[string][]string{
		"DOCKER-USER":    nil,
		"DOCKER-FORWARD": {"-i docker0 -j ACCEPT"},
		"FORWARD": {
			"-j DOCKER-USER",
			"-j DOCKER-FORWARD",
			"-p tcp --dport 3389 -j ACCEPT",
			"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
			"-i wg+ -j WG-VPN",
			"-i wg+ -m limit --limit 60/min --limit-burst 20 -j NFLOG --nflog-group 100 --nflog-prefix wg-deny:",
			"-i wg+ -j DROP",
			"-p tcp --dport 5900 -j ACCEPT",
		},
		"INPUT": {
			"-p tcp --dport 22 -j ACCEPT",
			"-i wg+ -j WG-VPN-IN",
			"-p tcp --dport 5900 -j ACCEPT",
		},
		"WG-VPN": {"-s 10.8.1.2/32 -d 10.1.0.5/32 -i wg0 -p tcp --dport 443 -j ACCEPT"},
		"WG-VPN-IN": {
			"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
			"-p udp --dport 53 -j ACCEPT",
			"-j WG-VPN",
			"-j DROP",
		},
	}}
}

var (
	client  = packet{iface: "wg0", src: "10.8.1.2", proto: "tcp"}
	granted = with(client, 443)
	other   = with(client, 8080)
	// unknown comes from a wg... interface that nobody made a rule for.
	unknown = packet{iface: "wg-lab", src: "10.9.0.2", proto: "tcp", dport: 8080}
)

func with(p packet, port int) packet { p.dport = port; return p }

// watch fails the test if a client gets further than allowed at any moment.
func watch(t *testing.T, h *fakeHost, blocked map[string][]packet) {
	h.after = func() {
		for c, packets := range blocked {
			for _, p := range packets {
				if h.allows(c, p) {
					t.Fatalf("%s lets %+v through for a moment:\n%s", c, p, strings.Join(h.chains[c], "\n"))
				}
			}
		}
	}
}

// start does what the server does when it starts.
func start(t *testing.T, m *Manager, ifaces ...string) {
	t.Helper()
	if err := m.ensureChains(); err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if err := m.EnsureInterface(iface); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.EnsureCatchAll(); err != nil {
		t.Fatal(err)
	}
}

func checkHooks(t *testing.T, h *fakeHost) {
	t.Helper()
	for c, target := range map[string]string{"FORWARD": forwardChain, "INPUT": inputChain} {
		rules := h.chains[c]
		if first := "-i wg0 -j " + target; rules[0] != first {
			t.Errorf("first rule of %s is %q, want %q", c, rules[0], first)
		}
		ours := 0
		for _, r := range rules {
			if strings.Contains(r, "-i wg") {
				ours++
			}
		}
		if ours != 2 {
			t.Errorf("%d rules of ours in %s, want 2:\n%s", ours, c, strings.Join(rules, "\n"))
		}
	}
	// The rule for other interfaces is where 0.7.36 had it after a start.
	if want := "-i wg+ -j " + forwardChain; h.chains["FORWARD"][len(h.chains["FORWARD"])-1] != want {
		t.Errorf("last rule of FORWARD isn't %q", want)
	}
	if want := "-i wg+ -j " + inputChain; h.chains["INPUT"][2] != want {
		t.Errorf("INPUT is %q, want %q third", h.chains["INPUT"], want)
	}
	// The host allows these for everyone, not for VPN clients.
	for c, ports := range map[string][]int{"FORWARD": {3389, 5900}, "INPUT": {22, 5900}} {
		for _, port := range ports {
			if h.allows(c, with(client, port)) {
				t.Errorf("a rule of the host in %s still lets VPN clients through to %d", c, port)
			}
		}
	}
	if !h.allows("FORWARD", granted) || !h.allows("INPUT", granted) {
		t.Error("a granted resource is blocked")
	}
	if p := with(client, 50000); !h.allows("FORWARD", packet{iface: p.iface, src: p.src, proto: p.proto, dport: p.dport, reply: true}) {
		t.Error("clients can't answer connections opened to them")
	}
	if !h.allows("INPUT", packet{iface: "wg0", src: "10.8.1.2", proto: "udp", dport: 53}) {
		t.Error("DNS on the gateway is blocked")
	}
	// Everyone else is none of our business.
	if lan := (packet{iface: "eth0", src: "192.0.2.7", proto: "tcp", dport: 3389}); !h.allows("FORWARD", lan) {
		t.Error("traffic of the host's own networks is blocked")
	}
}

// A15: the hooks of our servers come before the host's rules, those of an older
// version are replaced, and nothing opens up on the way there.
func TestHooksComeFirstAndMoveWithoutAGap(t *testing.T) {
	h := hostWithOldHooks()
	host := []string{"-j DOCKER-USER", "-j DOCKER-FORWARD", "-p tcp --dport 3389 -j ACCEPT",
		"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "-p tcp --dport 5900 -j ACCEPT"}
	// 5900 is blocked only by the old rules, so they can't go too early.
	watch(t, h, map[string][]packet{"FORWARD": {other, unknown, with(client, 5900)}, "INPUT": {other, unknown, with(client, 5900)}})
	m := &Manager{ipt: h, filterInput: true}
	start(t, m, "wg0")
	checkHooks(t, h)
	if got := h.chains["FORWARD"][1 : len(h.chains["FORWARD"])-1]; !slices.Equal(got, host) {
		t.Errorf("the host's rules changed:\n%s", strings.Join(got, "\n"))
	}
	first := fmt.Sprint(h.chains)

	// The next start, with everything in its place and stricter: nothing the
	// host allows may get through for a moment either.
	watch(t, h, map[string][]packet{"FORWARD": {other, unknown, with(client, 3389)}, "INPUT": {other, unknown, with(client, 22)}})
	start(t, &Manager{ipt: h, filterInput: true}, "wg0")
	if now := fmt.Sprint(h.chains); now != first {
		t.Errorf("the second start changed the rules:\n%s\n%s", first, now)
	}
}

// R1: a tunnel the admin runs for something else keeps what the host allows it,
// and stays blocked where the host has no rule for it, as before.
func TestAnotherTunnelOfTheHostKeepsWorking(t *testing.T) {
	h := hostWithOldHooks()
	h.chains["FORWARD"] = append([]string{"-i wg-office -j ACCEPT"}, h.chains["FORWARD"]...)
	office := packet{iface: "wg-office", src: "10.9.0.2", proto: "tcp", dport: 22}
	blocked := 0
	h.after = func() {
		if !h.allows("FORWARD", office) || !h.allows("INPUT", office) {
			blocked++
		}
	}
	m := &Manager{ipt: h, filterInput: true}
	start(t, m, "wg0")
	h.chains["DOCKER-USER"] = []string{"-j RETURN"}
	h.chains["FORWARD"] = slices.Insert(h.chains["FORWARD"], 0, "-j DOCKER-USER")
	m.restoreHooks()
	if blocked > 0 {
		t.Errorf("another tunnel of the host was blocked after %d changes:\n%s", blocked, strings.Join(h.chains["INPUT"], "\n"))
	}
	for _, port := range []int{5900, 8080} { // the host's rule for 5900 comes after ours
		if h.allows("INPUT", packet{iface: "wg-office", src: "10.9.0.2", proto: "tcp", dport: port}) {
			t.Errorf("port %d of the host is no longer blocked for other interfaces named wg...", port)
		}
	}
}

// R2: Docker puts its rules first when it starts, also after us.
func TestHooksGoBackInFrontWhenDockerStarts(t *testing.T) {
	h := hostWithOldHooks()
	m := &Manager{ipt: h, filterInput: true}
	start(t, m, "wg0", "wg1", "office")
	reset := func() {
		h.after = func() { t.Fatal("rules changed although ours are first") }
		if m.restoreHooks() {
			t.Fatal("restored although nothing had changed")
		}
		h.after = nil
	}
	reset()

	// Port 8080 is a container's, open to everyone.
	h.chains["DOCKER-FORWARD"] = append(h.chains["DOCKER-FORWARD"], "-p tcp --dport 8080 -j ACCEPT")
	h.chains["FORWARD"] = append([]string{"-j DOCKER-USER", "-j DOCKER-FORWARD"}, h.chains["FORWARD"]...)
	if !h.allows("FORWARD", other) {
		t.Fatal("the test needs a rule that lets clients through")
	}
	filtered := func() {
		t.Helper()
		for _, iface := range []string{"wg0", "wg1", "office"} {
			p := other
			p.iface = iface
			if h.allows("FORWARD", p) || h.allows("INPUT", p) {
				t.Errorf("clients on %s aren't filtered", iface)
			}
		}
	}
	// The host allows 3389 behind our hooks. That mustn't work while they move.
	watch(t, h, map[string][]packet{"FORWARD": {with(client, 3389)}})
	if !m.restoreHooks() {
		t.Fatal("not noticed")
	}
	h.after = nil
	filtered()
	if !h.allows("FORWARD", granted) {
		t.Error("a granted resource is blocked")
	}
	reset()

	// Someone cleared the whole firewall.
	h.chains = map[string][]string{"FORWARD": {}, "INPUT": {}}
	if !m.restoreHooks() {
		t.Fatal("not noticed")
	}
	filtered()
	reset()

	// A deleted server's hook doesn't come back.
	if err := m.RemoveInterface("wg1"); err != nil {
		t.Fatal(err)
	}
	h.chains["FORWARD"] = append([]string{"-j DROP"}, h.chains["FORWARD"]...)
	m.restoreHooks()
	if s := fmt.Sprint(h.chains); strings.Contains(s, "wg1") {
		t.Errorf("rules left for the deleted server: %s", s)
	}
}

func TestInputFilterOffLeavesTheHostAlone(t *testing.T) {
	h := hostWithOldHooks()
	h.chains["INPUT"] = append(h.chains["INPUT"], "-i wg+ -j DROP") // the admin's own
	m := &Manager{ipt: h}
	start(t, m, "wg0")
	if want := []string{"-p tcp --dport 22 -j ACCEPT", "-p tcp --dport 5900 -j ACCEPT", "-i wg+ -j DROP"}; !slices.Equal(h.chains["INPUT"], want) {
		t.Errorf("INPUT = %q, want %q", h.chains["INPUT"], want)
	}
	if h.allows("FORWARD", with(client, 3389)) {
		t.Error("FORWARD isn't filtered")
	}
	if m.restoreHooks() {
		t.Error("the missing INPUT hook counts as a change")
	}
	// Turned off after it was on.
	h = hostWithOldHooks()
	start(t, &Manager{ipt: h, filterInput: true}, "wg0")
	start(t, &Manager{ipt: h}, "wg0")
	if s := strings.Join(h.chains["INPUT"], "\n"); strings.Contains(s, "wg") {
		t.Errorf("INPUT is still filtered:\n%s", s)
	}
}

// N12: an interface that isn't named wg... is filtered by its exact name.
func TestInterfaceWithAnotherNameIsFiltered(t *testing.T) {
	h := hostWithOldHooks()
	m := &Manager{ipt: h, filterInput: true}
	start(t, m, "wg0")
	office := packet{iface: "office", src: "10.8.1.2", proto: "tcp", dport: 3389}
	if !h.allows("FORWARD", office) {
		t.Fatal("the test needs an interface that wg+ misses")
	}
	for i := 0; i < 2; i++ {
		if err := m.EnsureInterface("office"); err != nil {
			t.Fatal(err)
		}
		if h.allows("FORWARD", office) || h.allows("INPUT", office) {
			t.Fatal("clients on the interface aren't filtered")
		}
		if office2 := (packet{iface: "office2", src: "10.8.1.2", proto: "tcp", dport: 3389}); !h.allows("FORWARD", office2) {
			t.Fatal("another interface is filtered too")
		}
		// The next start, with clients possibly still on the interface.
		watch(t, h, map[string][]packet{"FORWARD": {office}, "INPUT": {office}})
		start(t, m, "wg0")
		h.after = nil
	}
	if err := m.RemoveInterface("office"); err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(h.chains); strings.Contains(s, "office") {
		t.Fatalf("rules left for the deleted server: %s", s)
	}
}
