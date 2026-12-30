package firewall

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/ti-mo/conntrack"
	"proidentity/internal/ports"
)

const (
	// chain holds the rules of the connected clients.
	chain = "WG-VPN"
	// forwardChain filters what VPN clients send on to other networks.
	forwardChain = "WG-VPN-FWD"
	// inputChain filters traffic from VPN clients to the gateway host itself.
	inputChain = "WG-VPN-IN"
	// holdChain drops everything. It stands in for a hook while that is moved.
	holdChain = "WG-VPN-HOLD"

	// vpnIfaces is iptables' wildcard for every interface named wg...
	vpnIfaces = "wg+"

	// hookCheckEvery is how often to look whether our hooks still come first.
	hookCheckEvery = 15 * time.Second
)

// Rule describes a single firewall rule: destination CIDR and optional port list.
// Ports is a comma-separated list of ports/ranges, e.g. "80,443,8080-8090".
// If Ports is empty, all traffic to the CIDR is allowed.
type Rule struct {
	CIDR  string // destination CIDR, e.g. "10.0.1.0/24" or "192.168.1.5/32"
	Ports string // optional, e.g. "80,443"
	Proto string // only with Ports: "tcp". Empty: tcp and udp
}

// iptablesAPI is the subset of go-iptables the manager uses (faked in tests).
type iptablesAPI interface {
	Append(table, chain string, rulespec ...string) error
	AppendUnique(table, chain string, rulespec ...string) error
	Insert(table, chain string, pos int, rulespec ...string) error
	Exists(table, chain string, rulespec ...string) (bool, error)
	DeleteIfExists(table, chain string, rulespec ...string) error
	Delete(table, chain string, rulespec ...string) error
	List(table, chain string) ([]string, error)
	ChainExists(table, chain string) (bool, error)
	NewChain(table, chain string) error
	ClearChain(table, chain string) error
}

// Manager handles per-session iptables rules in the WG-VPN FORWARD chain.
type Manager struct {
	ipt iptablesAPI
	// filterInput: also filter what clients reach on this host itself.
	filterInput bool
	// openFlows opens the kernel's table of open connections.
	openFlows func() (flowTable, error)

	// hookMu guards hooked, the interfaces of our servers, and their hooks.
	hookMu sync.Mutex
	hooked []string
}

func NewManager() (*Manager, error) {
	ipt, err := iptables.New()
	if err != nil {
		return nil, fmt.Errorf("iptables init: %w", err)
	}
	m := &Manager{
		ipt:         ipt,
		filterInput: os.Getenv("PROIDENTITY_WG_INPUT_FILTER") != "off",
		openFlows:   openConntrack,
	}
	if err := ensureIPForward(ipForwardPath); err != nil {
		return nil, err
	}
	if err := m.ensureChains(); err != nil {
		return nil, err
	}
	return m, nil
}

const ipForwardPath = "/proc/sys/net/ipv4/ip_forward"

// ensureIPForward turns on IP forwarding unless it already is. In a container
// /proc/sys is read-only and forwarding comes from the container's sysctl, so
// only a failed write when it's actually off is a problem.
func ensureIPForward(path string) error {
	if current, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(current)) == "1" {
		return nil
	}
	if err := os.WriteFile(path, []byte("1"), 0644); err != nil {
		return fmt.Errorf("enable ip_forward: %w (in a container, set the sysctl net.ipv4.ip_forward=1)", err)
	}
	return nil
}

// NflogGroup is the netfilter NFLOG group number used for denied wg traffic.
// The userspace consumer in internal/denial subscribes to this group.
const NflogGroup = 100

// ensureChains sets up our chains. EnsureInterface and EnsureCatchAll send the
// traffic of VPN clients through them.
func (m *Manager) ensureChains() error {
	// Allow ESTABLISHED/RELATED packets in FORWARD so response traffic from
	// resources back to VPN clients is not dropped. It doesn't concern what
	// clients send, so it stays behind the host's rules.
	if err := m.appendUnique("filter", "FORWARD",
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT",
	); err != nil {
		return fmt.Errorf("established rule: %w", err)
	}

	if err := m.ensureChain(chain); err != nil {
		return err
	}
	if err := m.fillChain(holdChain); err != nil {
		return err
	}
	// Clients also answer connections that were opened to them, hence the first
	// rule. What isn't granted is reported to userspace, then dropped. NFLOG is
	// rate-limited to avoid thundering during a port scan or misconfigured client.
	if err := m.fillChain(forwardChain,
		[]string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		[]string{"-j", chain},
		denyLogRule(),
	); err != nil {
		return err
	}
	// FORWARD only covers routed traffic, so without this every service
	// listening on the host is open to every client. Allowed: replies, ping, DNS
	// (servers often point clients at a resolver on the gateway), and whatever
	// the client's resource grants cover (the WG-VPN rules).
	// PROIDENTITY_WG_INPUT_FILTER=off disables it.
	if m.filterInput {
		if err := m.fillChain(inputChain,
			[]string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
			[]string{"-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"},
			[]string{"-p", "udp", "--dport", "53", "-j", "ACCEPT"},
			[]string{"-p", "tcp", "--dport", "53", "-j", "ACCEPT"},
			[]string{"-j", chain},
			denyLogRule(),
		); err != nil {
			return err
		}
	}
	return nil
}

func denyLogRule() []string {
	return []string{"-m", "limit", "--limit", "60/min", "--limit-burst", "20",
		"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NflogGroup), "--nflog-prefix", "wg-deny:"}
}

// ensureChain creates one of our chains if it isn't there yet.
func (m *Manager) ensureChain(name string) error {
	exists, err := m.ipt.ChainExists("filter", name)
	if err != nil {
		return fmt.Errorf("check chain %s: %w", name, err)
	}
	if !exists {
		if err := m.ipt.NewChain("filter", name); err != nil {
			return fmt.Errorf("create chain %s: %w", name, err)
		}
	}
	return nil
}

// fillChain gives one of our own chains exactly these rules and a final DROP.
// Clients' traffic may already be going through it, so the DROP comes first and
// the others are put in front of it: at no moment does anything pass that the
// rules don't allow.
func (m *Manager) fillChain(name string, rules ...[]string) error {
	if err := m.ensureChain(name); err != nil {
		return err
	}
	if err := m.insert(name, 1, "-j", "DROP"); err != nil {
		return err
	}
	lines, err := m.ipt.List("filter", name)
	if err != nil {
		return fmt.Errorf("iptables -t filter -S %s: %w", name, err)
	}
	old := -1 // the DROP just added
	for _, line := range lines {
		if strings.HasPrefix(line, "-A ") {
			old++
		}
	}
	for ; old > 0; old-- {
		if err := m.ipt.Delete("filter", name, "2"); err != nil { // by number: the second rule
			return fmt.Errorf("%s: %w", iptablesCommand("-D", "filter", name, "2"), err)
		}
	}
	for i, rule := range rules {
		if err := m.insert(name, i+1, rule...); err != nil {
			return err
		}
	}
	return nil
}

// EnsureInterface filters the clients of one of our servers, ahead of the host's
// own rules: there, an "allow" from ufw, Docker or the admin would let clients
// reach what they weren't given. It needs the exact name, because the host can
// have other tunnels named wg... whose rules are none of our business.
func (m *Manager) EnsureInterface(iface string) error {
	m.hookMu.Lock()
	defer m.hookMu.Unlock()
	if err := m.hookInterface(iface); err != nil {
		return err
	}
	if !slices.Contains(m.hooked, iface) {
		m.hooked = append(m.hooked, iface)
	}
	return nil
}

// RemoveInterface undoes EnsureInterface when the server is deleted.
func (m *Manager) RemoveInterface(iface string) error {
	m.hookMu.Lock()
	defer m.hookMu.Unlock()
	m.hooked = slices.DeleteFunc(m.hooked, func(name string) bool { return name == iface })
	if err := m.unhook("FORWARD", iface, forwardChain); err != nil {
		return err
	}
	return m.unhook("INPUT", iface, inputChain)
}

// EnsureCatchAll blocks what comes from any other interface named wg..., as all
// versions did. That stays behind the host's own rules, so a tunnel the admin
// runs for something else can be allowed there. Call it when the servers have
// their own hooks: until then, the rules of an older version, which are removed
// here, may be all that filters their clients.
func (m *Manager) EnsureCatchAll() error {
	// In FORWARD it goes to the end at every start. The new rule comes before
	// the earlier one goes, so there is always one.
	spec := []string{"-i", vpnIfaces, "-j", forwardChain}
	had, err := m.ipt.Exists("filter", "FORWARD", spec...)
	if err == nil {
		err = m.ipt.Append("filter", "FORWARD", spec...)
	}
	if err == nil && had {
		err = m.ipt.Delete("filter", "FORWARD", spec...) // the first of the two
	}
	if err != nil {
		return fmt.Errorf("move to the end: %s: %w", iptablesCommand("-A", "filter", "FORWARD", spec...), err)
	}
	m.removeOldForwardRules()
	if !m.filterInput {
		return m.unhook("INPUT", vpnIfaces, inputChain)
	}
	return m.appendUnique("filter", "INPUT", "-i", vpnIfaces, "-j", inputChain)
}

// WatchHooks keeps our hooks first while the server runs: Docker puts its rules
// ahead of everything whenever it starts, which can be after us. onRestored is
// called after they had to be put back.
func (m *Manager) WatchHooks(onRestored func()) {
	go func() {
		for range time.Tick(hookCheckEvery) {
			if m.restoreHooks() {
				onRestored()
			}
		}
	}()
}

// restoreHooks puts the hooks of our servers first again if they no longer are,
// and reports whether it had to.
func (m *Manager) restoreHooks() bool {
	m.hookMu.Lock()
	defer m.hookMu.Unlock()
	restored := false
	for _, iface := range m.hooked {
		first, err := m.isHooked(iface)
		if err == nil && first {
			continue
		}
		if err == nil && !restored {
			log.Printf("warn: another program (Docker, for example) changed the host's firewall. Putting the rules for VPN clients first again.")
			restored = true
			err = m.ensureChains() // it may have cleared everything
		}
		if err == nil {
			err = m.hookInterface(iface)
		}
		if err != nil {
			log.Printf("warn: filter %s: %v", iface, err)
		}
	}
	return restored
}

func (m *Manager) isHooked(iface string) (bool, error) {
	first, err := m.isFirst("FORWARD", iface, forwardChain)
	if err != nil || !first || !m.filterInput {
		return first, err
	}
	return m.isFirst("INPUT", iface, inputChain)
}

// isFirst reports whether the jump from base to one of our chains comes before
// every rule that isn't one of these jumps too.
func (m *Manager) isFirst(base, iface, target string) (bool, error) {
	lines, err := m.ipt.List("filter", base)
	if err != nil {
		return false, fmt.Errorf("iptables -t filter -S %s: %w", base, err)
	}
	for _, line := range lines {
		if line == "-A "+base+" -i "+iface+" -j "+target {
			return true, nil
		}
		if strings.HasPrefix(line, "-A ") && !strings.HasSuffix(line, " -j "+target) {
			return false, nil
		}
	}
	return false, nil
}

// hookInterface sends everything that arrives on iface through our chains.
func (m *Manager) hookInterface(iface string) error {
	if err := m.hookFirst("FORWARD", iface, forwardChain); err != nil {
		return err
	}
	if !m.filterInput {
		return m.unhook("INPUT", iface, inputChain)
	}
	return m.hookFirst("INPUT", iface, inputChain)
}

// hookFirst makes the jump from base to one of our chains the first rule there.
// One that is already further down is moved: iptables can only delete the first
// of two equal rules, so the old one has to go before the new one comes. In
// between, a rule in the first place drops everything from the interface. If a
// step fails that rule stays, and the next start finishes the job.
func (m *Manager) hookFirst(base, iface, target string) error {
	if first, err := m.isFirst(base, iface, target); err != nil || first {
		return err
	}
	if err := m.insert(base, 1, "-i", iface, "-j", holdChain); err != nil {
		return err
	}
	if err := m.deleteAll(base, "-i", iface, "-j", target); err != nil {
		return err
	}
	if err := m.insert(base, 1, "-i", iface, "-j", target); err != nil {
		return err
	}
	return m.deleteAll(base, "-i", iface, "-j", holdChain)
}

// unhook stops sending traffic from iface through one of our chains.
func (m *Manager) unhook(base, iface, target string) error {
	for _, name := range []string{target, holdChain} {
		// iptables can't look for a jump to a chain that doesn't exist.
		if exists, err := m.ipt.ChainExists("filter", name); err != nil {
			return fmt.Errorf("check chain %s: %w", name, err)
		} else if !exists {
			continue
		}
		if err := m.deleteAll(base, "-i", iface, "-j", name); err != nil {
			return err
		}
	}
	return nil
}

// removeOldForwardRules deletes what versions up to 0.7.36 had in FORWARD
// itself. Our chain does the same.
func (m *Manager) removeOldForwardRules() {
	_ = m.deleteIfExists("filter", "FORWARD", "-j", chain)
	_ = m.deleteIfExists("filter", "FORWARD", "-i", vpnIfaces, "-j", chain)
	_ = m.deleteIfExists("filter", "FORWARD", append([]string{"-i", vpnIfaces}, denyLogRule()...)...)
	_ = m.deleteIfExists("filter", "FORWARD",
		"-i", vpnIfaces,
		"-m", "limit", "--limit", "1/sec", "--limit-burst", "20",
		"-j", "NFLOG", "--nflog-prefix", "wg-deny:",
		"--nflog-group", fmt.Sprintf("%d", NflogGroup),
	)
	_ = m.deleteIfExists("filter", "FORWARD", "-i", vpnIfaces, "-j", "DROP")
}

// EnsureSubnet adds a MASQUERADE rule for the given subnet if not already present.
func (m *Manager) EnsureSubnet(subnet string) error {
	return m.appendUnique("nat", "POSTROUTING",
		"-s", subnet, "-j", "MASQUERADE",
	)
}

// RemoveSubnet removes the MASQUERADE rule for a subnet.
func (m *Manager) RemoveSubnet(subnet string) error {
	return m.deleteIfExists("nat", "POSTROUTING",
		"-s", subnet, "-j", "MASQUERADE",
	)
}

// SyncClientRules makes the WG-VPN rules for clientIP on iface match rules
// exactly: rules no longer granted are deleted and missing ones are appended.
// It is the one path used at session start and whenever grants change, so a
// revoked resource can't stay reachable through a stale ACCEPT rule.
func (m *Manager) SyncClientRules(iface, clientIP string, rules []Rule) error {
	want, err := clientRuleSpecs(iface, clientIP, rules)
	if err != nil {
		return err
	}
	have, err := m.listClientRules(iface, clientIP)
	if err != nil {
		return err
	}
	var errs []string
	var removed []ruleKey
	for _, key := range sortedKeys(have) {
		if _, ok := want[key]; ok {
			continue
		}
		if err := m.ipt.Delete("filter", chain, have[key]...); err != nil {
			errs = append(errs, iptablesCommand("-D", "filter", chain, have[key]...)+": "+err.Error())
			continue
		}
		removed = append(removed, key)
	}
	if len(removed) > 0 {
		// Only what the removed rules let through and no other rule still
		// does: cutting the rest would disturb work that remains allowed.
		allowed := sortedKeys(want)
		m.endFlows(clientIP, func(f conntrack.Flow, client netip.Addr) bool {
			return f.TupleOrig.IP.SourceAddress == client && anyCovers(removed, f) && !anyCovers(allowed, f)
		})
	}
	for _, key := range sortedKeys(want) {
		if _, ok := have[key]; ok {
			continue
		}
		if err := m.appendUnique("filter", chain, want[key]...); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// RemoveClient deletes every WG-VPN rule whose source is clientIP on iface,
// whatever resource it was installed for, including rules from before rules
// were bound to an interface (no -i). An empty iface means every interface.
// Its open connections end too: the address goes to someone else next.
func (m *Manager) RemoveClient(iface, clientIP string) error {
	have, err := m.listClientRules(iface, clientIP)
	if err != nil {
		return err
	}
	var errs []string
	for _, key := range sortedKeys(have) {
		if err := m.ipt.Delete("filter", chain, have[key]...); err != nil {
			errs = append(errs, iptablesCommand("-D", "filter", chain, have[key]...)+": "+err.Error())
		}
	}
	m.endFlows(clientIP, func(f conntrack.Flow, client netip.Addr) bool {
		// Opened by the client, or to it.
		return f.TupleOrig.IP.SourceAddress == client || f.TupleReply.IP.SourceAddress == client
	})
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// ruleKey identifies an ACCEPT rule independent of how iptables prints it.
type ruleKey struct {
	src, dst, iface, proto, dport string
}

func (k ruleKey) String() string {
	return k.src + "|" + k.dst + "|" + k.iface + "|" + k.proto + "|" + k.dport
}

// clientRuleSpecs expands rules into the rulespecs to install for clientIP.
// A rule without ports is one any-protocol rule. With ports it becomes one tcp
// and one udp --dport rule per port or range: wide ranges such as 1:3387 work
// on iptables-nft and avoid multiport's element limit.
func clientRuleSpecs(iface, clientIP string, rules []Rule) (map[ruleKey][]string, error) {
	src, err := canonicalCIDR(clientIP + "/32")
	if err != nil {
		return nil, fmt.Errorf("client ip %q: %w", clientIP, err)
	}
	out := map[ruleKey][]string{}
	for _, r := range rules {
		dst, err := canonicalCIDR(r.CIDR)
		if err != nil {
			return nil, fmt.Errorf("resource %q: %w", r.CIDR, err)
		}
		base := []string{"-s", src, "-d", dst}
		if iface != "" {
			base = append(base, "-i", iface)
		}
		if strings.TrimSpace(r.Ports) == "" {
			out[ruleKey{src: src, dst: dst, iface: iface}] = append(append([]string{}, base...), "-j", "ACCEPT")
			continue
		}
		portSpecs, err := parsePortSpecs(r.Ports)
		if err != nil {
			return nil, fmt.Errorf("parse ports %q: %w", r.Ports, err)
		}
		protos := []string{"tcp", "udp"}
		if r.Proto != "" {
			protos = []string{r.Proto}
		}
		for _, proto := range protos {
			for _, dport := range portSpecs {
				spec := append(append([]string{}, base...), "-p", proto, "--dport", dport, "-j", "ACCEPT")
				out[ruleKey{src: src, dst: dst, iface: iface, proto: proto, dport: dport}] = spec
			}
		}
	}
	return out, nil
}

// listClientRules returns the WG-VPN rules whose source is clientIP and whose
// input interface is iface or unset, keyed like clientRuleSpecs. Each value is
// the rulespec as iptables -S prints it, which -D accepts as is.
func (m *Manager) listClientRules(iface, clientIP string) (map[ruleKey][]string, error) {
	src, err := canonicalCIDR(clientIP + "/32")
	if err != nil {
		return nil, fmt.Errorf("client ip %q: %w", clientIP, err)
	}
	lines, err := m.ipt.List("filter", chain)
	if err != nil {
		return nil, fmt.Errorf("iptables -t filter -S %s: %w", chain, err)
	}
	out := map[ruleKey][]string{}
	for _, line := range lines {
		key, spec, ok := parseRuleLine(line)
		if !ok || key.src != src {
			continue
		}
		if iface != "" && key.iface != "" && key.iface != iface {
			continue
		}
		out[key] = spec
	}
	return out, nil
}

// parseRuleLine parses one "-A WG-VPN ..." line from iptables -S.
func parseRuleLine(line string) (ruleKey, []string, bool) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "-A" || f[1] != chain {
		return ruleKey{}, nil, false
	}
	spec := f[2:]
	var k ruleKey
	for i := 0; i+1 < len(spec); i++ {
		switch spec[i] {
		case "-s":
			k.src = spec[i+1]
		case "-d":
			k.dst = spec[i+1]
		case "-i":
			k.iface = spec[i+1]
		case "-p":
			k.proto = spec[i+1]
		case "--dport":
			k.dport = spec[i+1]
		}
	}
	if k.src == "" {
		return ruleKey{}, nil, false
	}
	if c, err := canonicalCIDR(k.src); err == nil {
		k.src = c
	}
	if k.dst != "" {
		if c, err := canonicalCIDR(k.dst); err == nil {
			k.dst = c
		}
	}
	return k, spec, true
}

// canonicalCIDR returns the network form iptables prints ("10.0.1.5/24"
// becomes "10.0.1.0/24"), so installed and wanted rules compare equal.
func canonicalCIDR(v string) (string, error) {
	_, n, err := net.ParseCIDR(strings.TrimSpace(v))
	if err != nil {
		return "", err
	}
	return n.String(), nil
}

func sortedKeys(m map[ruleKey][]string) []ruleKey {
	keys := make([]ruleKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	return keys
}

// FlushAll removes all rules from WG-VPN (used at shutdown/reset).
func (m *Manager) FlushAll() error {
	if err := m.ipt.ClearChain("filter", chain); err != nil {
		return fmt.Errorf("iptables -t filter -F %s: %w", chain, err)
	}
	return nil
}

func (m *Manager) appendUnique(table, chain string, rulespec ...string) error {
	if err := m.ipt.AppendUnique(table, chain, rulespec...); err != nil {
		return fmt.Errorf("%s: %w", iptablesCommand("-A", table, chain, rulespec...), err)
	}
	return nil
}

func (m *Manager) insert(chain string, pos int, rulespec ...string) error {
	if err := m.ipt.Insert("filter", chain, pos, rulespec...); err != nil {
		return fmt.Errorf("%s: %w", iptablesCommand("-I", "filter", chain, rulespec...), err)
	}
	return nil
}

// deleteAll deletes every copy of a rule.
func (m *Manager) deleteAll(chain string, rulespec ...string) error {
	for {
		exists, err := m.ipt.Exists("filter", chain, rulespec...)
		if err == nil && !exists {
			return nil
		}
		if err == nil {
			err = m.ipt.Delete("filter", chain, rulespec...)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", iptablesCommand("-D", "filter", chain, rulespec...), err)
		}
	}
}

func (m *Manager) deleteIfExists(table, chain string, rulespec ...string) error {
	if err := m.ipt.DeleteIfExists(table, chain, rulespec...); err != nil {
		return fmt.Errorf("%s: %w", iptablesCommand("-D", table, chain, rulespec...), err)
	}
	return nil
}

func iptablesCommand(op, table, chain string, rulespec ...string) string {
	args := append([]string{"iptables", "-t", table, op, chain}, rulespec...)
	return strings.Join(args, " ")
}

func parsePortSpecs(raw string) ([]string, error) {
	return ports.ParseSpecs(raw)
}
