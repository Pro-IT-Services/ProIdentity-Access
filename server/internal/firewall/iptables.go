package firewall

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/coreos/go-iptables/iptables"
	"proidentity/internal/ports"
)

const (
	chain = "WG-VPN"
	// inputChain filters traffic from VPN clients to the gateway host itself.
	inputChain = "WG-VPN-IN"
)

// Rule describes a single firewall rule: destination CIDR and optional port list.
// Ports is a comma-separated list of ports/ranges, e.g. "80,443,8080-8090".
// If Ports is empty, all traffic to the CIDR is allowed.
type Rule struct {
	CIDR  string // destination CIDR, e.g. "10.0.1.0/24" or "192.168.1.5/32"
	Ports string // optional, e.g. "80,443"
}

// iptablesAPI is the subset of go-iptables the manager uses (faked in tests).
type iptablesAPI interface {
	AppendUnique(table, chain string, rulespec ...string) error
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
}

func NewManager() (*Manager, error) {
	ipt, err := iptables.New()
	if err != nil {
		return nil, fmt.Errorf("iptables init: %w", err)
	}
	m := &Manager{ipt: ipt}
	if err := m.ensureChain(); err != nil {
		return nil, err
	}
	if os.Getenv("PROIDENTITY_WG_INPUT_FILTER") != "off" {
		if err := m.ensureInputChain(); err != nil {
			return nil, err
		}
	} else {
		m.removeInputHook()
	}
	return m, nil
}

// NflogGroup is the netfilter NFLOG group number used for denied wg traffic.
// The userspace consumer in internal/denial subscribes to this group.
const NflogGroup = 100

// ensureChain sets up the WG-VPN chain and all permanent rules required for VPN forwarding.
func (m *Manager) ensureChain() error {
	// Enable IP forwarding.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
		return fmt.Errorf("enable ip_forward: %w", err)
	}

	// Allow ESTABLISHED/RELATED packets in FORWARD so response traffic from
	// resources back to VPN clients is not dropped.
	if err := m.appendUnique("filter", "FORWARD",
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT",
	); err != nil {
		return fmt.Errorf("established rule: %w", err)
	}

	// Create WG-VPN chain for per-session rules.
	exists, err := m.ipt.ChainExists("filter", chain)
	if err != nil {
		return fmt.Errorf("check chain: %w", err)
	}
	if !exists {
		if err := m.ipt.NewChain("filter", chain); err != nil {
			return fmt.Errorf("create chain: %w", err)
		}
	}

	m.removePermanentForwardRules()

	// Hook WG-VPN into FORWARD for new VPN connection decisions only.
	if err := m.appendUnique("filter", "FORWARD", "-i", "wg+", "-j", chain); err != nil {
		return fmt.Errorf("hook FORWARD->WG-VPN: %w", err)
	}

	// Anything coming IN on a wg* iface that was not accepted by WG-VPN is denied.
	// "wg+" is iptables wildcard for any interface whose name starts with "wg".
	// Two rules: NFLOG to userspace for visibility, then DROP. Rate-limit NFLOG
	// to avoid thundering during a port scan or misconfigured client.
	if err := m.appendUnique("filter", "FORWARD",
		"-i", "wg+",
		"-m", "limit", "--limit", "60/min", "--limit-burst", "20",
		"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NflogGroup),
		"--nflog-prefix", "wg-deny:",
	); err != nil {
		return fmt.Errorf("nflog deny rule: %w", err)
	}
	if err := m.appendUnique("filter", "FORWARD",
		"-i", "wg+", "-j", "DROP",
	); err != nil {
		return fmt.Errorf("drop deny rule: %w", err)
	}

	return nil
}

func (m *Manager) removePermanentForwardRules() {
	_ = m.deleteIfExists("filter", "FORWARD", "-j", chain)
	_ = m.deleteIfExists("filter", "FORWARD", "-i", "wg+", "-j", chain)
	_ = m.deleteIfExists("filter", "FORWARD",
		"-i", "wg+",
		"-m", "limit", "--limit", "60/min", "--limit-burst", "20",
		"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NflogGroup),
		"--nflog-prefix", "wg-deny:",
	)
	_ = m.deleteIfExists("filter", "FORWARD",
		"-i", "wg+",
		"-m", "limit", "--limit", "1/sec", "--limit-burst", "20",
		"-j", "NFLOG", "--nflog-prefix", "wg-deny:",
		"--nflog-group", fmt.Sprintf("%d", NflogGroup),
	)
	_ = m.deleteIfExists("filter", "FORWARD", "-i", "wg+", "-j", "DROP")
}

// ensureInputChain filters what VPN clients can reach on the gateway host
// itself. FORWARD only covers routed traffic, so without this every service
// listening on the host is open to every client. Allowed: replies, ping, DNS
// (servers often point clients at a resolver on the gateway), and whatever
// the client's resource grants cover (the WG-VPN rules). Everything else is
// logged and dropped. PROIDENTITY_WG_INPUT_FILTER=off disables it.
func (m *Manager) ensureInputChain() error {
	exists, err := m.ipt.ChainExists("filter", inputChain)
	if err != nil {
		return fmt.Errorf("check chain %s: %w", inputChain, err)
	}
	if !exists {
		if err := m.ipt.NewChain("filter", inputChain); err != nil {
			return fmt.Errorf("create chain %s: %w", inputChain, err)
		}
	}
	if err := m.ipt.ClearChain("filter", inputChain); err != nil {
		return fmt.Errorf("flush chain %s: %w", inputChain, err)
	}
	rules := [][]string{
		{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"},
		{"-p", "udp", "--dport", "53", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "53", "-j", "ACCEPT"},
		{"-j", chain},
		{"-m", "limit", "--limit", "60/min", "--limit-burst", "20",
			"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NflogGroup), "--nflog-prefix", "wg-deny:"},
		{"-j", "DROP"},
	}
	for _, r := range rules {
		if err := m.appendUnique("filter", inputChain, r...); err != nil {
			return fmt.Errorf("input rule: %w", err)
		}
	}
	if err := m.appendUnique("filter", "INPUT", "-i", "wg+", "-j", inputChain); err != nil {
		return fmt.Errorf("hook INPUT->%s: %w", inputChain, err)
	}
	return nil
}

func (m *Manager) removeInputHook() {
	_ = m.deleteIfExists("filter", "INPUT", "-i", "wg+", "-j", inputChain)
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
	for _, key := range sortedKeys(have) {
		if _, ok := want[key]; ok {
			continue
		}
		if err := m.ipt.Delete("filter", chain, have[key]...); err != nil {
			errs = append(errs, iptablesCommand("-D", "filter", chain, have[key]...)+": "+err.Error())
		}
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
		for _, proto := range []string{"tcp", "udp"} {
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
