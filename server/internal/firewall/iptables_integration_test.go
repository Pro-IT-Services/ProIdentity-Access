//go:build linux && integration

package firewall

import (
	"os"
	"strings"
	"testing"
)

// Run as root inside a throwaway network namespace, e.g.
//
//	unshare -n ./firewall.test -test.run Integration
func TestIntegrationRealIptablesLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root in a scratch network namespace")
	}
	m, err := NewManager()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.FlushAll(); err != nil {
		t.Fatal(err)
	}
	rules := []Rule{{CIDR: "10.1.0.7/24"}, {CIDR: "192.168.5.10/32", Ports: "22,8000-8100"}}
	if err := m.SyncClientRules("wg0", "10.8.1.2", rules); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncClientRules("wg1", "10.8.1.2", []Rule{{CIDR: "10.9.0.0/16"}}); err != nil {
		t.Fatal(err)
	}
	// Idempotent: a second sync with the same grants changes nothing.
	if err := m.SyncClientRules("wg0", "10.8.1.2", rules); err != nil {
		t.Fatal(err)
	}
	have, _ := m.listClientRules("wg0", "10.8.1.2")
	if len(have) != 5 {
		t.Fatalf("wg0 rules = %d, want 5", len(have))
	}
	// Revoke one grant.
	if err := m.SyncClientRules("wg0", "10.8.1.2", rules[1:]); err != nil {
		t.Fatal(err)
	}
	have, _ = m.listClientRules("wg0", "10.8.1.2")
	if len(have) != 4 {
		t.Fatalf("wg0 rules after revoke = %d, want 4", len(have))
	}
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	lines, _ := m.ipt.List("filter", chain)
	var left []string
	for _, l := range lines {
		if strings.HasPrefix(l, "-A ") {
			left = append(left, l)
		}
	}
	if len(left) != 1 || !strings.Contains(left[0], "-i wg1") {
		t.Fatalf("rules left = %v, want only the wg1 rule", left)
	}
	t.Logf("WG-VPN after test: %v", left)
}

// From the rules 0.7.36 left on a host with rules of its own: the hooks of our
// servers come first, nothing piles up over several starts, and they go back in
// front when Docker has put its rules there. Run it with iptables-nft and with
// iptables-legacy.
func TestIntegrationRealIptablesHooksComeFirst(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root in a scratch network namespace")
	}
	m, err := NewManager()
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(m.ipt.ClearChain("filter", "FORWARD"))
	must(m.ipt.ClearChain("filter", "INPUT"))
	must(m.ipt.ClearChain("filter", "DOCKER-USER"))
	for _, own := range []string{forwardChain, holdChain} { // not in 0.7.36
		must(m.ipt.ClearChain("filter", own))
	}
	must(m.appendUnique("filter", "FORWARD", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"))
	must(m.appendUnique("filter", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"))
	must(m.appendUnique("filter", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"))
	must(m.appendUnique("filter", "FORWARD", "-i", vpnIfaces, "-j", chain))
	must(m.appendUnique("filter", "FORWARD", append([]string{"-i", vpnIfaces}, denyLogRule()...)...))
	must(m.appendUnique("filter", "FORWARD", "-i", vpnIfaces, "-j", "DROP"))
	must(m.appendUnique("filter", "INPUT", "-i", vpnIfaces, "-j", inputChain))

	list := func() string {
		t.Helper()
		var all []string
		for _, c := range []string{"FORWARD", "INPUT", forwardChain, inputChain, holdChain} {
			lines, err := m.ipt.List("filter", c)
			must(err)
			all = append(all, lines...)
			if target := map[string]string{"FORWARD": forwardChain, "INPUT": inputChain}[c]; target != "" {
				// lines[0] is the policy.
				for i, iface := range map[int]string{1: "office", 2: "wg0", len(lines) - 1: vpnIfaces} {
					if want := "-A " + c + " -i " + iface + " -j " + target; lines[i] != want {
						t.Errorf("rule %d of %s is %q, want %q", i, c, lines[i], want)
					}
				}
			}
		}
		return strings.Join(all, "\n")
	}
	var first string
	for start := 0; start < 3; start++ {
		m, err = NewManager()
		must(err)
		must(m.EnsureInterface("wg0"))
		must(m.EnsureInterface("office"))
		must(m.EnsureCatchAll())
		if now := list(); first == "" {
			first = now
			t.Log(now)
		} else if now != first {
			t.Errorf("start %d changed the rules:\n%s", start, now)
		}
	}

	if m.restoreHooks() {
		t.Error("restored although nothing had changed")
	}
	must(m.insert("FORWARD", 1, "-j", "DOCKER-USER"))
	if !m.restoreHooks() || m.restoreHooks() {
		t.Error("the hooks aren't put back in front, or not only once")
	}
	for _, iface := range []string{"wg0", "office"} {
		if first, err := m.isHooked(iface); err != nil || !first {
			t.Errorf("the hook for %s isn't first (%v)", iface, err)
		}
		must(m.RemoveInterface(iface))
	}
	for _, c := range []string{"FORWARD", "INPUT"} {
		lines, err := m.ipt.List("filter", c)
		must(err)
		if s := strings.Join(lines, "\n"); strings.Contains(s, "wg0") || strings.Contains(s, "office") || strings.Contains(s, holdChain) {
			t.Errorf("rules left for deleted servers:\n%s", s)
		}
	}
}
