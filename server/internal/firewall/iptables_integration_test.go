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
	in, err := m.ipt.List("filter", "INPUT")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(in, "\n"), "-i wg+ -j "+inputChain) {
		t.Fatalf("INPUT not hooked: %v", in)
	}
	t.Logf("WG-VPN after test: %v", left)
}
