//go:build linux && integration

package firewall

import (
	"net/netip"
	"os"
	"testing"

	"github.com/ti-mo/conntrack"
)

// Run like the iptables test, but it needs only the kernel, not iptables.
func TestIntegrationRealConnectionsAreEnded(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root in a scratch network namespace")
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := func(proto uint8, src, dst string, port uint16) {
		f := conntrack.NewFlow(proto, 0, netip.MustParseAddr(src), netip.MustParseAddr(dst), 50000, port, 600, 0)
		if err := c.Create(f); err != nil {
			t.Fatal(err)
		}
	}
	open(6, "10.8.1.2", "10.1.0.5", 3389)
	open(17, "10.8.1.2", "10.1.0.5", 443)
	open(6, "10.1.0.5", "10.8.1.2", 5900)
	open(17, "10.8.1.3", "10.1.0.5", 3389)
	left := func() int {
		flows, err := c.Dump(nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(flows)
	}
	if n := left(); n != 4 {
		t.Fatalf("%d connections, want 4", n)
	}

	m := &Manager{ipt: &fakeIPT{}, openFlows: openConntrack}
	_ = m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.0/24", Ports: "443,3389"}})
	_ = m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.0/24", Ports: "443"}})
	if n := left(); n != 3 {
		t.Fatalf("%d connections after taking 3389 away, want 3", n)
	}
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	if n := left(); n != 1 {
		t.Fatalf("%d connections after the session, want the other client's", n)
	}
}
