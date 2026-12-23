package firewall

import (
	"fmt"
	"strings"
	"testing"
)

// fakeIPT keeps WG-VPN rules in the form iptables -S prints them, including
// the "-m tcp" it adds, so tests exercise the real parse and delete path.
type fakeIPT struct {
	rules []string // "-A WG-VPN ..." lines
}

func render(chainName string, spec []string) string {
	var out []string
	for i := 0; i < len(spec); i++ {
		out = append(out, spec[i])
		if spec[i] == "-p" && i+1 < len(spec) && (spec[i+1] == "tcp" || spec[i+1] == "udp") {
			out = append(out, spec[i+1], "-m", spec[i+1])
			i++
		}
	}
	return "-A " + chainName + " " + strings.Join(out, " ")
}

func keyOf(line string) string {
	k, _, ok := parseRuleLine(line)
	if !ok {
		return line
	}
	return k.String()
}

func (f *fakeIPT) AppendUnique(table, c string, spec ...string) error {
	if c != chain {
		return nil
	}
	line := render(c, spec)
	for _, r := range f.rules {
		if keyOf(r) == keyOf(line) {
			return nil
		}
	}
	f.rules = append(f.rules, line)
	return nil
}

func (f *fakeIPT) Delete(table, c string, spec ...string) error {
	want := keyOf("-A " + c + " " + strings.Join(spec, " "))
	for i, r := range f.rules {
		if keyOf(r) == want {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("no such rule")
}

func (f *fakeIPT) DeleteIfExists(table, c string, spec ...string) error {
	_ = f.Delete(table, c, spec...)
	return nil
}

func (f *fakeIPT) List(table, c string) ([]string, error) {
	return append([]string{"-N " + c}, f.rules...), nil
}

func (f *fakeIPT) Append(string, string, ...string) error         { return nil }
func (f *fakeIPT) Insert(string, string, int, ...string) error    { return nil }
func (f *fakeIPT) Exists(string, string, ...string) (bool, error) { return false, nil }
func (f *fakeIPT) ChainExists(table, c string) (bool, error)      { return true, nil }
func (f *fakeIPT) NewChain(table, c string) error                 { return nil }
func (f *fakeIPT) ClearChain(table, c string) error               { f.rules = nil; return nil }

func rulesFor(f *fakeIPT, ip string) []string {
	var out []string
	for _, r := range f.rules {
		if strings.Contains(r, "-s "+ip+"/32 ") {
			out = append(out, r)
		}
	}
	return out
}

// C2: revoking a grant while the session is live, then ending the session,
// must leave no ACCEPT rule for that client address.
func TestRemoveClientDeletesRulesOfRevokedGrants(t *testing.T) {
	f := &fakeIPT{}
	m := &Manager{ipt: f}
	granted := []Rule{{CIDR: "10.1.0.0/24"}, {CIDR: "192.168.5.10/32", Ports: "22,8000-8100"}}
	if err := m.SyncClientRules("wg0", "10.8.1.2", granted); err != nil {
		t.Fatal(err)
	}
	if got := len(rulesFor(f, "10.8.1.2")); got != 5 {
		t.Fatalf("installed %d rules, want 5: %v", got, f.rules)
	}
	// The grants are revoked in the database; teardown no longer knows them.
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	if left := rulesFor(f, "10.8.1.2"); len(left) != 0 {
		t.Fatalf("rules left after RemoveClient: %v", left)
	}
}

// Revocation while connected: a resync shrinks the rule set to what is still
// granted and keeps the rest.
func TestSyncClientRulesDropsRevokedAndKeepsGranted(t *testing.T) {
	f := &fakeIPT{}
	m := &Manager{ipt: f}
	_ = m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.0/24"}, {CIDR: "10.2.0.5/32", Ports: "443"}})
	if err := m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.2.0.5/32", Ports: "443"}}); err != nil {
		t.Fatal(err)
	}
	got := rulesFor(f, "10.8.1.2")
	if len(got) != 2 {
		t.Fatalf("rules after resync = %v, want tcp+udp 443 only", got)
	}
	for _, r := range got {
		if strings.Contains(r, "10.1.0.0/24") {
			t.Fatalf("revoked rule still present: %s", r)
		}
	}
	if err := m.SyncClientRules("wg0", "10.8.1.2", nil); err != nil {
		t.Fatal(err)
	}
	if left := rulesFor(f, "10.8.1.2"); len(left) != 0 {
		t.Fatalf("rules left after full revocation: %v", left)
	}
}

// N16: rules are bound to the interface, and clearing one server's client
// leaves the same address on another interface alone.
func TestRulesAreBoundToInterface(t *testing.T) {
	f := &fakeIPT{}
	m := &Manager{ipt: f}
	_ = m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.0/24"}})
	_ = m.SyncClientRules("wg1", "10.8.1.2", []Rule{{CIDR: "10.9.0.0/24"}})
	for _, r := range f.rules {
		if !strings.Contains(r, " -i wg") {
			t.Fatalf("rule not bound to an interface: %s", r)
		}
	}
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 1 || !strings.Contains(f.rules[0], "-i wg1") {
		t.Fatalf("rules after removing wg0 client = %v, want only the wg1 rule", f.rules)
	}
}

// Rules written by older versions (no -i) are still removed.
func TestRemoveClientRemovesLegacyUnboundRules(t *testing.T) {
	f := &fakeIPT{rules: []string{
		"-A WG-VPN -s 10.8.1.2/32 -d 10.1.0.0/24 -j ACCEPT",
		"-A WG-VPN -s 10.8.1.2/32 -d 10.1.0.5/32 -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A WG-VPN -s 10.8.1.3/32 -d 10.1.0.0/24 -j ACCEPT",
	}}
	m := &Manager{ipt: f}
	if err := m.RemoveClient("wg0", "10.8.1.2"); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 1 || !strings.Contains(f.rules[0], "10.8.1.3/32") {
		t.Fatalf("rules = %v, want only the other client's rule", f.rules)
	}
}

func TestSyncNormalisesHostBitsInCIDR(t *testing.T) {
	f := &fakeIPT{rules: []string{"-A WG-VPN -s 10.8.1.2/32 -d 10.1.0.0/24 -i wg0 -j ACCEPT"}}
	m := &Manager{ipt: f}
	if err := m.SyncClientRules("wg0", "10.8.1.2", []Rule{{CIDR: "10.1.0.7/24"}}); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 1 {
		t.Fatalf("rules = %v, want the existing rule kept as is", f.rules)
	}
}
