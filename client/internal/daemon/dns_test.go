package daemon

import (
	"strings"
	"testing"
)

// macOS ignores the DNS servers of a connection that come without domains, so a
// Mac kept asking the local network's server while the VPN was connected.
func TestWireGuardDNSIsForAllNames(t *testing.T) {
	c, ok := wireGuardDNS([]string{"10.8.0.1", "fd00::53", "Corp.Example."})
	if !ok {
		t.Fatal("valid DNS entries were refused")
	}
	want := `d.init
d.add ServerAddresses * 10.8.0.1 fd00::53
d.add SupplementalMatchDomains * "" corp.example
d.add SupplementalMatchOrders * # 700 700
set State:/Network/Service/proidentity-utun5/DNS
`
	if got := setDNSScript("utun5", 700, c); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDNSForCertainNamesOnly(t *testing.T) {
	c, _ := newDNSConfig([]string{"10.8.0.1"}, []string{"a.example", "b.example"}, nil)
	script := setDNSScript("x", 1, c)
	if !strings.Contains(script, "SupplementalMatchDomains * a.example b.example\n") || !strings.Contains(script, "NoSearch # 1\n") {
		t.Errorf("these servers are for two domains, and not for short names:\n%s", script)
	}
	// The usual case: the same domain in both lists.
	c, _ = newDNSConfig([]string{"10.8.0.1"}, []string{"a.example"}, []string{"a.example", "c.example"})
	script = setDNSScript("x", 1, c)
	if !strings.Contains(script, "SupplementalMatchDomains * a.example c.example\n") || strings.Contains(script, "NoSearch") {
		t.Errorf("both domains are for short names too:\n%s", script)
	}
	if _, ok := newDNSConfig([]string{"10.8.0.1"}, []string{"-"}, nil); ok {
		t.Error("servers for certain names would have got all of them")
	}
}

// The values end up in a script that runs as root.
func TestOnlyCheckedValuesReachScutil(t *testing.T) {
	bad := []string{
		"10.0.0.1\nremove State:/Network/Global/IPv4", "fe80::1%en0\nquit", "fe80::1%en0", "10.0.0.1 10.0.0.2", "10.0.0.300",
		"0.0.0.0", "224.0.0.1", "::", "", ".", "-", "*", "#", "a b", `"`, `a"b`, `a\b`, "a..b", "-a.example", "a-.example", "a/b", "$(id)",
		"d\u00e9j\u00e0.example", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130) + "example",
	}
	for _, s := range bad {
		if v, ok := dnsServer(s); ok {
			t.Errorf("%q was taken as the server %q", s, v)
		}
		if v, ok := dnsDomain(s); ok {
			t.Errorf("%q was taken as the domain %q", s, v)
		}
	}
	if _, ok := wireGuardDNS(bad); ok {
		t.Error("a configuration without a valid server was accepted")
	}
	c, ok := newDNSConfig(append(bad, "10.8.0.1"), nil, append(bad, "corp.example"))
	if !ok || len(c.servers) != 1 || len(c.search) != 1 {
		t.Errorf("the valid values among bad ones: %+v", c)
	}
	if key := dnsKey("utun5/DNS\nquit"); key != "State:/Network/Service/proidentity-utun5_DNS_quit/DNS" {
		t.Errorf("key %q", key)
	}
}

func TestLongDNSListsFitIntoScutilsLines(t *testing.T) {
	var many []string
	for a := 'a'; a <= 'z'; a++ {
		for b := 'a'; b <= 'z'; b++ {
			many = append(many, strings.Repeat(string([]rune{a, b}), 20)+".example")
		}
	}
	c, ok := newDNSConfig([]string{"10.8.0.1"}, many[:300], many[300:])
	if !ok {
		t.Fatal("refused")
	}
	for _, line := range strings.Split(setDNSScript("x", 50000, c), "\n") {
		if len(line) > 2046 || len(strings.Fields(line)) > 101 {
			t.Errorf("scutil can't read a line of %d bytes and %d words", len(line), len(strings.Fields(line)))
		}
	}
}

// Of two connections with servers for all names, macOS asks the one with the
// lower order. Which one that is mustn't be left to chance.
func TestLastConnectionIsAskedFirst(t *testing.T) {
	first, second := nextDNSOrder(), nextDNSOrder()
	if second >= first || first >= 100000 || second < 1 {
		t.Errorf("orders %d and then %d", first, second)
	}
}

func TestOnlyOwnDNSEntriesAreCleanedUp(t *testing.T) {
	listing := `  subKey [0] = State:/Network/Service/FED633EB-3ABA-40E5-B0E7-389DC7127EC1/DNS
  subKey [1] = State:/Network/Service/proidentity-ovpn-123/DNS
  subKey [2] = State:/Network/Service/proidentity-utun4/DNS
  subKey [3] = State:/Network/Service/proidentity-/DNS
  subKey [4] = State:/Network/Service/proidentity-a b/DNS
  subKey [5] = State:/Network/Service/proidentity-utun4/IPv4
  subKey [6] = State:/Network/Service/openvpn-utun4/DNS
`
	got := removeDNSScript(ownDNSKeys(listing)...)
	want := "remove State:/Network/Service/proidentity-ovpn-123/DNS\nremove State:/Network/Service/proidentity-utun4/DNS\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if keys := ownDNSKeys("  no keys.\n"); len(keys) != 0 {
		t.Errorf("found %q in an empty list", keys)
	}
}
