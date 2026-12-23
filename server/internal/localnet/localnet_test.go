package localnet

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestValidate(t *testing.T) {
	c := Config{Enabled: true, PublicIPs: []string{" 203.0.113.10 ", "198.51.100.0/24", "203.0.113.10"}, Subnets: []string{"192.168.100.7/24", ""}, Probe: "192.168.100.1:443"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.PublicIPs, []string{"203.0.113.10/32", "198.51.100.0/24"}) {
		t.Errorf("public IPs: %v", c.PublicIPs)
	}
	if !reflect.DeepEqual(c.Subnets, []string{"192.168.100.0/24"}) {
		t.Errorf("subnets: %v", c.Subnets)
	}
	for _, p := range []string{"192.168.100.1", "192.168.100.1:443", "[fd00::1]:22", "fd00::1"} {
		c := Config{Probe: p}
		if err := c.Validate(); err != nil {
			t.Errorf("probe %q refused: %v", p, err)
		}
	}
	bad := []Config{
		{Enabled: true},
		{PublicIPs: []string{"office.example.com"}},
		{Subnets: []string{"0.0.0.0/0"}},
		{Subnets: []string{"192.168.1.300/24"}},
		{Probe: "nas.local"},
		{Probe: "nas.local:443"},
		{Probe: "192.168.1.1:0"},
		{Probe: "0.0.0.0"},
		{Probe: "fe80::1%eth0"},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestMatchAny(t *testing.T) {
	list := []string{"203.0.113.10/32", "198.51.100.0/24"}
	for ip, want := range map[string]bool{"203.0.113.10": true, "198.51.100.77": true, "203.0.113.11": false, "::ffff:203.0.113.10": true} {
		a := netip.MustParseAddr(ip).Unmap()
		if got := matchAny(list, a); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}
