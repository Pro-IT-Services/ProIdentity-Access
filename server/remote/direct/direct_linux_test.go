package direct

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Cards as Linux describes them below /sys/class/net.
func TestCards(t *testing.T) {
	classNet = t.TempDir()
	add := func(name, kind string, more ...string) {
		at := filepath.Join(classNet, name)
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(at, "uevent"), []byte(kind+"INTERFACE="+name+"\nIFINDEX=2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, m := range more {
			if err := os.MkdirAll(filepath.Join(at, m), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := map[string]bool{}
	for name, c := range map[string]struct {
		kind string
		more []string
		real bool
	}{
		"eth0":       {"", []string{"device"}, true}, // also in a virtual machine: virtio, VMware, Hyper-V, Xen
		"wlan0":      {"DEVTYPE=wlan\n", []string{"device"}, true},
		"br0":        {"DEVTYPE=bridge\n", []string{"brif/eth0", "lower_eth0"}, true},
		"br3":        {"DEVTYPE=bridge\n", []string{"brif/eth0", "brif/tap0"}, false}, // the server could be behind the VPN in it
		"bond0":      {"DEVTYPE=bond\n", []string{"lower_eth0"}, true},
		"eth0.5":     {"DEVTYPE=vlan\n", []string{"lower_eth0"}, true},
		"vmbr0":      {"DEVTYPE=bridge\n", []string{"brif/bond0"}, true},
		"wg0":        {"DEVTYPE=wireguard\n", nil, false},
		"tun0":       {"", []string{"tun_flags"}, false},
		"tap0":       {"", []string{"tun_flags"}, false},
		"tap1":       {"", []string{"tun_flags", "device"}, false},
		"tailscale0": {"", []string{"tun_flags"}, false},
		"ppp0":       {"DEVTYPE=ppp\n", nil, false},
		"ovpn0":      {"", nil, false}, // the data channel in the kernel
		"ipsec0":     {"", nil, false},
		"gre1":       {"", nil, false},
		"vxlan0":     {"DEVTYPE=vxlan\n", []string{"lower_eth0"}, false},
		"wwan0":      {"DEVTYPE=wwan\n", []string{"device"}, false},
		"br1":        {"DEVTYPE=bridge\n", []string{"brif/tap0"}, false},
		"br2":        {"DEVTYPE=bridge\n", nil, false},
		"bond1":      {"DEVTYPE=bond\n", []string{"lower_eth0", "lower_wg0"}, false},
		"wg0.5":      {"DEVTYPE=vlan\n", []string{"lower_wg0"}, false},
		"bond2":      {"DEVTYPE=bond\n", nil, false},
		"veth0":      {"", nil, false}, // of a container
		"docker0":    {"DEVTYPE=bridge\n", []string{"brif/veth0"}, false},
	} {
		add(name, c.kind, c.more...)
		want[name] = c.real
	}
	want["gone0"], want[""], want["../net/eth9"] = false, false, false
	for name, w := range want {
		if real(name) != w {
			t.Errorf("%s: %v", name, !w)
		}
	}
}

// How large its packets may be, only the connection itself knows. One that has ended asks for no warning.
func TestWhole(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	for _, at := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", at)
		if err != nil {
			t.Log(err)
			continue
		}
		defer l.Close()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		local, server := Of(c).ends()
		if !whole(local, server, min(lo.MTU, 1<<16-1)) || whole(local, server, lo.MTU+1) {
			t.Errorf("%s: not the size of its card", Of(c))
		}
		c.Close()
		if !whole(local, server, lo.MTU+1) {
			t.Errorf("%s: it has ended, and somebody is warned", Of(c))
		}
	}
}
