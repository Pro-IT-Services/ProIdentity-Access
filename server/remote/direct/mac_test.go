package direct

import "testing"

func TestMac(t *testing.T) {
	const route = "   route to: 10.0.0.5\ndestination: 10.0.0.0\n       mask: 255.255.255.0\n  interface: utun4\n      flags: <UP,DONE,CLONING>\n"
	const ports = "\nHardware Port: Ethernet\nDevice: en0\nEthernet Address: 00:11:22:33:44:55\n\nHardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 00:11:22:33:44:56\n\nVLAN Configurations\n===================\nDevice: vlan0\n"
	if c, ok := cardOf(route); c != "utun4" || !ok {
		t.Error(c)
	}
	if _, ok := cardOf("route: writing to routing socket: not in table\n"); ok {
		t.Error("no way leads there")
	}
	for card, want := range map[string]bool{"en0": true, "en1": true, "utun4": false, "ppp0": false, "ipsec0": false, "feth0": false, "bridge100": false, "tap0": false, "en": false, "": false, "vlan0": false} {
		if hasPort(ports, card) != want {
			t.Error(card)
		}
	}
}

// Whatever the card is, only a private address on the other side counts.
func TestPath(t *testing.T) {
	for _, p := range []Path{"", "x", "192.168.1.2:1 203.0.113.7:7443", "100.64.0.2:1 100.64.0.1:7443", "192.168.1.2:1 192.168.1.2:7443", "127.0.0.1:1 127.0.0.1:7443", "[fd70:6900::2]:1 [fd70:6900::1]:7443", "[fe80::1%1]:1 [fe80::2%1]:7443"} {
		if p.Direct() {
			t.Error(p)
		}
	}
}
