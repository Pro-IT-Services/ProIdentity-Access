package config

import (
	"errors"
	"strings"
	"testing"
)

const (
	aKey    = "cHJpdmF0ZS1rZXktb2YtdGhlLXRlc3QtcHJvZmlsZSE="
	profile = "[Interface]\nPrivateKey = " + aKey + "\nAddress = 10.0.0.2/24, fd00::2\nMTU = 1380\nListenPort = 51820\nDNS = 10.0.0.1, corp.example.com\nPostUp = something\n" +
		"[Peer]\nPublicKey = " + aKey + "\nPresharedKey = " + aKey + "\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 10.0.0.1, ::/0 # all\nPersistentKeepalive = off\n"
)

func TestCheck(t *testing.T) {
	for _, good := range []string{
		profile,
		strings.ReplaceAll(profile, "\n", "\r\n"),
		strings.Replace(profile, "Endpoint = [2001:db8::1]:51820\n", "", 1), // one that only listens
		strings.Replace(profile, "[2001:db8::1]", "vpn.example.com", 1),
		strings.Replace(profile, "[2001:db8::1]", "192.0.2.1", 1),
		strings.Replace(profile, "[2001:db8::1]", "7-home.xn--bcher-kva.example.", 1),
		strings.Replace(profile, "corp.example.com", "fd00::1, router", 1),
		strings.Replace(profile, "DNS = 10.0.0.1, corp.example.com\n", "", 1),
	} {
		if cfg, err := Check(good); err != nil || cfg.Interface.PrivateKey != aKey {
			t.Errorf("Check() = %v for\n%s", err, good)
		}
	}
	for _, bad := range []struct{ old, new, place string }{
		{"PrivateKey = " + aKey, "PrivateKey = " + aKey[4:], "[Interface] PrivateKey"},
		{"PrivateKey = " + aKey, "", "[Interface] PrivateKey"},
		{"Address = 10.0.0.2/24, fd00::2", "", "[Interface] Address"},
		{"fd00::2", "fd00::2/129", "[Interface] Address"},
		{"fd00::2", "fe80::2%3", "[Interface] Address"}, // the interface 3 of this computer
		{"MTU = 1380", "MTU = big", "[Interface] MTU"},
		{"MTU = 1380", "MTU = -1", "[Interface] MTU"},
		{"ListenPort = 51820", "ListenPort = 70000", "[Interface] ListenPort"},
		{"corp.example.com", "not_a host!", "[Interface] DNS"},
		{"corp.example.com", "corp..example.com", "[Interface] DNS"},
		{"corp.example.com", "-corp.example.com", "[Interface] DNS"},
		{"corp.example.com", strings.Repeat("a", 64) + ".example.com", "[Interface] DNS"},
		{"corp.example.com", strings.Repeat("a.", 126) + "com", "[Interface] DNS"},
		{"corp.example.com", "fe80::1%3", "[Interface] DNS"},
		{"10.0.0.1, corp", "10.0.0.300, corp", "[Interface] DNS"},
		{"10.0.0.1, corp.example.com", "???", "[Interface] DNS"},
		{"[Peer]", "[Interface]", "[Peer]"},
		{"PublicKey = " + aKey, "PublicKey = AAAA", "[Peer] PublicKey"},
		{"PublicKey = " + aKey, "PublicKey = " + strings.TrimSuffix(aKey, "E=") + "F=", "[Peer] PublicKey"}, // no key ends like that
		{"PresharedKey = " + aKey, "PresharedKey = AAAA", "[Peer] PresharedKey"},
		{"AllowedIPs = 10.0.0.1, ::/0", "", "[Peer] AllowedIPs"},
		{"10.0.0.1, ::/0", "10.0.0.1, everything", "[Peer] AllowedIPs"},
		{"[2001:db8::1]:51820", "vpn.example.com", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", "vpn.example.com:0", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", ":51820", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", "home/example com:51820", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", "192.0.2.256:51820", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", "[vpn.example.com]:51820", "[Peer] Endpoint"},
		{"[2001:db8::1]:51820", "[fe80::1%3]:51820", "[Peer] Endpoint"},
		{"PersistentKeepalive = off", "PersistentKeepalive = 99999", "[Peer] PersistentKeepalive"},
		{"PersistentKeepalive = off", "PersistentKeepalive = on", "[Peer] PersistentKeepalive"},
		{"PersistentKeepalive = off", "[Peer]\nPublicKey = " + aKey, "[Peer] 2 AllowedIPs"},
	} {
		if !strings.Contains(profile, bad.old) {
			t.Fatalf("%q isn't in the profile", bad.old)
		}
		_, err := Check(strings.Replace(profile, bad.old, bad.new, 1))
		var p *Problem
		if !errors.As(err, &p) || p.Place != bad.place {
			t.Errorf("%q instead of %q: %v, want %s", bad.new, bad.old, err, bad.place)
		}
	}
}
