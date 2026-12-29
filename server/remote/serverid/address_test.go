package serverid_test

import (
	"testing"

	"proidentity/remote/serverid"
	"proidentity/remote/text"
)

// The one rule for every address, for installer, agent, service, server and app.
func TestMayGo(t *testing.T) {
	const yes, permit, other, bad = serverid.Reason(""), serverid.NeedsPermit, serverid.OtherDomain, serverid.BadAddress
	domain, foreign := &text.PermitServer{Domain: new("example.com")}, &text.PermitServer{Domain: new("xn--prklad-4va.sk")}
	for _, c := range []struct {
		host          string
		without, with serverid.Reason
	}{
		// The domain itself and everything below it.
		{"example.com", permit, yes},
		{"vpn.example.com", permit, yes},
		{"x.y.z.example.com", permit, yes},
		{"VPN.Example.COM", permit, yes},
		{"vpn.example.com.", permit, yes},
		{"10.0.0.1.example.com", permit, yes},
		// Names that only look like it.
		{"evilexample.com", permit, other},
		{"example.com.evil.com", permit, other},
		{"example.co", permit, other},
		{"com", permit, other},
		{"examp\u04cfe.com", permit, other}, // a Cyrillic letter that looks like l
		{"server", permit, other},
		{"localhost", permit, other},
		{"príklad.sk", permit, other},
		// Every IP address.
		{"10.0.0.1", yes, yes},
		{"192.168.7.10", yes, yes},
		{"203.0.113.7", yes, yes},
		{"100.64.0.1", yes, yes},
		{"2001:db8::1", yes, yes},
		{"FD12::1", yes, yes},
		// IP addresses written in another way are none: another program could read them as something else.
		{"0x7f.1", bad, bad},
		{"0x0a000001", bad, bad},
		{"167772161", bad, bad},
		{"10.1", bad, bad},
		{"010.0.0.1", bad, bad},
		{"10.0.0.1.", bad, bad},
		{"::ffff:10.0.0.1", bad, bad},
		{"fe80::1%eth0", bad, bad},
		{"10.0.0.0/8", bad, bad},
		// And what is no address at all.
		{"", bad, bad},
		{"vpn.example.com..", bad, bad},
		{"-.example.com", bad, bad},
		{"user@example.com", bad, bad},
		{"example.com:443", bad, bad},
		{"vpn example.com", bad, bad},
	} {
		for p, want := range map[*text.PermitServer]serverid.Reason{nil: c.without, {}: c.without, domain: c.with} {
			if got, _ := serverid.MayGo(c.host, p).(serverid.Reason); got != want {
				t.Errorf("%q with %+v: %q, expected %q", c.host, p, got, want)
			}
		}
	}
	for _, host := range []string{"príklad.sk", "vpn.príklad.sk", "vpn.PRÍKLAD.sk", "vpn.xn--prklad-4va.sk"} {
		if err := serverid.MayGo(host, foreign); err != nil {
			t.Error(host, err)
		}
	}
	for address, want := range map[string]error{"https://192.168.1.10:8443": nil, "https://[fd00::1]": nil, "https://vpn.example.com": permit, "vpn.example.com": bad, "": bad} {
		if err := serverid.MayGoTo(address, nil); err != want {
			t.Errorf("%q: %v", address, err)
		}
		if serverid.IsIP(address) != (want == nil) {
			t.Errorf("%q: IsIP is wrong", address)
		}
	}
}
