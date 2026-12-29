package tunnel_test

import (
	"net/netip"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// What Control gives fits to the device for which it was made, and to nobody else.
func TestGiveAndTake(t *testing.T) {
	control, server := vectors.ID("control"), tunnel.NewPrivateKey()
	private, open := tunnel.NewPrivateKey(), vectors.Must(lock.NewKey())
	keys := text.KeyAgent{MainKey: vectors.Fingerprint("main key"), Keys: vectors.Pair("agent"), HPKE: lock.Public(open), WireGuard: text.WireGuardKey(private.Public())}
	d := tunnel.NewDevice(vectors.ID("agent"), keys)
	if d.Addr == tunnel.Inner || !netip.PrefixFrom(tunnel.Inner, 64).Contains(d.Addr) || d.Addr == tunnel.NewDevice(d.ID, keys).Addr {
		t.Errorf("inner address %v", d.Addr)
	}
	good := *vectors.Must(tunnel.Give(control, keys, d, "vpn.example.com:51850", 7443))
	take := func(change func(*text.Tunnel)) (tunnel.Settings, error) {
		x := good
		change(&x)
		return tunnel.Take(control, text.WireGuardKey(server.Public()), keys, private, open, x)
	}
	s, err := take(func(*text.Tunnel) {})
	if err != nil || s.Shared != d.Shared || s.Addr != d.Addr || s.Private != private || s.Server != server.Public() || s.Relay != netip.AddrPortFrom(tunnel.Inner, 7443) {
		t.Fatalf("%+v, %v", s, err)
	}
	for name, change := range map[string]func(*text.Tunnel){
		"secret changed":              func(x *text.Tunnel) { x.Secret = append([]byte{}, x.Secret...); x.Secret[9]++ },
		"no secret":                   func(x *text.Tunnel) { x.Secret = nil },
		"the relay's address as own":  func(x *text.Tunnel) { x.Own = tunnel.Inner.String() },
		"an inner IPv4 address":       func(x *text.Tunnel) { x.Own = "10.0.0.1" },
		"the relay without a port":    func(x *text.Tunnel) { x.Relay = tunnel.Inner.String() },
		"another relay in there":      func(x *text.Tunnel) { x.Relay = "[fd70:6900::2]:7443" },
		"the relay in this network":   func(x *text.Tunnel) { x.Relay = "[fd12:3456::1]:7443" },
		"the server without its port": func(x *text.Tunnel) { x.Address = "vpn.example.com" },
	} {
		if _, err := take(change); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := tunnel.Take(vectors.ID("another Control"), text.WireGuardKey(server.Public()), keys, private, open, good); err == nil {
		t.Error("the secret of another server")
	}
	if _, err := tunnel.Take(control, text.WireGuardKey(server.Public()), keys, private, vectors.Must(lock.NewKey()), good); err == nil {
		t.Error("the secret of another device")
	}
	if _, err := tunnel.Take(control, text.WireGuardKey{}, keys, private, open, good); err == nil {
		t.Error("a server without a tunnel key")
	}
}
