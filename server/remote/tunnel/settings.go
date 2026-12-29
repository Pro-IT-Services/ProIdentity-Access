package tunnel

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"

	"proidentity/remote/lock"
	"proidentity/remote/text"
)

// Inner is the relay's address inside the tunnel. Nobody else ever sees it, so it is the same everywhere. A device has the same first
// half and eight random bytes.
var Inner = netip.MustParseAddr("fd70:6900::1")

// NewDevice makes the place of an accepted device in the tunnel: its secret and its address. A device has only one at a time, and a new
// one after an incident with the tunnel program.
func NewDevice(id text.ID, keys text.KeyAgent) Device {
	a := Inner.As16()
	for a[8] == 0 { // so it is never the relay's
		rand.Read(a[8:])
	}
	return Device{ID: id, Public: Key(keys.WireGuard), Shared: NewSharedKey(), Addr: netip.AddrFrom16(a)}
}

// Prove shows that whoever asks has the private half of the key for the tunnel that it names: a MAC under what this key shares with the other
// side's, over the hash of the asker's keys and the random value of the question. Otherwise somebody could name the key of another computer and
// take its place away.
func Prove(private Key, server text.WireGuardKey, asker text.Hash, random text.Random) (text.Hash, error) {
	return proof(private, Key(server), private.Public(), asker, random)
}

// Proven is Control's side, with the private key of the tunnel.
func Proven(server Key, public text.WireGuardKey, asker text.Hash, random text.Random, got text.Hash) bool {
	want, err := proof(server, Key(public), Key(public), asker, random)
	return err == nil && hmac.Equal(want[:], got[:])
}

func proof(private, other, named Key, asker text.Hash, random text.Random) (sum text.Hash, err error) {
	mine, e1 := ecdh.X25519().NewPrivateKey(private[:])
	theirs, e2 := ecdh.X25519().NewPublicKey(other[:])
	if err = errors.Join(e1, e2); err != nil {
		return sum, err
	}
	shared, err := mine.ECDH(theirs)
	if err != nil {
		return sum, err
	}
	m := hmac.New(sha256.New, shared)
	m.Write([]byte("proidentity-access/tunnel-proof/v1\x00"))
	m.Write(named[:])
	m.Write(asker[:])
	m.Write(random[:])
	return text.Hash(m.Sum(nil)), nil
}

func secretFor(control text.ID, keys text.KeyAgent) (text.LockTunnelSecret, error) {
	sum, err := text.Sum(keys)
	// Control's ID, because a device that has never been connected doesn't know the server's own one yet.
	return text.LockTunnelSecret{LockFor: text.LockFor{Server: control, Recipient: sum, Item: "tunnel"}}, err
}

// Give is Control's answer for this device. address is where the tunnel is reached from outside, port the relay's inner one.
func Give(control text.ID, keys text.KeyAgent, d Device, address string, port uint16) (*text.Tunnel, error) {
	what, err := secretFor(control, keys)
	if err != nil {
		return nil, err
	}
	secret, err := lock.Seal(keys.HPKE, what, d.Shared[:])
	return &text.Tunnel{Address: address, Own: d.Addr.String(), Relay: netip.AddrPortFrom(Inner, port).String(), Secret: secret}, err
}

// Take is the device's side. The answer is signed, but server, the public key of the tunnel, comes from the list of working keys, which
// the main key has signed, and Inner is the only address of a relay: a device takes nothing for its own network because a server has named
// another one. control as in Give.
func Take(control text.ID, server text.WireGuardKey, keys text.KeyAgent, private Key, open hpke.PrivateKey, t text.Tunnel) (s Settings, err error) {
	what, err := secretFor(control, keys)
	if err != nil {
		return s, err
	}
	secret, err := lock.Open(open, what, t.Secret, sha256.Sum256(t.Secret))
	if err != nil {
		return s, err
	}
	s = Settings{Private: private, Server: Key(server)}
	copy(s.Shared[:], secret)
	var e1, e2, e3 error
	s.Addr, e1 = netip.ParseAddr(t.Own)
	s.Relay, e2 = netip.ParseAddrPort(t.Relay)
	_, _, e3 = net.SplitHostPort(t.Address)
	if err := errors.Join(e1, e2, e3); err != nil {
		return Settings{}, err
	}
	if len(secret) != len(s.Shared) || s.Shared.IsZero() || s.Server.IsZero() || private.Public() != Key(keys.WireGuard) || !s.Addr.Is6() || s.Relay.Addr() != Inner || s.Addr == Inner {
		return Settings{}, errors.New("tunnel: these settings can't be used")
	}
	return s, nil
}
