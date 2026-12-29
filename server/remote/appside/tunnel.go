package appside

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"time"

	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// ErrBlocked: the server has opened the port of the tunnel, but nobody answers there. So a firewall or this network blocks UDP.
var ErrBlocked = errors.New("appside: the server's port for the tunnel doesn't answer")

// Outside is the way of an app that doesn't reach the server's private port, after it has got its certificate: a place in the tunnel, as
// computers outside have one. ask is POST /remote/app/tunnel, as this person on this computer, and may the rule for the address that it names.
// The keys are made for this one place and stay in memory. nil without an error: the port is closed at the server.
func Outside(ctx context.Context, w papers.Working, key sign.Key, person, installation string, each time.Duration, may func(address string) error, ask func(text.Signed) (text.Signed, error)) (*tunnel.Client, error) {
	public, e1 := key.Public()
	open, e2 := lock.NewKey()
	private := tunnel.NewPrivateKey()
	mine, e3 := text.Sum(text.KeyApp{MainKey: w.MainKey, Keys: public})
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, err
	}
	keys := text.KeyAgent{MainKey: w.MainKey, Keys: public, HPKE: lock.Public(open), WireGuard: text.WireGuardKey(private.Public())}
	q := text.QuestionAppTunnel{MainKey: &w.MainKey, Person: person, Installation: installation, Public: public, HPKE: keys.HPKE, WireGuard: keys.WireGuard}
	rand.Read(q.Random[:])
	var err error
	if q.Proof, err = tunnel.Prove(private, w.List.Tunnel, mine, q.Random); err != nil {
		return nil, err
	}
	signed, err := key.Sign(q)
	if err != nil {
		return nil, err
	}
	reply, err := ask(signed)
	if err != nil {
		return nil, err
	}
	a, err := papers.OpenAnswer[text.AnswerTunnel](w, mine, q.Random, reply)
	if err != nil || a.Result == "not-outside" {
		return nil, err
	}
	if a.Tunnel == nil {
		return nil, errors.New("appside: " + a.Result)
	}
	s, err := tunnel.Take(w.List.Control, w.List.Tunnel, keys, private, open, *a.Tunnel)
	if err != nil {
		return nil, err
	}
	t, err := tunnel.Connect(ctx, s, a.Tunnel.Address, each, may, func(netip.Addr) {})
	if t == nil && err == nil {
		err = ErrBlocked
	}
	return t, err
}
