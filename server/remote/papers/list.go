package papers

import (
	"crypto/rand"
	"errors"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Private are the private working keys of a server. Only Control has them.
type Private struct {
	Server    text.ID // also the name of the authority
	Authority sign.Seeds
	Tickets   sign.Seeds
	Settings  sign.Seeds
	Rights    sign.Seeds
	Relay     sign.Seeds // for their links
	Control   sign.Seeds
}

// NewList is NewPrivate for tests, with the main key at hand. A server never has it.
func NewList(mainKey sign.Key, server text.ID, number uint64, tunnel text.WireGuardKey, now time.Time) (p Private, list text.Signed, err error) {
	public, err := mainKey.Public()
	if err != nil {
		return p, list, err
	}
	known, err := text.FingerprintOf(public)
	if err != nil {
		return p, list, err
	}
	p, paper, err := NewPrivate(known, server, number, tunnel, now)
	if err != nil {
		return p, list, err
	}
	list, err = mainKey.Sign(paper)
	return p, list, err
}

// NewPrivate makes all working keys anew, and the paper that names them. The main key signs it
// in the first admin's app. tunnel is the public key of the tunnel for devices outside.
func NewPrivate(mainKey text.Fingerprint, server text.ID, number uint64, tunnel text.WireGuardKey, now time.Time) (p Private, paper text.PaperWorkingKeys, err error) {
	paper.MainKey, paper.Number, paper.Made, paper.Tunnel = mainKey, number, uint64(now.Unix()), tunnel
	p = Private{server, sign.NewSeeds(), sign.NewSeeds(), sign.NewSeeds(), sign.NewSeeds(), sign.NewSeeds(), sign.NewSeeds()}
	a, err := p.NewAuthority(now)
	if err != nil {
		return p, paper, err
	}
	paper.PQAuthority, paper.ClassicAuthority = a.PQ, a.Classic
	for seeds, to := range map[*sign.Seeds]*text.Pair{&p.Tickets: &paper.Tickets, &p.Settings: &paper.Settings, &p.Rights: &paper.Rights} {
		k, e1 := seeds.Key()
		pair, e2 := k.Public()
		if err := errors.Join(e1, e2); err != nil {
			return p, paper, err
		}
		*to = pair
	}
	paper.Control, paper.Relay = NewID(), NewID()
	return p, paper, nil
}

// NewAuthority makes the authority's own certificates. They stand in the list, so this is
// only for a new one. Afterwards: AuthorityOf.
func (p Private) NewAuthority(now time.Time) (link.Authority, error) {
	k, err := p.Authority.Key()
	if err != nil {
		return link.Authority{}, err
	}
	return link.NewAuthority(p.Server, k, now)
}

// AuthorityOf signs certificates with the keys of this list.
func (p Private) AuthorityOf(w Working) (link.Authority, error) {
	k, err := p.Authority.Key()
	return link.Authority{Key: k, PQ: w.List.PQAuthority, Classic: w.List.ClassicAuthority}, err
}

// NewID is a new random ID.
func NewID() (id text.ID) {
	rand.Read(id[:])
	return id
}
