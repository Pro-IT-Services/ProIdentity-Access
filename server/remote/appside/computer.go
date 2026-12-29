package appside

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Computer is the secret of the app on this computer, for somebody who confirms with the code from the phone instead of a security key. It never
// leaves the computer.
type Computer [64]byte

func NewComputer() (c Computer) {
	rand.Read(c[:])
	return c
}

// signs makes a P-256 key as every signer does here: evenly from more bytes than it has.
func (c Computer) signs() (*ecdsa.PrivateKey, error) {
	b, err := hkdf.Key(sha512.New384, c[:], nil, "proidentity-access/computer/p-256/v1", 48)
	if err != nil {
		return nil, err
	}
	return p256(b)
}

func p256(b []byte) (*ecdsa.PrivateKey, error) {
	one := big.NewInt(1)
	n := new(big.Int).Sub(elliptic.P256().Params().N, one)
	d := new(big.Int).SetBytes(b)
	d.Mod(d, n).Add(d, one)
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
}

func (c Computer) opens() (hpke.PrivateKey, error) {
	b, err := hkdf.Key(sha512.New384, c[:], nil, "proidentity-access/computer/hpke/v1", 32)
	if err != nil {
		return nil, err
	}
	return lock.ParseKey(b)
}

// Access is what stands in the list. name is the one of this computer.
func (c Computer) Access(name string) (a text.AccessComputer, err error) {
	private, e1 := c.signs()
	opens, e2 := c.opens()
	if err := errors.Join(e1, e2, text.CheckName(name)); err != nil {
		return a, err
	}
	public, err := sign.P256Of(private.Public())
	return text.AccessComputer{Name: name, Key: public, HPKE: lock.Public(opens)}, err
}

// Of finds this computer among those of a person.
func (c Computer) Of(p text.AccessPerson) (a text.AccessComputer, id text.Hash, ok bool) {
	for _, x := range access.Computers(p) {
		own, err := c.Access(x.Name)
		if err == nil && own == x.AccessComputer {
			id, err = x.ID()
			return own, id, err == nil
		}
	}
	return a, id, false
}

// Sign signs exactly v. The server wants a code from the phone with it.
func (c Computer) Sign(a text.AccessComputer, v text.Approval) (papers.Approval, error) {
	private, err := c.signs()
	if err != nil {
		return papers.Approval{}, err
	}
	s, err := approval.SignOnComputer(private, a, v)
	return papers.ByComputer(s), err
}

// Open opens the person's own key that is locked for this computer. public is that one as the list names it.
func (c Computer) Open(l access.List, locked papers.Locked, id text.Hash, public text.HPKEKey) (hpke.PrivateKey, error) {
	private, err := c.opens()
	if err != nil {
		return nil, err
	}
	b, err := lock.Open(private, personalFor(l.Server, id, public), locked.Box, sha256.Sum256(locked.Box))
	if err != nil {
		return nil, errDamaged
	}
	own, err := lock.ParseKey(b)
	if err != nil || lock.Public(own) != public {
		return nil, errDamaged
	}
	return own, nil
}

func personalFor(server text.ID, id text.Hash, public text.HPKEKey) text.LockPersonalKey {
	return text.LockPersonalKey{LockFor: text.LockFor{Server: server, Recipient: id, Item: fmt.Sprintf("%x", sha256.Sum256(public[:]))}}
}

// LockForComputer locks a person's own private key for one of the person's computers.
func LockForComputer(server text.ID, c text.AccessComputer, own hpke.PrivateKey) (papers.Locked, error) {
	id, err := (approval.Computer{AccessComputer: c}).ID()
	if err != nil {
		return papers.Locked{}, err
	}
	b, err := own.Bytes()
	if err != nil {
		return papers.Locked{}, err
	}
	box, err := lock.Seal(c.HPKE, personalFor(server, id, lock.Public(own)), b)
	return papers.Locked{Key: id[:], Box: box}, err
}

// RegisterComputer is Register for this computer: nobody touches anything. It makes a new own key of the person, as Register does. A further computer
// (present is the own key as the list names it) gets it from the first one instead.
func RegisterComputer(c Computer, name string, v text.ApprovalRegisterKey, present *text.HPKEKey) (r Registered, err error) {
	a, err := c.Access(name)
	if err != nil {
		return r, err
	}
	if r.Register, err = text.Bytes(v); err != nil {
		return r, err
	}
	if r.Secret, err = c.Sign(a, v); err != nil {
		return r, err
	}
	r.Computer, r.OnComputer, r.person, r.id = papers.ComputerOf(a), &a, v.Person, text.Hash(r.Secret.Computer.ID)
	if present != nil {
		r.HPKE = present[:]
	} else {
		if r.Private, err = lock.NewKey(); err != nil {
			return r, err
		}
		public := lock.Public(r.Private)
		r.HPKE = public[:]
		if r.Locked, err = LockForComputer(v.Server, a, r.Private); err != nil {
			return r, err
		}
	}
	_, _, err = access.NewComputer(v.Server, v.Person, r.Register, r.Computer, r.Secret, r.HPKE)
	return r, err
}

// Into puts the new security key or computer into the place of what the person has had, together with the new own key.
func (r Registered) Into(p *text.AccessPerson) {
	own := lock.Public(r.Private)
	p.HPKE, p.Keys, p.Computers = &own, nil, nil
	if r.OnComputer != nil {
		p.Computers = []text.AccessComputer{*r.OnComputer}
	} else {
		p.Keys = []text.AccessKey{r.Access}
	}
}

// ByKeys are the boxes that a security key opens. All of a person have the same salt.
func ByKeys(list []papers.Locked) (out []papers.Locked) {
	for _, l := range list {
		if len(l.Salt) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// NewOwn is a new own key for a person, in the place of one that somebody could have copied.
func NewOwn() (own hpke.PrivateKey, public text.HPKEKey, err error) {
	if own, err = lock.NewKey(); err != nil {
		return nil, public, err
	}
	return own, lock.Public(own), nil
}
