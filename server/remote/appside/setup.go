package appside

import (
	"context"
	"crypto/hpke"
	"errors"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

// Registered is a new security key, ready to be confirmed by somebody.
type Registered struct {
	papers.NewKey
	Access  text.AccessKey
	Private hpke.PrivateKey // a new own key of the person. Not kept: it lies in NewKey.Locked
	// OnComputer is instead of Access this computer (RegisterComputer).
	OnComputer *text.AccessComputer

	person string
	id     text.Hash
	random text.Random
	secret []byte
}

// Code is the short code of this key, for its owner to read out. It is made from what the key is
// now: LockFor gives it another own key of the person, and with it another code.
func (r Registered) Code() (string, error) {
	if len(r.HPKE) != len(text.HPKEKey{}) {
		return "", errDamaged
	}
	return access.KeyCode(r.person, r.id, text.HPKEKey(r.HPKE))
}

// Register asks for two touches: one registers the key, the other one proves that it can lock
// something and locks a new own key of the person. v is what the server has asked, and the caller
// has compared server and person in it. known are the credential IDs of all keys in the list.
// present is what the person's other security keys have locked, if there are any: the new one then
// takes the same salt, so one question to whichever key is at hand opens the own key.
func Register(ctx context.Context, token securitykey.Token, policy attest.Policy, v text.ApprovalRegisterKey, known [][]byte, present ...papers.Locked) (r Registered, err error) {
	if r.Register, err = text.Bytes(v); err != nil {
		return r, err
	}
	object, err := token.Register(ctx, v, known)
	if err != nil {
		return r, err
	}
	r.Object = object
	own, err := lock.NewKey()
	if err != nil {
		return r, err
	}
	public := lock.Public(own)
	if r.Access, _, err = access.NewKey(policy, v.Server, v.Person, r.Register, r.Object, public[:]); err != nil {
		return r, err
	}
	random, salt, err := NewSalt()
	if present = ByKeys(present); err == nil && len(present) > 0 {
		if salt, err = SaltOf(present[0]); err == nil {
			random = text.Random(present[0].Salt)
		}
	}
	if err != nil {
		return r, err
	}
	key := approval.Key{Person: v.Person, Credential: r.Access.Credential, Public: r.Access.Key}
	s, secret, err := token.Sign(ctx, v, []approval.Key{key}, &salt)
	if err != nil {
		return r, err
	}
	r.Secret, r.person, r.id, r.random, r.secret = papers.ByKey(s), v.Person, s.Key, random, secret
	if err := r.LockFor(own); err != nil {
		return r, err
	}
	_, _, err = access.Proven(policy, v.Server, v.Person, r.NewKey)
	return r, err
}

// LockFor is for a further security key: it locks the own key that the person has already, which
// the touch of the present security key has just opened.
func (r *Registered) LockFor(own hpke.PrivateKey) (err error) {
	public := lock.Public(own)
	r.Private, r.HPKE = own, public[:]
	r.Locked, err = LockPersonal(own, r.id, r.random, r.secret)
	return err
}

// First is everything that the first admin's app sends to set up a server, in one step: this
// person may confirm changes, see recordings, and use and watch the devices of one first group. With a computer instead of a security key (RegisterComputer)
// everybody may do the same from then on (AccessSettings.Codes). oneAdmin is what the company
// has chosen: this one is enough for every change, or two people are needed.
// paper and v are the server's, and the caller has compared main key, server and person in them.
// The caller keeps the secret only in the recovery file (MainKey.File).
func First(secret MainKey, paper text.PaperWorkingKeys, v text.ApprovalRegisterKey, name *string, r Registered, group string, oneAdmin bool, made uint64) (s papers.Setup, err error) {
	mainKey, err := secret.Key()
	if err != nil {
		return s, err
	}
	public, err := mainKey.Public()
	if err != nil {
		return s, err
	}
	recovery, err := secret.Recovery()
	if err != nil {
		return s, err
	}
	known, err := text.FingerprintOf(public)
	if err != nil {
		return s, err
	}
	if paper.MainKey != known {
		return s, errors.New("appside: the server's keys are for another main key")
	}
	recordings, err := lock.NewKey()
	if err != nil {
		return s, err
	}
	me := text.AccessPerson{ID: v.Person, Username: v.Username, Name: name, Manages: true, Recordings: true}
	r.Into(&me)
	g := text.AccessGroup{ID: papers.NewID(), Name: group}
	list := text.ApprovalAccess{MainKey: known, Server: v.Server, Number: 1, Made: made, Settings: &text.AccessSettings{Recordings: lock.Public(recordings), Recovery: lock.Public(recovery), OneAdmin: oneAdmin, Codes: r.OnComputer != nil},
		People: []text.AccessPerson{me}, Groups: []text.AccessGroup{g},
		Grants: []text.AccessGrant{{Who: access.PersonName(me.ID), Group: g.ID, Kinds: []string{text.SessionTerminal, text.SessionWatch, text.SessionScreen, text.SessionWeb, text.SessionDesktop}}}}
	whole, e1 := mainKey.Sign(list)
	signed, e2 := mainKey.Sign(paper)
	if err := errors.Join(e1, e2); err != nil {
		return s, err
	}
	s = papers.Setup{MainKey: public, Paper: signed, First: papers.Step{Whole: &whole}, Secret: r.Secret, Locked: r.Locked}
	l, _, err := access.Next(public, nil, s.First)
	if err != nil {
		return s, err
	}
	s.Recordings, e1 = LockRecordings(l, me, recordings)
	s.Recovery, e2 = LockRecovery(l, recordings)
	return s, errors.Join(e1, e2)
}
