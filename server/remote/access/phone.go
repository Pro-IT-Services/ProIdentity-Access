package access

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Phones that approve through ProIdentity (docs/internal/first-terminal.md, stage 7). They have no
// maker's proof as security keys have, so a phone counts only through the two people who have compared
// its short code. A phone itself signs only one kind of step: that a phone goes.

const maxPhones = 3 // of one person

// Phones are the phones of a person, as package approval wants them. Whether phones count at all
// is in the settings of the list.
func Phones(p text.AccessPerson) (list []approval.PhoneKey) {
	for _, k := range p.Phones {
		list = append(list, approval.PhoneKey{Person: p.ID, User: k.User, Organisation: k.Organisation, Public: k.Key})
	}
	return list
}

// NewPhone checks a phone that waits, for its owner's app, for whoever confirms it, and for
// Control. The caller has compared person, username and name in it with what it knows itself. The
// code is what the ProIdentity app shows under Settings, Approval keys.
func NewPhone(mainKey text.Fingerprint, w papers.WaitingPhone) (k text.AccessPhone, code string, err error) {
	v, err := text.Read[text.ApprovalRegisterPhone](w.Register)
	if err != nil {
		return k, "", err
	}
	if v.MainKey != mainKey || v.Person != w.Person || len(w.Key) != len(k.Key) {
		return k, "", errors.New("access: this phone was registered for another person or server")
	}
	x := approval.Extra{Username: w.Username, Server: w.Server}
	if w.Name != "" {
		x.Name = &w.Name
	}
	by, err := approval.NewPhone(v, x, text.P256Key(w.Key), w.Answer.Answer())
	if err != nil {
		return k, "", err
	}
	return text.AccessPhone{User: by.Key.User, Organisation: by.Key.Organisation, Key: by.Key.Public}, text.ShortCode(by.Key.ID()), nil
}

// AddPhone is the step that gives somebody a phone. p is the person as in the list, or somebody new
// without anything but ID, username and name. With the first phone, phones begin to count.
func (l List) AddPhone(p text.AccessPerson, k text.AccessPhone, made uint64) text.ApprovalAccess {
	c := l.Change(made)
	p.Phones = append(slices.Clone(p.Phones), k)
	c.People = []text.AccessPerson{p}
	if !l.Settings.Phones {
		s := *l.Settings
		s.Phones = true
		c.Settings = &s
	}
	return c
}

// SamePhone finds a phone in a list, whether somebody has compared its code or not.
func SamePhone(k text.AccessPhone) func(text.AccessPhone) bool {
	return func(o text.AccessPhone) bool { o.Compared = k.Compared; return o == k }
}

// RemovePhone takes one away. key is its ID (approval.PhoneKey.ID).
func (l List) RemovePhone(person string, key text.Hash, made uint64) (text.ApprovalAccess, error) {
	return l.changePhone(person, key, made, func(all []text.AccessPhone, i int) []text.AccessPhone { return slices.Delete(all, i, i+1) })
}

// ComparePhone says that somebody has compared its code since.
func (l List) ComparePhone(person string, key text.Hash, made uint64) (text.ApprovalAccess, error) {
	return l.changePhone(person, key, made, func(all []text.AccessPhone, i int) []text.AccessPhone { all[i].Compared = true; return all })
}

func (l List) changePhone(person string, key text.Hash, made uint64, change func([]text.AccessPhone, int) []text.AccessPhone) (c text.ApprovalAccess, err error) {
	p, _ := l.Person(person)
	i := slices.IndexFunc(Phones(p), func(k approval.PhoneKey) bool { return k.ID() == key })
	if i < 0 {
		return c, errors.New("access: this person has no such phone")
	}
	c = l.Change(made)
	p.Phones = change(slices.Clone(p.Phones), i)
	c.People = []text.AccessPerson{p}
	return c, nil
}

// ForPhone is what a phone shows and signs for the next step c: exactly one phone that goes, so that somebody
// without a security key can take a lost one away. Everything else needs a security key.
func (l List) ForPhone(c text.ApprovalAccess) (r approval.PhoneRequest, err error) {
	rest := body(c)
	if rest.People = nil; !empty(rest) || c.Waits || len(c.People) != 1 {
		return r, approval.ErrNotOnPhone
	}
	p := c.People[0]
	before, _ := l.Person(p.ID)
	i := slices.IndexFunc(before.Phones, func(k text.AccessPhone) bool { return !slices.Contains(p.Phones, k) })
	if i < 0 {
		return r, approval.ErrNotOnPhone
	}
	k := before.Phones[i]
	before.Phones = slices.Delete(slices.Clone(before.Phones), i, i+1)
	if len(before.Phones) == 0 && len(p.Phones) == 0 {
		before.Phones, p.Phones = nil, nil
	}
	if !reflect.DeepEqual(before, p) {
		return r, approval.ErrNotOnPhone
	}
	b, err := text.Bytes(c)
	if err != nil {
		return r, err
	}
	// The hash of the step takes the place of the one-time value, so the phone signs all of it.
	r, err = approval.ForPhone(text.ApprovalConfirmKey{Server: l.Server, MainKey: &l.MainKey, Person: p.ID, Type: text.KeyTypePhone, Key: k.Key, User: &k.User, Organisation: &k.Organisation,
		OneTimeValue: text.OneTimeValue{Random: sha256.Sum256(b)}}, approval.Extra{Username: p.Username, Name: p.Name})
	r.Title = "Remove approval key"
	return r, err
}

// byPhone says whose phone has signed the next step c.
func (l List) byPhone(c text.ApprovalAccess, a approval.PhoneAnswer) (person string, err error) {
	if !l.Settings.Phones {
		return "", ErrPhones
	}
	want, err := l.ForPhone(c)
	if err != nil {
		return "", err
	}
	var all []approval.PhoneKey
	for _, p := range l.People {
		all = append(all, Phones(p)...)
	}
	by, err := approval.CheckAnswer(all, want, a)
	return by.Key.Person, err
}

// usablePhones: one person at ProIdentity is one person here, so nobody's phone can stand for two.
func usablePhones(p text.AccessPerson, keys map[text.Hash]bool, twice func(string) error) error {
	if len(p.Phones) == 0 {
		return nil
	}
	first := p.Phones[0]
	errs := []error{twice("proidentity:" + first.User), text.CheckName(first.User), text.CheckName(first.Organisation)}
	if len(p.Phones) > maxPhones {
		errs = append(errs, fmt.Errorf("access: %q has more than %d phones", p.Username, maxPhones))
	}
	for i, k := range Phones(p) {
		_, err := sign.ParseP256(k.Public)
		if errs = append(errs, err); k.User != first.User || k.Organisation != first.Organisation {
			errs = append(errs, fmt.Errorf("access: the phones of %q belong to different people at ProIdentity", p.Username))
		}
		if id := k.ID(); keys[id] {
			errs = append(errs, fmt.Errorf("access: phone %d of %q stands twice in the list", i+1, p.Username))
		} else {
			keys[id] = true
		}
	}
	return errors.Join(errs...)
}
