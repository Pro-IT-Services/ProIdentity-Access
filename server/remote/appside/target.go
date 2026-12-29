package appside

import (
	"errors"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Adding is a device without a program of ours while somebody adds it, or confirms a new address or a
// new certificate: the entry goes into the list once a second person has agreed, too, then the device in
// between looks there, and Finish makes fast what it has found. The app keeps Secret until then, where it has
// its other secrets: a colleague may agree only tomorrow.
type Adding struct {
	access.Target // the entry. Its hash goes into the step (Stands), its text into papers.NewStep.Targets
	Secret        sign.Seeds
	seen          *text.AccessFound
}

// GoOn is for an entry t of the list that this app has made with these seeds.
func GoOn(t access.Target, finder sign.Seeds) (a Adding, err error) {
	k, err := finder.Key()
	if err != nil {
		return a, err
	}
	if p, err := k.Public(); err != nil || p != t.Finder {
		return a, errors.New("appside: this entry was made elsewhere, or later")
	}
	return Adding{Target: t, Secret: finder}, nil
}

// NewTarget begins with what the person has typed. Without an ID it is a new device.
func NewTarget(t text.AccessTarget) (a Adding, err error) {
	if t.ID == (text.ID{}) {
		t.ID = papers.NewID()
	}
	a.Secret = sign.NewSeeds()
	k, err := a.Secret.Key()
	if err != nil {
		return a, err
	}
	if t.Finder, err = k.Public(); err != nil {
		return a, err
	}
	a.AccessTarget = t
	a.Stands, err = access.TargetHash(t)
	return a, err
}

// Saw takes what the device in between says it has found, as the server passes it on (text.LinkSeen).
// through are that device's keys from the list. The page shows the result, and asks before old encryption.
func (a *Adding) Saw(signed text.Signed, through text.KeyAgent) (text.Found, error) {
	f, err := a.Target.Saw(through, signed)
	if err != nil {
		return f, err
	}
	a.seen = &text.AccessFound{Found: f, Seen: signed}
	return f, nil
}

// Finish signs it, once. The key for that is gone afterwards, so nobody can ever put another certificate
// into its place. old is the person's yes to old encryption. Without it, what needs that is left out.
func (a *Adding) Finish(old bool) (s text.Signed, err error) {
	if a.seen == nil {
		return s, errors.New("appside: nothing was found yet, or this is finished already")
	}
	f := *a.seen
	if !old {
		f.Web = nil
		for _, w := range a.seen.Web {
			if !w.Old {
				f.Web = append(f.Web, w)
			}
		}
		if f.SSH != nil && f.SSH.Old {
			f.SSH = nil
		}
	}
	if err := a.CheckFound(f.Found); err != nil {
		return s, err
	}
	k, err := a.Secret.Key()
	if err != nil {
		return s, err
	}
	s, err = k.Sign(f)
	a.Secret, a.seen = sign.Seeds{}, nil
	return s, err
}
