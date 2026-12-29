package remote

import (
	"context"
	"errors"
	"slices"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Approving on the phone, in the ProIdentity app (first-terminal.md, stage 7). The server only passes on the question
// and what the phone has signed. Whether that counts, each device checks for itself, and this app for every step of
// the list.

const (
	codeNoPhone        = papers.CodeNoPhone // the phone can't approve this
	codeNoNewPhone     = "no-new-phone"     // ProIdentity knows none of this person that could be added
	codePhoneCancelled = "phone-cancelled"
	codePhoneOff       = "phone-off"   // the server has no key for ProIdentity that can do it
	codePhoneLimit     = "phone-limit" // these two mean something else for connections
)

var phoneAsk = 2 * time.Second // so often the app asks whether the phone has answered. Shorter in tests

// OnPhone is what a phone shows, in the same words. The person compares the two.
type OnPhone struct {
	Title  string           `json:"title"`
	Fields []approval.Field `json:"fields"`
}

func onPhone(r approval.PhoneRequest) *OnPhone { return &OnPhone{r.Title, r.Fields} }

// phone says whether this person may approve with a phone. The signed list says it, not the server.
func (r *rights) phone() bool { return r.list.Settings.Phones && len(r.me.Phones) > 0 }

// ring has the server ask this person's phone. It is never tried twice: nobody can take a request back.
func (s *Service) ring(ctx context.Context, path string, body any) error {
	_, err := s.askOnce(ctx, "POST", path, body, &later{})
	return phoneProblem(err)
}

// answered waits until the phone has answered. out is nil if the answer has nothing in it. As soon as nobody asks
// any more, an answer counts for nothing.
func (s *Service) answered(ctx context.Context, path string, out any) error {
	for {
		select {
		case <-ctx.Done():
			return problem(codePhoneCancelled, nil)
		case <-time.After(phoneAsk):
		}
		x := later{out: out}
		if _, err := s.ask(context.WithoutCancel(ctx), "GET", path, nil, &x); err != nil || x.over {
			return phoneProblem(err)
		}
	}
}

func phoneProblem(err error) error {
	if p, ok := errors.AsType[*Problem](err); ok {
		switch p.Code {
		case papers.CodeOff:
			return &Problem{codePhoneOff, p.Detail}
		case papers.CodeLimit:
			return &Problem{codePhoneLimit, p.Detail}
		case papers.CodeNotFound: // this app has another certificate meanwhile, and asked with the old one
			return &Problem{papers.CodeNoAnswer, p.Detail}
		}
	}
	return err
}

// phoned is what this person's phone is asked beside the connections: a step of the list, or whether it belongs here.
type phoned struct {
	ctx  context.Context
	stop context.CancelFunc
	wait func(context.Context) error
}

// askPhone asks, and returns what the phone shows. PhoneAnswers waits for the answer.
func (s *Service) askPhone(path string, body any, shows approval.PhoneRequest, wait func(context.Context) error) (*OnPhone, error) {
	ctx, stop := context.WithCancel(context.Background())
	s.setPhoned(&phoned{ctx, stop, wait})
	if err := s.ring(ctx, path, body); err != nil {
		s.setPhoned(nil)
		return nil, err
	}
	return onPhone(shows), nil
}

func (s *Service) setPhoned(p *phoned) {
	s.touch.mu.Lock()
	defer s.touch.mu.Unlock()
	if s.touch.phone != nil {
		s.touch.phone.stop()
	}
	s.touch.phone = p
}

// PhoneAnswers waits until the person has answered on the phone. It ends with CancelKey, too.
func (s *Service) PhoneAnswers() error {
	s.touch.mu.Lock()
	p := s.touch.phone
	s.touch.mu.Unlock()
	if p == nil {
		return problem(codeNothing, nil)
	}
	defer p.stop()
	return p.wait(p.ctx)
}

// confirmOnPhone has the person confirm a change on the phone. That can show only one phone that goes, so everything
// else needs a security key (access.List.ForPhone).
func (s *Service) confirmOnPhone(ctx context.Context, r asShown, c text.ApprovalAccess) (*OnPhone, error) {
	shows, err := r.list.ForPhone(c)
	if err == nil && c.People[0].ID == r.me.ID && len(c.People[0].Phones) == 0 {
		err = errors.New("the only phone of this person takes itself away")
	}
	if err != nil {
		return nil, problem(codeNoPhone, err)
	}
	b, err := text.Bytes(c)
	if err != nil {
		return nil, problem(codeRequest, err)
	}
	const path = "/v1/app/access/phone"
	return s.askPhone(path, papers.NewStep{Step: papers.Step{Text: b}}, shows, func(ctx context.Context) error { return s.answered(ctx, path, nil) })
}

func phonesOf(p text.AccessPerson) []Key {
	out := []Key{}
	for i, k := range access.Phones(p) {
		out = append(out, Key{ID: keysName(k.ID()), Code: text.ShortCode(k.ID()), NotCompared: !p.Phones[i].Compared})
	}
	return out
}

// OwnPhone is this person's phone that waits. Only its owner knows whether the code in it is the one that the phone
// shows: somebody with this person's password can let another one wait here.
type OwnPhone struct {
	Asks
}

// newPhone checks a phone that waits, as everybody will who relies on it. It can't wait in the place of somebody else
// in the list.
func (r *rights) newPhone(w papers.WaitingPhone) (k text.AccessPhone, a Asks, err error) {
	k, code, err := access.NewPhone(r.list.MainKey, w)
	if err == nil {
		err = r.sameNames(w.Person, w.Username, w.Name)
	}
	return k, Asks{Person: w.Person, Username: w.Username, Name: w.Name, Computer: w.Computer, Code: code, Phone: true, Reset: w.Reset}, err
}

// AddPhone has the server ask a phone of this person whether it belongs here. It counts for nothing until two people have confirmed it: see
// Access.OwnPhone.
func (s *Service) AddPhone() (*OnPhone, error) {
	r, err := s.rights(context.Background())
	if err != nil {
		return nil, err
	}
	// Only for the words: the server makes the one-time value, and what the phone has signed is checked afterwards.
	words := text.ApprovalRegisterPhone{MainKey: r.list.MainKey, Person: r.me.ID, OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
	shows, err := approval.ForPhone(words, approval.Extra{Username: r.me.Username, Name: r.linked.me.name(), Server: r.server})
	if err != nil {
		return nil, problem(codeNoPhone, err)
	}
	const path = "/v1/app/phones"
	x, err := s.askPhone(path, nil, shows, func(ctx context.Context) error {
		var w papers.WaitingPhone
		if err := s.answered(ctx, path, &w); err != nil {
			return err
		}
		if _, _, err := r.newPhone(w); err != nil || w.Person != r.me.ID {
			return problem(codeAsks, errors.Join(errors.New("the phone was registered for somebody else"), err))
		}
		return nil
	})
	if p, ok := errors.AsType[*Problem](err); ok && p.Code == codeNoPhone {
		return nil, &Problem{codeNoNewPhone, p.Detail}
	}
	return x, err
}

// ConfirmPhone puts a phone that waits into the list. compared: this person has compared its code, otherwise it stands there with a mark. Rights
// are only for somebody new, and need a security key.
func (s *Service) ConfirmPhone(list uint64, shown Asks, compared bool, give Rights) (Draft, error) {
	s.mu.Lock()
	w, ok := s.newPhones[shown.Code]
	s.mu.Unlock()
	if !ok || w.Person != shown.Person || w.Username != shown.Username || w.Name != shown.Name || w.Computer != shown.Computer || w.Reset != shown.Reset {
		return Draft{}, problem(codeRequest, nil)
	}
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	k, _, err := r.newPhone(w)
	if err != nil {
		return Draft{}, problem(codeRequest, err)
	}
	k.Compared = compared
	p, known := r.list.Person(w.Person)
	var grants []text.AccessGrant
	if !known {
		p = text.AccessPerson{ID: w.Person, Username: w.Username, Manages: give.Manages, Alone: give.Alone}
		if w.Name != "" {
			p.Name = &w.Name
		}
		if grants, err = r.grants(access.PersonName(p.ID), give.Groups); err != nil {
			return Draft{}, err
		}
	}
	c := r.list.AddPhone(p, k, uint64(time.Now().Unix()))
	c.Grants = grants
	return s.propose(ctx, r, change{ApprovalAccess: c})
}

// RemovePhone takes one away. An own one goes only with something that stays, as with security keys.
func (s *Service) RemovePhone(list uint64, person, key string) (Draft, error) {
	return s.changePhone(list, person, access.List.RemovePhone, func(k Key) bool { return k.ID == key })
}

// ComparePhone says that this person has compared the code of a phone that counts already.
func (s *Service) ComparePhone(list uint64, person, key, code string) (Draft, error) {
	return s.changePhone(list, person, access.List.ComparePhone, func(k Key) bool { return k.ID == key && k.Code == code && k.NotCompared })
}

func (s *Service) changePhone(list uint64, person string, makes func(access.List, string, text.Hash, uint64) (text.ApprovalAccess, error), is func(Key) bool) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	p, _ := r.list.Person(person)
	i := slices.IndexFunc(phonesOf(p), is)
	if i < 0 {
		return Draft{}, problem(codeRequest, nil)
	}
	c, err := makes(r.list, p.ID, access.Phones(p)[i].ID(), uint64(time.Now().Unix()))
	if err != nil {
		return Draft{}, problem(codeRequest, err)
	}
	return s.propose(ctx, r, change{ApprovalAccess: c})
}
