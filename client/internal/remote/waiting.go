package remote

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The page "Waiting for you" (first-terminal.md, stage 10): changes, connections with critical devices and questions
// for access that wait for a yes of this person, and what everybody who may confirm has to know.

// News is all of that. Whoever may not confirm sees only what he has asked for himself.
type News struct {
	Changes     []Waits    `json:"changes"`
	Connections []Connects `json:"connections"`
	Limited     []Wants    `json:"limited"`
	NewKey      bool       `json:"new_key"` // somebody who sees no recordings any more still knows the key: see NewRecordingsKey
	Advice      bool       `json:"advice"`  // more than one may confirm changes now, each of them alone. The app says once that together is better
	Alerts      []Alert    `json:"alerts"`  // the newest first
	// Problem is why connections, questions or alerts of the server may be missing here: the code of a Problem.
	Problem string `json:"problem"`
}

// Connects is somebody who wants to connect to a critical device, and has touched the security key for it.
type Connects struct {
	ID string `json:"id"` // for Agree and RefuseConnection
	Approve
	Name string `json:"name"` // of the person in full
	Late int64  `json:"late"` // then nobody can agree any more
}

// Wants is a question for access for a limited time. Nobody has signed it, so only the step that comes of it counts.
type Wants struct {
	ID       string   `json:"id"` // for GiveAccess and RefuseAccess
	Username string   `json:"username"`
	Name     string   `json:"name"`
	Device   string   `json:"device"` // as the page calls it
	On       string   `json:"on"`     // its name
	Kinds    []string `json:"kinds"`
	Hours    int      `json:"hours"`
	Why      string   `json:"why"`
	Asked    int64    `json:"asked"`
	Mine     bool     `json:"mine"`
}

// asksFor and connects are what the page has shown, by an ID that changes with everything in it. So nobody
// agrees to something else than what was on the screen.
type asksFor struct {
	papers.AskedLimited
	device stands
}

type connects struct {
	session text.ID
	v       text.ApprovalConnection
	check   func(*rights) error
}

func pageOf(v any) string {
	b, _ := json.Marshal(v)
	return keysName(sha256.Sum256(b))
}

func (s *Service) news(ctx context.Context, r *rights, look *beside) (News, error) {
	out := News{Changes: s.waits(ctx, r, look), Connections: []Connects{}, Limited: []Wants{}, Alerts: []Alert{}, NewKey: r.list.OldKey && r.me.Recordings && r.me.Manages,
		Advice: r.list.Settings.OneAdmin && r.me.Manages && r.colleague() && !r.known.person(r.me.ID).Advised}
	if _, in := r.list.Person(r.me.ID); !in {
		return out, nil
	}
	fails := func(err error) error {
		p, ok := errors.AsType[*Problem](err)
		if ok {
			out.Problem = p.Code
			return nil
		}
		return err
	}
	var got papers.Asks
	if _, err := s.ask(ctx, "GET", "/v1/app/asks", nil, &got); fails(err) != nil {
		return out, err
	}
	shown := map[string]any{}
	for _, x := range got.Connections {
		if c, one, ok := s.connects(r, look, x); ok {
			out.Connections = append(out.Connections, one)
			shown[one.ID] = c
		}
	}
	for _, x := range got.Limited {
		if a, one, ok := r.wants(look, x); ok {
			out.Limited = append(out.Limited, one)
			shown[one.ID] = a
		}
	}
	s.mu.Lock()
	s.asks = shown
	s.mu.Unlock()
	if r.me.Manages {
		if err := s.fetchAlerts(ctx, r, look); fails(err) != nil {
			return out, err
		}
	}
	var err error
	out.Alerts, err = s.memory.alerts(r.Address, r.me.ID)
	return out, err
}

// connects checks the connection of somebody else, as the device will. Only then it is shown.
func (s *Service) connects(r *rights, look *beside, x papers.AskedConnection) (c connects, one Connects, ok bool) {
	v, err := text.Read[text.ApprovalConnection](x.Text)
	s.mu.Lock()
	agreed := s.touched[x.Session]
	s.mu.Unlock()
	if err != nil || v.Session != x.Session || agreed || !r.me.Manages {
		return c, one, false
	}
	check := func(r *rights) error {
		var device text.AccessDevice
		var target *access.Target
		for _, d := range look.all() {
			switch at := r.device(d); {
			case !at.OK:
			case at.target == nil && at.hash == v.Agent:
				device = text.AccessDevice{KeyAgent: at.keys, Name: at.Name, Group: at.group}
			case at.target != nil && v.Target != nil && at.target.Stands.Entry == v.Target.Entry:
				target = at.target
			}
		}
		if v.Target != nil && target == nil {
			return access.ErrTarget
		}
		_, err := r.list.ToAgree(s.policy, r.me.ID, device, target, v, x.Approval)
		return err
	}
	if check(r) != nil {
		return c, one, false
	}
	p, _ := r.list.Person(v.Person)
	return connects{x.Session, v, check}, Connects{ID: pageOf(x), Approve: shows(v), Name: name(p.Name), Late: x.Until}, true
}

func (r *rights) wants(look *beside, x papers.AskedLimited) (a asksFor, one Wants, ok bool) {
	p, in := r.list.Person(x.Person)
	mine := x.Person == r.me.ID && !(r.list.Settings.OneAdmin && r.me.Manages) // one admin gives it to himself
	if !in || p.Username != x.Username || !mine && !r.me.Manages || x.Hours < 1 || x.Hours > hours || text.CheckWhy(x.Why) != nil || len(x.Kinds) == 0 {
		return a, one, false
	}
	i := slices.IndexFunc(look.all(), func(d papers.Device) bool { return d.ID == x.Device })
	if i < 0 {
		return a, one, false
	}
	d := look.devices[i]
	at := r.device(d)
	has := func(kind string) bool { _, ok := r.list.MayOn(p.ID, at.place(), kind); return ok }
	if !at.OK || !slices.ContainsFunc(x.Kinds, func(kind string) bool { return !has(kind) }) { // somebody has agreed already
		return a, one, false
	}
	return asksFor{x, at}, Wants{ID: pageOf(x), Username: p.Username, Name: name(p.Name), Device: pageID(at, d), On: at.Name, Kinds: x.Kinds, Hours: x.Hours, Why: x.Why, Asked: x.Asked, Mine: mine}, true
}

const hours = int(access.LimitedFor / time.Hour)

func shownAs[T any](s *Service, id string) (x T, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.asks[id].(T)
	if !ok {
		return x, problem(codeFallen, nil)
	}
	return x, nil
}

// Agree is this person's yes to the connection of somebody else, with one touch for exactly the same text.
func (s *Service) Agree(id string) error {
	c, err := shownAs[connects](s, id)
	if err != nil {
		return err
	}
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return err
	}
	if err := c.check(r); err != nil { // the list may be another one meanwhile
		return problem(codeFallen, err)
	}
	r.onlyKey = true // others agree only to connections with a critical device, and there no code counts
	yes, _, err := s.approve(ctx, r, c.v, false)
	if err != nil {
		return err
	}
	if _, err := s.askOnce(ctx, "POST", "/v1/app/sessions/"+c.session.String()+"/agree", yes, nil); err != nil {
		return fallen(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touched[c.session] = true
	return nil
}

// RefuseConnection ends it for everybody. A no needs no touch.
func (s *Service) RefuseConnection(id string) error {
	c, err := shownAs[connects](s, id)
	if err != nil {
		return err
	}
	_, err = s.ask(context.Background(), "POST", "/v1/app/sessions/"+c.session.String()+"/refuse", nil, nil)
	return fallen(err)
}

// AskAccess asks those who may confirm for access to one device for some hours.
func (s *Service) AskAccess(device string, kinds []string, forHours int, why string) error {
	d, listed := s.listed(device)
	if !listed {
		return problem(papers.CodeNotFound, nil)
	}
	if why = strings.TrimSpace(why); text.CheckWhy(why) != nil {
		return problem(codeWhy, nil)
	}
	_, err := s.ask(context.Background(), "POST", "/v1/app/asks", papers.AskLimited{Device: d.ID, Kinds: kinds, Hours: forHours, Why: why}, nil)
	return notAgain(err, codeManyAsked)
}

const codeManyAsked = "many-asked" // questions of this person wait already

// GiveAccess makes a change of such a question: this person, this device, these kinds, and the end.
func (s *Service) GiveAccess(list uint64, id string) (Draft, error) {
	a, err := shownAs[asksFor](s, id)
	if err != nil {
		return Draft{}, err
	}
	return s.simply(list, func(r *rights, c *change) error {
		x := text.AccessLimited{Person: a.Person, Device: a.device.hash, Kinds: slices.Clone(a.Kinds), Until: uint64(time.Now().Add(time.Duration(a.Hours) * time.Hour).Unix())}
		for _, o := range r.list.Limited { // there is only one for each device, so what he has there already goes on with it
			if o.Person == x.Person && o.Device == x.Device && o.Until > uint64(time.Now().Unix()) {
				x.Until = max(x.Until, o.Until)
				for _, k := range o.Kinds {
					if !slices.Contains(x.Kinds, k) {
						x.Kinds = append(x.Kinds, k)
					}
				}
			}
		}
		c.Limited = []text.AccessLimited{x}
		return nil
	})
}

// RefuseAccess is the no, or takes back this person's own question.
func (s *Service) RefuseAccess(id string) error {
	a, err := shownAs[asksFor](s, id)
	if err != nil {
		return err
	}
	_, err = s.ask(context.Background(), "POST", "/v1/app/asks/"+a.ID.String()+"/refuse", nil, nil)
	return fallen(err)
}

// fallen: what was asked doesn't wait any more.
func fallen(err error) error {
	if p, ok := errors.AsType[*Problem](err); ok && (p.Code == papers.CodeGone || p.Code == papers.CodeNotFound) {
		return &Problem{codeFallen, p.Detail}
	}
	return err
}
