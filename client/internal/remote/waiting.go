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

// The page "Waiting for you" (first-terminal.md, stage 10): changes, connections and questions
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

// Connects is somebody whose connection needs the yes of this person, with a critical device or by a rule, and who has approved it himself. This
// person needn't see the device: then nothing more is known of it here than what stands in Approve.
type Connects struct {
	ID string `json:"id"` // for Agree, AgreeOnPhone and RefuseConnection
	Approve
	Name     string `json:"name"`     // of the person in full
	Late     int64  `json:"late"`     // then nobody can agree any more
	Critical bool   `json:"critical"` // because the device is a critical one. Otherwise by a rule
	Direct   bool   `json:"direct"`   // a screen: nobody at the PC is asked then
	// By are the ways in which this person can say yes here: "key", "code", "phone". None: nothing that counts there.
	By []string `json:"by"`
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
	onlyKey bool // the device is a critical one, and there no code and no phone counts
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
	past := func(a Alert) bool { return a.Of != r.me.Username && (a.Device != "" || slices.ContainsFunc(a.Facts, ofDevice)) }
	if err == nil && !r.me.Manages && slices.ContainsFunc(out.Alerts, past) { // whoever could confirm changes before has them from that time, and they name every device
		out.Alerts = slices.DeleteFunc(out.Alerts, past)
		err = s.memory.change(func(f *memoryFile) error {
			if k := f.Servers[r.Address]; k != nil {
				mine := k.person(r.me.ID)
				mine.Alerts = slices.DeleteFunc(mine.Alerts, past)
			}
			return nil
		})
	}
	return out, err
}

// connects checks the connection of somebody else, as the device will. Only then it is shown. A device that this person doesn't see is checked as
// far as the signed list goes. The rest is in what the other one has signed, and the device compares it with itself.
func (s *Service) connects(r *rights, look *beside, x papers.AskedConnection) (c connects, one Connects, ok bool) {
	v, err := text.Read[text.ApprovalConnection](x.Text)
	s.mu.Lock()
	agreed := s.touched[x.Session]
	s.mu.Unlock()
	if err != nil || v.Session != x.Session || agreed {
		return c, one, false
	}
	at, _ := r.list.PlaceIn(v)
	check := func(r *rights) error {
		var device *text.AccessDevice
		var target *access.Target
		for _, d := range look.all() {
			switch is := r.device(d); {
			case !is.OK:
			case is.target == nil && is.hash == v.Agent:
				if device = (&text.AccessDevice{KeyAgent: is.keys, Name: is.Name, Group: is.group}); v.Target == nil {
					at = is.place()
				}
			case is.target != nil && v.Target != nil && is.target.Stands.Entry == v.Target.Entry:
				target, at = is.target, is.place()
			}
		}
		if v.Target != nil && target == nil {
			device = nil
		}
		if device == nil && r.list.Others(at.Keys) > 0 && r.me.Manages { // whoever may confirm changes sees every device
			return access.ErrTarget
		}
		_, err := r.list.ToAgree(s.policy, r.me.ID, device, target, v, x.Approval)
		return err
	}
	if check(r) != nil {
		return c, one, false
	}
	p, _ := r.list.Person(v.Person)
	one = Connects{ID: pageOf(x), Approve: shows(v), Name: name(p.Name), Late: x.Until, By: []string{}, Direct: r.list.DirectWith(r.me.ID, at, v)}
	one.Critical = r.list.Others(at.Keys) > 0
	if len(r.me.Keys) > 0 {
		one.By = append(one.By, byKey)
	}
	if !one.Critical && r.pc != nil {
		one.By = append(one.By, byCode)
	}
	if !one.Critical && r.phone() {
		one.By = append(one.By, byPhone)
	}
	return connects{x.Session, v, one.Critical, check}, one, true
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
	has := func(kind string) bool { _, ok := r.list.MayAlone(p.ID, at.place(), kind); return ok }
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

// Agree is this person's yes to the connection of somebody else, with one touch or a code for exactly the same text.
func (s *Service) Agree(id string) error {
	ctx := context.Background()
	c, r, err := s.toAgree(ctx, id)
	if err != nil {
		return err
	}
	r.onlyKey = c.onlyKey
	yes, _, err := s.approve(ctx, r, c.v, false)
	if err != nil {
		return err
	}
	if err := s.withCode(ctx, yes, func(ctx context.Context) error {
		_, err := s.askOnce(ctx, "POST", c.path(), yes, nil)
		return err
	}); err != nil {
		return fallen(err)
	}
	s.hasAgreed(c.session)
	return nil
}

// AgreeOnPhone asks this person's phone for the same yes, and says what it shows. PhoneAnswers waits for the answer. A no there refuses the
// connection, as RefuseConnection does.
func (s *Service) AgreeOnPhone(id string) (*OnPhone, error) {
	c, r, err := s.toAgree(context.Background(), id)
	if err != nil {
		return nil, err
	}
	shows, err := r.list.OnPhone(r.me.ID, c.v)
	if err != nil {
		return nil, problem(codeNoPhone, err)
	}
	on, err := s.askPhone(c.path()+"/phone", nil, shows, func(ctx context.Context) error {
		if err := s.answered(ctx, c.path(), nil); err != nil {
			return fallen(err)
		}
		s.hasAgreed(c.session)
		return nil
	})
	return on, fallen(err)
}

func (c connects) path() string { return "/v1/app/sessions/" + c.session.String() + "/agree" }

func (s *Service) toAgree(ctx context.Context, id string) (c connects, r *rights, err error) {
	if c, err = shownAs[connects](s, id); err != nil {
		return c, nil, err
	}
	if r, err = s.rights(ctx); err != nil {
		return c, nil, err
	}
	if err := c.check(r); err != nil { // the list may be another one meanwhile
		return c, nil, problem(codeFallen, err)
	}
	return c, r, nil
}

func (s *Service) hasAgreed(session text.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touched[session] = true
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

// AskAccess asks those who may confirm for more on a device that this person sees, for some hours.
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

const codeHasIt = "has-it" // this person may do that already, and for good

// GiveFor gives somebody access to one device for some hours without having been asked. It is the same change as after a question.
func (s *Service) GiveFor(list uint64, person, device string, kinds []string, forHours int) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		d, err := s.confirmed(r, device)
		if err != nil {
			return err
		}
		if forHours < 1 || forHours > hours {
			return problem(codeRequest, nil)
		}
		if !slices.ContainsFunc(kinds, func(kind string) bool { until, ok := r.list.MayAlone(person, d.place(), kind); return !ok || until > 0 }) {
			return problem(codeHasIt, nil)
		}
		c.Limited = []text.AccessLimited{r.limitedTo(person, d.hash, kinds, forHours)}
		return nil
	})
}

// limitedTo is an access from now on. There is only one for each device, so what this person has there already goes on with it.
func (r *rights) limitedTo(person string, device text.Hash, kinds []string, forHours int) text.AccessLimited {
	x := text.AccessLimited{Person: person, Device: device, Kinds: slices.Clone(kinds), Until: uint64(time.Now().Add(time.Duration(forHours) * time.Hour).Unix())}
	for _, o := range r.list.Limited {
		if o.Person == x.Person && o.Device == x.Device && o.Until > uint64(time.Now().Unix()) {
			x.Until = max(x.Until, o.Until)
			for _, k := range o.Kinds {
				if !slices.Contains(x.Kinds, k) {
					x.Kinds = append(x.Kinds, k)
				}
			}
		}
	}
	return x
}

// GiveAccess makes a change of such a question: this person, this device, these kinds, and the end.
func (s *Service) GiveAccess(list uint64, id string) (Draft, error) {
	a, err := shownAs[asksFor](s, id)
	if err != nil {
		return Draft{}, err
	}
	return s.simply(list, func(r *rights, c *change) error {
		c.Limited = []text.AccessLimited{r.limitedTo(a.Person, a.device.hash, a.Kinds, a.Hours)}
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
