package remote

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Every change of who may do what goes one way (first-terminal.md, stage 10): the app makes a draft of it, the page
// shows line by line what it does, and only then Sign asks for the touch, for exactly that. What gives somebody
// something waits in the signed list until a second person has done the same. A company with one admin has chosen otherwise: there
// only a new key or phone, or somebody new who may confirm, waits until the app has shown it once more (access.List.Needs).

const (
	codeNotShown = "not-shown" // not everything that the change does can be put into words, so nobody signs it here
	codeFallen   = "fallen"    // the change doesn't wait any more
	warnAddress  = "same-address"
	warnCritical = "same-critical"
	warnLike     = "same-certificate"
	warnHidden   = "hidden"
	warnTogether = "together"
	codeOneAdmin = "one-admin" // critical devices need others who agree
	codeKeyProof = "key-proof" // a new security key in the change isn't proven by its maker
)

// Draft is a change that nobody has signed yet, as the page shows it. Without an ID there is nothing to change.
type Draft struct {
	ID       string        `json:"id"` // for Sign
	Facts    []access.Fact `json:"facts"`
	Warnings []Warning     `json:"warnings"`
	Others   int           `json:"others"` // so many others have to agree after this person. 0: it counts at once
	Who      []string      `json:"who"`    // who of them can: usernames
	// Again: with one admin this person looks at it once more after the touch, as it stands in the signed list then, and touches the key
	// again. It is the number of that list and of the change in it, for AnswerChange. 0: no.
	Again uint64 `json:"again"`
}

// Warning is something that the person has to know before the touch.
type Warning struct {
	// What is access.Warn…, or warnAddress: Name is the same device. warnCritical: and needs more others. warnLike: it shows the same
	// certificate. warnHidden: Left devices can't be compared. warnTogether: somebody has access to Name for a limited time already, and
	// all of it ends together now.
	What   string `json:"what"`
	Name   string `json:"name"` // of a device
	Others int    `json:"others"`
	Left   int    `json:"left"`
	// With those of rules.go.
	Who   string   `json:"who,omitempty"`
	Kinds []string `json:"kinds,omitempty"`
	Group string   `json:"group,omitempty"`
	Yes   []Party  `json:"yes,omitempty"`
	Until uint64   `json:"until,omitempty"`
}

// change is a step before somebody has confirmed it.
type change struct {
	text.ApprovalAccess
	devices []papers.Bytes
	targets []papers.Bytes // those without a program of ours
	// unlock uses the person's own key, which the same touch opens then.
	unlock func(own hpke.PrivateKey, n *papers.NewStep) error
	renew  *renewed         // a new own key, instead of unlock
	newKey bool             // for recordings, although nothing else changes
	stay   []text.AccessKey // an own key goes: only one of these may confirm that
	done   func()           // when the server has it
}

type draft struct {
	change
	id   string
	list uint64
}

func (r *rights) change() text.ApprovalAccess { return r.list.Change(uint64(time.Now().Unix())) }

// simply is for a change that needs nothing opened.
func (s *Service) simply(list uint64, f func(*rights, *change) error) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	c := change{ApprovalAccess: r.change()}
	if err := f(r.rights, &c); err != nil {
		return Draft{}, err
	}
	return s.propose(ctx, r, c)
}

// propose keeps a change for Sign, and says what it does. Whatever nobody would take ends here, before any touch.
func (s *Service) propose(ctx context.Context, r asShown, c change) (Draft, error) {
	if err := r.after(c.ApprovalAccess); err != nil {
		return Draft{}, err
	}
	// Whoever sees no recordings any more still knows the key for them, so there is a new one from now on.
	if r.me.Recordings && c.renew == nil && (c.newKey || r.loses(c.ApprovalAccess)) {
		locks, err := appside.NewRecordingsKey(r.list, &c.ApprovalAccess)
		if err != nil {
			return Draft{}, problem(codeOwnKey, err)
		}
		c.unlock = func(own hpke.PrivateKey, n *papers.NewStep) error {
			if err := locks(appside.AllRecordings(r.list, r.me, own, r.got), n); err != nil {
				return problem(codeOwnKey, err)
			}
			return nil
		}
	}
	if len(r.me.Keys) == 0 && r.list.OnlyKeys(c.ApprovalAccess) {
		return Draft{}, problem(papers.CodeOnlyKey, nil)
	}
	if r.me.Manages && !r.list.WaitsFor(r.me.ID, access.Waiting{Change: c.ApprovalAccess}) {
		return Draft{}, problem(papers.CodeNotAllowed, errors.New("others have to give this"))
	}
	var err error
	if c.ApprovalAccess, err = r.toSign(c.ApprovalAccess); err != nil {
		return Draft{}, err
	}
	others := r.list.Needs(c.ApprovalAccess) - 1
	who := r.could(access.Waiting{Change: c.ApprovalAccess, By: []string{r.me.ID}})
	if others > len(who) {
		return Draft{}, problem(papers.CodeTooFew, errors.New("nobody else could agree to this"))
	}
	look := s.beside(ctx, r.rights, slices.Concat(c.devices, c.targets)...)
	facts, err := r.list.Facts(c.ApprovalAccess, look.entry)
	if err != nil {
		return Draft{}, problem(codeNotShown, err)
	}
	if len(facts) == 0 { // it is so already
		return Draft{}, nil
	}
	d := s.keep(r, c, facts)
	if d.Others, d.Warnings = others, r.warnings(c.ApprovalAccess, look); others > 0 {
		if d.Who = who; r.list.Settings.OneAdmin && r.me.Manages {
			d.Again = c.Number
		}
	}
	return d, nil
}

func (s *Service) keep(r asShown, c change, facts []access.Fact) Draft {
	d := &draft{c, papers.NewID().String(), r.list.Number}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.draft = d
	return Draft{ID: d.id, Facts: facts, Warnings: []Warning{}, Who: []string{}}
}

// loses says whether somebody sees recordings now, and not any more after the change.
func (r *rights) loses(c text.ApprovalAccess) bool {
	after := r.list.With(c)
	return slices.ContainsFunc(r.list.People, func(p text.AccessPerson) bool { now, _ := after.Person(p.ID); return p.Recordings && !now.Recordings })
}

// recordings opens the present key for them with the person's own.
func (r *rights) recordings(own hpke.PrivateKey) (hpke.PrivateKey, error) {
	key, err := appside.OpenRecordings(r.list, r.me, own, r.got.Recordings)
	if err != nil {
		return nil, problem(codeOwnKey, err)
	}
	return key, nil
}

// could are the people who can still agree to a change that waits. Somebody whose keys are all replaced by it has lost them.
func (r *rights) could(w access.Waiting) []string {
	out, after := []string{}, r.list.With(w.Change)
	for _, p := range r.list.People {
		now, in := after.Person(p.ID)
		lost := in && !slices.ContainsFunc(p.Keys, func(k text.AccessKey) bool {
			return slices.ContainsFunc(now.Keys, func(o text.AccessKey) bool { return bytes.Equal(o.Credential, k.Credential) })
		}) && !slices.ContainsFunc(p.Computers, func(c text.AccessComputer) bool { return slices.Contains(now.Computers, c) })
		if !lost && r.list.WaitsFor(p.ID, w) {
			out = append(out, p.Username)
		}
	}
	return out
}

func (r *rights) warnings(c text.ApprovalAccess, look *beside) []Warning {
	out := []Warning{}
	for _, w := range r.list.Warnings(c) {
		out = append(out, Warning{What: w.What, Name: look.name(r.list, w.Device), Others: w.Others, Left: w.Left})
	}
	for _, x := range c.Limited {
		if slices.ContainsFunc(r.list.Limited, func(o text.AccessLimited) bool {
			return o.Person == x.Person && o.Device == x.Device && o.Until > uint64(time.Now().Unix()) && len(x.Kinds) > len(o.Kinds)
		}) {
			out = append(out, Warning{What: warnTogether, Name: look.name(r.list, x.Device)})
		}
	}
	// The same device once more would be a way around its mark, or around the group in which it lies.
	after := r.list.With(c)
	all, hidden := look.targets(after)
	added := false
	for _, t := range all {
		comes := slices.Contains(c.Devices, t.Stands)
		if added = added || comes; comes && !t.Known() { // itself
			hidden--
		}
		for _, o := range all {
			if o.ID != t.ID && (o.SameAs(t) || o.Like(t)) && (comes || after.Others(t.Stands.Keys) > r.list.Others(t.Stands.Keys) && after.Others(o.Stands.Keys) == 0) {
				w := Warning{What: warnAddress, Name: o.Name}
				if !o.SameAs(t) {
					w.What = warnLike
				} else if after.Others(o.Stands.Keys) > after.Others(t.Stands.Keys) {
					w.What = warnCritical
				}
				out = append(out, w)
			}
		}
	}
	if added && hidden > 0 {
		out = append(out, Warning{What: warnHidden, Left: hidden})
	}
	return append(out, r.ruleWarnings(c, after, look)...)
}

// Sign asks for the touch, or the phone, for the change that the page has just shown, and sends it. On the phone
// it returns what that shows, and PhoneAnswers waits for it.
func (s *Service) Sign(id string, onPhone bool) (*OnPhone, error) {
	s.mu.Lock()
	d := s.draft
	s.mu.Unlock()
	if d == nil || d.id != id {
		return nil, problem(codeNothing, nil)
	}
	ctx := context.Background()
	r, err := s.asShown(ctx, d.list)
	if err != nil {
		return nil, err
	}
	c := d.change
	c.Made = uint64(time.Now().Unix())
	if onPhone {
		return s.confirmOnPhone(ctx, r, c.ApprovalAccess)
	}
	if d.stay != nil {
		r.me.Keys = d.stay
	}
	err = s.confirm(ctx, r, c)
	if p, ok := errors.AsType[*Problem](err); ok && d.stay != nil && p.Code == codeKeyUnknown {
		return nil, &Problem{codeKeyGoes, p.Detail}
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.draft == d {
		s.draft = nil
	}
	s.mu.Unlock()
	if d.done != nil {
		d.done()
	}
	return nil, nil
}

// toSign says before anybody touches a key whether the step would count.
func (r *rights) toSign(c text.ApprovalAccess) (text.ApprovalAccess, error) {
	c, err := r.list.ToSign(c)
	switch {
	case errors.Is(err, access.ErrTooFew):
		err = problem(papers.CodeTooFew, err)
	case err != nil:
		err = unusable(err)
	}
	return c, err
}

// unusable is why nobody could go on with a list.
func unusable(err error) error {
	switch {
	case errors.Is(err, access.ErrNoViewer):
		return problem(codeViewer, err)
	case errors.Is(err, access.ErrOneAdmin):
		return problem(codeOneAdmin, err)
	case err != nil:
		return problem(codeRequest, err)
	}
	return nil
}

// after says whether the list would be one with which people can go on.
func (r *rights) after(c text.ApprovalAccess) error { return unusable(r.list.After(c)) }

// confirm has the person confirm a change with one touch, checks it like everybody else will, and
// sends it. Nothing else signs a step but a phone (confirmOnPhone) and the recovery file.
func (s *Service) confirm(ctx context.Context, r asShown, c change) (err error) {
	if c.ApprovalAccess, err = r.toSign(c.ApprovalAccess); err != nil {
		return err
	}
	n := papers.NewStep{Devices: c.devices, Targets: c.targets}
	var yes papers.Approval
	var own hpke.PrivateKey
	if r.onlyKey = r.list.OnlyKeys(c.ApprovalAccess); c.renew != nil {
		yes, err = s.signRenewed(ctx, r.rights, c, &n)
	} else {
		yes, own, err = s.approve(ctx, r.rights, c.ApprovalAccess, c.unlock != nil)
	}
	if err != nil {
		return err
	}
	b, err := text.Bytes(c.ApprovalAccess)
	if err != nil {
		return problem(codeRequest, err)
	}
	n.Step = papers.Step{Text: b, By: &yes}
	if _, _, err := access.Next(r.known.MainKey, &r.list, n.Step); err != nil {
		if errors.Is(err, access.ErrNotAllowed) {
			return problem(papers.CodeNotAllowed, err)
		}
		return problem(codeRequest, err)
	}
	if c.unlock != nil {
		if err := c.unlock(own, &n); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.signed[sha256.Sum256(b)] = true
	s.mu.Unlock()
	send := func(ctx context.Context) error { _, err := s.ask(ctx, "POST", "/v1/app/access", n, nil); return err }
	needed := true
	if yes.Computer != nil && r.list.WithoutCode(c.ApprovalAccess, n) { // computers that came with an installer of this app
		err = send(ctx)
		p, ok := errors.AsType[*Problem](err)
		needed = ok && p.Code == papers.CodeNeeded
	}
	if needed {
		err = s.withCode(ctx, yes, send)
	}
	if p, ok := errors.AsType[*Problem](err); ok && p.Code == papers.CodeGone {
		return &Problem{codeFallen, p.Detail}
	}
	return err
}

// Waits is a change that stands in the list and gives nobody anything yet.
type Waits struct {
	Number uint64        `json:"number"`
	By     []string      `json:"by"` // who has signed it already: usernames. The first one has proposed it
	Since  int64         `json:"since"`
	Facts  []access.Fact `json:"facts"`
	Others int           `json:"others"` // so many signatures are missing
	Who    []string      `json:"who"`    // who could give one
	Can    bool          `json:"can"`    // this person
	Mine   bool          `json:"mine"`   // this person has proposed it, and may take it back
	Part   bool          `json:"part"`   // not everything of it can be shown here. Then nobody can agree here, only refuse
	// Newcomers are the computers in it that came with an installer, with what stands only in their question: user and address.
	Newcomers []Newcomer `json:"newcomers,omitempty"`
}

func (s *Service) waits(ctx context.Context, r *rights, look *beside) []Waits {
	out := []Waits{}
	var asking []papers.WaitingDevice
	for _, w := range r.list.Waiting {
		if mine := w.By[0] == r.me.ID; r.me.Manages || mine {
			facts, err := r.list.Facts(w.Change, look.entry)
			many := slices.ContainsFunc(facts, func(f access.Fact) bool { return f.What == access.FactDevice && (f.NotCompared || f.Proven) })
			if many && r.me.Manages && asking == nil {
				_, _ = s.ask(ctx, "GET", "/v1/app/waiting", nil, &asking) // without it the names are still there
			}
			out = append(out, Waits{Number: w.Change.Number, By: r.usernames(w.By), Since: int64(w.Change.Made), Facts: append([]access.Fact{}, facts...),
				Others: r.list.Needs(w.Change) - len(w.By), Who: r.could(w), Can: r.list.WaitsFor(r.me.ID, w), Mine: mine, Part: err != nil})
			if many {
				out[len(out)-1].Newcomers = r.newcomers(w, asking)
			}
		}
	}
	return out
}

func (r *rights) usernames(ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if p, ok := r.list.Person(id); ok {
			id = p.Username
		}
		out = append(out, id)
	}
	return out
}

// AnswerChange is the yes or no of this person to a change that waits. It is a step like every other one: see Sign.
func (s *Service) AnswerChange(list, number uint64, yes bool) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	i := slices.IndexFunc(r.list.Waiting, func(w access.Waiting) bool { return w.Change.Number == number })
	if i < 0 {
		return Draft{}, problem(codeFallen, nil)
	}
	w := r.list.Waiting[i]
	if yes && len(r.me.Keys) == 0 && r.list.OnlyKeys(w.Change) {
		return Draft{}, problem(papers.CodeOnlyKey, nil)
	}
	if yes && !r.list.WaitsFor(r.me.ID, w) || !r.me.Manages && w.By[0] != r.me.ID {
		return Draft{}, problem(papers.CodeNotAllowed, nil)
	}
	if yes { // something may have changed since, so that it can't count any more. Better before the touch
		if err := r.after(w.Change); err != nil {
			return Draft{}, err
		}
	}
	look := s.beside(ctx, r.rights)
	facts, err := r.list.Facts(w.Change, look.entry)
	if yes && err != nil {
		return Draft{}, problem(codeNotShown, err)
	}
	if err := s.provenKeys(r.list, w.Change); yes && err != nil {
		return Draft{}, problem(codeKeyProof, err)
	}
	d := s.keep(r, change{ApprovalAccess: r.list.Answer(number, yes, uint64(time.Now().Unix()))}, append([]access.Fact{}, facts...))
	if yes {
		w.By = append(slices.Clone(w.By), r.me.ID)
		d.Others, d.Who, d.Warnings = r.list.Needs(w.Change)-len(w.By), r.could(w), r.warnings(w.Change, look)
	}
	return d, nil
}

// provenKeys checks the maker's proof of each new security key in a change, as the app of whoever has proposed it did. For steps
// nobody else asks for it, so with a hacked server a key without one would count as a person.
func (s *Service) provenKeys(l access.List, c text.ApprovalAccess) error {
	for _, p := range c.People {
		before, _ := l.Person(p.ID)
		for _, k := range p.Keys {
			if slices.ContainsFunc(before.Keys, func(o text.AccessKey) bool { return reflect.DeepEqual(o, k) }) {
				continue
			}
			if p.HPKE == nil {
				return errors.New("the person's own key is missing")
			}
			if proven, _, err := access.NewKey(s.policy, l.Server, p.ID, k.Registration, k.Object, p.HPKE[:]); err != nil {
				return err
			} else if !reflect.DeepEqual(proven, k) {
				return errors.New("the maker has proven another security key")
			}
		}
	}
	return nil
}

// NewRecordingsKey is due when somebody who sees no recordings has taken that right from somebody else (News.NewKey).
func (s *Service) NewRecordingsKey(list uint64) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if !r.me.Recordings || !r.me.Manages {
			return problem(papers.CodeNotAllowed, nil)
		}
		c.newKey = true
		return nil
	})
}

// SetQuiet switches off, or on again, that people are told who watches them live. The company answers for it.
func (s *Service) SetQuiet(list uint64, quiet bool) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		now := *r.list.Settings
		now.Quiet = quiet
		c.Settings = &now
		return nil
	})
}

// SetOneAdmin chooses whether one admin is enough for every change, or whatever gives something needs two people. To two people one touch
// is enough. Back needs both, and the marks of critical devices go with it.
func (s *Service) SetOneAdmin(list uint64, oneAdmin bool) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if r.list.Settings.OneAdmin != oneAdmin {
			r.list.Choose(&c.ApprovalAccess, oneAdmin)
		}
		return nil
	})
}

// KeepOneAdmin is the answer to the advice in News.Advice: it doesn't come again.
func (s *Service) KeepOneAdmin() error {
	r, err := s.rights(context.Background())
	if err != nil {
		return err
	}
	return s.memory.change(func(f *memoryFile) error {
		if k := f.Servers[r.Address]; k != nil {
			k.person(r.me.ID).Advised = true
		}
		return nil
	})
}

// SetCritical marks a device: so many others have to agree to each connection. 0: not any more.
func (s *Service) SetCritical(list uint64, id string, others int) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		d, err := s.confirmed(r, id)
		if err != nil {
			return err
		}
		c.Critical = []text.AccessCritical{{Device: d.hash, Through: d.hash, Others: uint64(max(others, 0))}}
		if d.target != nil { // whatever leads to the same device is as critical, or as little
			c.Critical[0] = d.target.Mark(c.Critical[0].Others)
			all := s.targets(r)
			only := access.List{ApprovalAccess: text.ApprovalAccess{Critical: []text.AccessCritical{{Device: d.hash, Others: 1}}}}
			for _, t := range all {
				if only.Unmarked(t, all) != nil {
					c.Critical = append(c.Critical, t.Mark(c.Critical[0].Others))
				}
			}
		}
		return nil
	})
}

// targets are the devices without a program of ours that the page has shown, with these in the place of their old entries.
func (s *Service) targets(r *rights, with ...access.Target) []access.Target {
	all := with
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.list {
		if v := r.device(d); v.OK && v.target != nil && !slices.ContainsFunc(with, func(t access.Target) bool { return t.ID == v.target.ID }) {
			all = append(all, *v.target)
		}
	}
	slices.SortFunc(all, func(a, b access.Target) int { return strings.Compare(a.Name, b.Name) })
	return all
}

// beside is what a look at the list needs from elsewhere: the devices behind its hashes. They are loaded when the
// first one is looked for, and only once.
type beside struct {
	load    func() ([]papers.Device, error)
	mainKey text.Fingerprint
	entries []papers.Bytes
	devices []papers.Device
	loaded  bool
	err     error
}

func (s *Service) beside(ctx context.Context, r *rights, entries ...papers.Bytes) *beside {
	known, _ := text.FingerprintOf(r.known.MainKey)
	return &beside{mainKey: known, entries: slices.Concat(entries, r.got.Entries), load: func() (list []papers.Device, err error) {
		_, err = s.ask(ctx, "GET", "/v1/app/devices", nil, &list)
		return list, err
	}}
}

func (b *beside) all() []papers.Device {
	if !b.loaded {
		b.loaded = true
		b.devices, b.err = b.load()
		for _, d := range b.devices {
			b.entries = append(b.entries, d.Entry)
		}
	}
	return b.devices
}

// entry finds what stands behind a hash. Whatever the server shows, only exactly that counts.
func (b *beside) entry(h text.AccessDeviceHash) (e access.Entry, ok bool) {
	for {
		for _, x := range b.entries {
			if text.Hash(sha256.Sum256(x)) == h.Entry {
				if e, err := access.EntryOf(b.mainKey, h, x); err == nil {
					return e, true
				}
			}
		}
		if b.loaded {
			return e, false
		}
		b.all()
	}
}

// targets are the devices of a list without a program of ours, as they were found. hidden are those with which nobody can
// compare another one: the server doesn't show them, or nobody knows the address behind the name yet.
func (b *beside) targets(l access.List) (all []access.Target, hidden int) {
	for _, h := range l.Devices {
		e, ok := b.entry(h)
		if !ok {
			hidden++
		}
		if e.Address == "" {
			continue
		}
		var t access.Target
		for _, x := range b.entries {
			if text.Hash(sha256.Sum256(x)) == h.Entry {
				t, _ = l.Target(x, nil)
			}
		}
		for _, d := range b.all() {
			if with, err := l.Target(d.Entry, d.Found); err == nil && with.Stands == h {
				t = with
			}
		}
		if !t.Known() {
			hidden++
		}
		all = append(all, t)
	}
	return all, hidden
}

// name of a device of the list, or its code if the server doesn't show it.
func (b *beside) name(l access.List, device text.Hash) string {
	if device == (text.Hash{}) {
		return ""
	}
	for _, h := range l.Devices {
		if e, ok := b.entry(h); h.Keys == device && ok {
			return e.Name
		}
	}
	return text.ShortCode(device)
}

func (r *rights) limited(person string, look *beside) []Limited {
	out := []Limited{}
	for _, x := range r.list.Limited {
		if x.Person == person && x.Until > uint64(time.Now().Unix()) {
			out = append(out, Limited{keysName(x.Device), look.name(r.list, x.Device), x.Kinds, int64(x.Until)})
		}
	}
	return out
}

// EndLimited ends somebody's access for a limited time early.
func (s *Service) EndLimited(list uint64, person, device string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		i := slices.IndexFunc(r.list.Limited, func(x text.AccessLimited) bool { return x.Person == person && keysName(x.Device) == device })
		if i < 0 {
			return problem(codeRequest, nil)
		}
		c.Limited = []text.AccessLimited{{Person: person, Device: r.list.Limited[i].Device, Until: r.list.Limited[i].Until}}
		return nil
	})
}
