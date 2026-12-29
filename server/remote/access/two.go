package access

import (
	"fmt"
	"reflect"
	"slices"

	"proidentity/remote/text"
)

// Nobody gives a right alone (docs/internal/first-terminal.md, stage 10). There is one question about
// each change: does it only take something away? Then one person is enough, and it counts at once.
// Everything else needs a second person, also everything that this program doesn't know how to compare.
//
// A company with one admin has chosen otherwise (text.AccessSettings.OneAdmin): there each change needs one
// signature. Only what brings a new key or phone, or lets somebody else confirm, needs a second look, which may be of the same person.

const (
	maxWaiting = 20
	maxOthers  = 3 // for one connection
)

// Needs says how many have to sign a change, the one who proposes it included. They are different people, but with one
// admin the same one may sign twice. What could make a critical device easier to open needs one more than any connection does.
func (l List) Needs(c text.ApprovalAccess) int {
	after := l.with(c)
	switch {
	case l.Settings.OneAdmin && l.newHands(after):
		return 2
	case l.Settings.OneAdmin, l.second(c):
		return 1
	case l.loosens(after):
		most := uint64(1)
		for _, d := range l.Critical {
			most = max(most, d.Others)
		}
		return int(most) + 1
	case !l.lessThan(after):
		return 2
	}
	return 1
}

// onlyKeys says whether only security keys count for a change: a critical device is marked, or could be opened more easily after it. Whoever has
// only the code from the phone doesn't count there, because only our server checks that code.
func (l List) onlyKeys(after text.ApprovalAccess) bool {
	return !subset(after.Critical, l.Critical) || len(l.Critical) > 0 && l.loosens(after)
}

// newHands says whether a security key, computer or phone comes, codes begin to count, or somebody may confirm changes who couldn't before. With one admin somebody who has got
// one touch from him, for something else than he thought, could take over the whole company with that, or open devices from then on. So it
// waits in the list, everybody hears of it, the app shows what was really signed, and only a second touch makes it count. What
// isn't named here as harmless counts as a new hand, also whatever comes later.
func (l List) newHands(after text.ApprovalAccess) bool {
	return after.Settings.Phones && !l.Settings.Phones || after.Settings.Codes && !l.Settings.Codes || slices.ContainsFunc(after.People, func(p text.AccessPerson) bool {
		before, _ := l.Person(p.ID)
		p.ID, p.Username, p.Name, p.Recordings = before.ID, before.Username, before.Name, before.Recordings
		p.Phones, before.Phones = uncompared(p.Phones), uncompared(before.Phones)
		return !lessPerson(p, before)
	})
}

// uncompared are phones without the mark whether somebody has compared their code.
func uncompared(list []text.AccessPhone) []text.AccessPhone {
	list = slices.Clone(list)
	for i := range list {
		list[i].Compared = false
	}
	return list
}

// Choose puts into a change whether one admin is enough from now on. Then there is nothing for which others have to agree, so
// the marks of critical devices go with it.
func (l List) Choose(c *text.ApprovalAccess, oneAdmin bool) {
	s := *l.Settings
	s.OneAdmin, c.Settings = oneAdmin, &s
	if !oneAdmin {
		return
	}
	for _, d := range l.Critical {
		d.Others = 0
		c.Critical = append(c.Critical, d)
	}
	for _, p := range l.People {
		if p.Alone {
			p.Alone = false
			c.People = append(c.People, p)
		}
	}
}

// second: as long as nobody else has ever been able to confirm steps, the only one adds the second one
// alone, with this one's rights and nothing else. Our server takes such a step only after somebody has
// typed the code of the new key there. Later the main key does it. Otherwise one of two could
// take the other one out and put somebody of his own there.
func (l List) second(c text.ApprovalAccess) bool {
	if l.Two || l.managers() != 1 || len(c.People) != 1 {
		return false
	}
	p, rest := c.People[0], body(c)
	rest.People, rest.Grants = nil, nil
	before, _ := l.Person(p.ID)
	return empty(rest) && p.Manages && !before.Manages && signs(p) && !p.Alone &&
		!slices.ContainsFunc(c.Grants, func(g text.AccessGrant) bool { return g.Who != PersonName(p.ID) })
}

// managers counts the people who can confirm steps.
func (l List) managers() int { return l.count(manages) }

// agree counts those among them who can agree to a connection with a critical device, and sign what is about one.
func (l List) agree() int { return l.count(agrees) }

func (l List) count(who func(text.AccessPerson) bool) (n int) {
	for _, p := range l.People {
		if who(p) {
			n++
		}
	}
	return n
}

func manages(p text.AccessPerson) bool { return p.Manages && signs(p) }
func agrees(p text.AccessPerson) bool  { return p.Manages && len(p.Keys) > 0 }

// lessThan says whether everything in after was there before. It takes away what it knows and wants the rest to
// be equal, so whatever comes later gives something until it is named here.
func (l List) lessThan(after text.ApprovalAccess) bool {
	b, s := l.ApprovalAccess, *l.Settings
	s.Checked = s.Checked || after.Settings.Checked // on only takes something away
	if after.Settings.Phones && !s.Phones || after.Settings.Quiet && !s.Quiet || after.Settings.Codes && !s.Codes ||
		!part(after.People, l.People, lessPerson) || !subset(after.Devices, l.Devices) || !subset(after.Critical, l.Critical) || !subset(after.Scanners, l.Scanners) ||
		!part(after.Roles, l.Roles, func(a, b text.AccessRole) bool {
			less := subset(a.People, b.People)
			b.People = a.People
			return less && reflect.DeepEqual(a, b)
		}) || !part(after.Grants, l.Grants, func(a, b text.AccessGrant) bool {
		less := subset(a.Kinds, b.Kinds)
		b.Kinds = a.Kinds
		return less && reflect.DeepEqual(a, b)
	}) || !part(after.Groups, l.Groups, func(a, b text.AccessGroup) bool {
		b.Unscanned = b.Unscanned && a.Unscanned
		return a == b
	}) {
		return false
	}
	// A new recordings key gives nobody anything. Only who may make it is asked (List.forViewers).
	s.Phones, s.Quiet, s.Codes, s.Recordings = after.Settings.Phones, after.Settings.Quiet, after.Settings.Codes, after.Settings.Recordings
	b.Settings, b.People, b.Roles, b.Groups, b.Grants, b.Devices, b.Critical, b.Scanners = &s, after.People, after.Roles, after.Groups, after.Grants, after.Devices, after.Critical, after.Scanners
	b.Number, b.Made = after.Number, after.Made
	b.Limited = after.Limited // that is the work of one person, but never of the one who gets it (mayConfirm)
	return reflect.DeepEqual(after, b)
}

// lessPerson says whether a is b, perhaps without some of b's keys, computers, phones and rights.
func lessPerson(a, b text.AccessPerson) bool {
	if !within(a.Keys, b.Keys) || !subset(a.Computers, b.Computers) || !subset(a.Phones, b.Phones) || a.Manages && !b.Manages || a.Recordings && !b.Recordings || a.Alone && !b.Alone {
		return false
	}
	b.Keys, b.Computers, b.Phones, b.Manages, b.Recordings, b.Alone = a.Keys, a.Computers, a.Phones, a.Manages, a.Recordings, a.Alone
	if a.HPKE == nil {
		b.HPKE = nil
	}
	return reflect.DeepEqual(a, b)
}

// loosens says whether a critical device could be opened more easily afterwards: it isn't one any more, for fewer
// others, as another entry (also if it is taken out, because it could come back without the mark), with
// files that nobody has checked, or because somebody gets the right to agree, to open it alone, or a further key for that.
func (l List) loosens(after text.ApprovalAccess) bool {
	if l.Settings.Checked && !after.Settings.Checked {
		return true
	}
	for _, d := range l.Critical {
		now := List{ApprovalAccess: after}
		i := slices.IndexFunc(after.Critical, func(o text.AccessCritical) bool { return o.Device == d.Device && o.Through == d.Through })
		if i < 0 || after.Critical[i].Others < d.Others || !slices.Equal(l.entry(d.Device), now.entry(d.Device)) {
			return true
		}
	}
	return slices.ContainsFunc(after.People, func(p text.AccessPerson) bool {
		before, _ := l.Person(p.ID)
		p.Computers = before.Computers // they don't count there
		return (p.Manages || p.Alone) && !lessPerson(p, before)
	}) || slices.ContainsFunc(after.Groups, func(g text.AccessGroup) bool {
		return g.Unscanned && !slices.Contains(l.Groups, g)
	})
}

func (l List) entry(device text.Hash) []text.AccessDeviceHash {
	return slices.DeleteFunc(slices.Clone(l.Devices), func(h text.AccessDeviceHash) bool { return h.Keys != device })
}

// part says whether everything in list is less than something that was there before.
func part[T any](list, before []T, less func(a, b T) bool) bool {
	return !slices.ContainsFunc(list, func(a T) bool { return !slices.ContainsFunc(before, func(b T) bool { return less(a, b) }) })
}

func subset[T comparable](list, before []T) bool {
	return part(list, before, func(a, b T) bool { return a == b })
}

// step is the list after a step that this person has signed, with the code from the phone or not.
func (l List) step(by string, code bool, c text.ApprovalAccess) (List, error) {
	n := l
	n.Number, n.Made, n.Waiting = c.Number, c.Made, slices.Clone(l.Waiting)
	if a := c.Answer; a != nil {
		rest := body(c)
		if rest.Answer = nil; !empty(rest) || c.Waits {
			return n, fmt.Errorf("%w: an answer with something beside it", ErrNotAllowed)
		}
		i := slices.IndexFunc(n.Waiting, func(w Waiting) bool { return w.Change.Number == a.Number })
		if i < 0 {
			return n, ErrGone
		}
		w := n.Waiting[i]
		if me, _ := l.Person(by); !me.Manages && by != w.By[0] { // whoever has proposed it may take it back
			return n, ErrNotAllowed
		}
		if n.Waiting = slices.Delete(n.Waiting, i, i+1); !a.Yes {
			return n, nil
		}
		if me, _ := l.Person(by); slices.Contains(w.By, by) && !(l.Settings.OneAdmin && me.Manages) {
			return n, fmt.Errorf("%w: this person has agreed already", ErrNotAllowed)
		}
		if err := l.mayConfirm(by, w.Change); err != nil {
			return n, err
		}
		if code && l.onlyKeys(l.with(w.Change)) {
			return n, ErrOnlyKey
		}
		if w.By, w.Code = append(slices.Clip(w.By), by), append(slices.Clip(w.Code), code); len(w.By) < l.Needs(w.Change) {
			n.Waiting = slices.Insert(n.Waiting, i, w)
			return n, nil
		}
		w.Change.Number, w.Change.Made = c.Number, c.Made
		return n.apply(w.Change, w.By)
	}
	if slices.ContainsFunc(c.Limited, func(x text.AccessLimited) bool { return tooFar(x.Until, c.Made) }) {
		return n, fmt.Errorf("%w: an access for a limited time ends after %v at the latest", ErrNotAllowed, LimitedFor)
	}
	if err := l.mayConfirm(by, c); err != nil {
		return n, err
	}
	if code && l.onlyKeys(l.with(c)) {
		return n, ErrOnlyKey
	}
	needs := l.Needs(c)
	switch {
	case c.Waits != (needs > 1):
		return n, fmt.Errorf("%w: it needs %d people", ErrNotAllowed, needs)
	case needs == 1:
		return n.apply(c, []string{by})
	}
	// Whoever proposes the same thing again means the newer one.
	n.Waiting = slices.DeleteFunc(n.Waiting, func(w Waiting) bool { return w.By[0] == by && overlap(touches(w.Change), touches(c)) })
	if len(n.Waiting) >= maxWaiting {
		return n, fmt.Errorf("access: %d changes wait already", maxWaiting)
	}
	n.Waiting = append(n.Waiting, Waiting{c, []string{by}, []bool{code}})
	return n, l.enough(c)
}

// mayConfirm says whether a person counts for a change, first or later. Whoever manages access does,
// and the owner for a further security key and for taking away own keys and phones. But nobody gives
// himself access for a limited time, or the right to open critical devices alone, unless there is one admin: he may give himself the
// first one for good, and the second one doesn't exist there (List.usable).
func (l List) mayConfirm(person string, c text.ApprovalAccess) error {
	me, _ := l.Person(person)
	if !me.Manages {
		rest := body(c)
		if rest.People = nil; !empty(rest) || len(c.People) != 1 {
			return ErrNotAllowed
		}
		same := c.People[0]
		same.Keys, same.Computers = me.Keys, me.Computers
		if me.HPKE == nil {
			same.HPKE = nil
		}
		if subset(same.Phones, me.Phones) {
			same.Phones = me.Phones
		}
		if !reflect.DeepEqual(same, me) {
			return ErrNotAllowed
		}
	}
	if !l.Settings.OneAdmin && (slices.ContainsFunc(c.Limited, func(x text.AccessLimited) bool { return x.Person == person && len(x.Kinds) > 0 }) ||
		slices.ContainsFunc(c.People, func(p text.AccessPerson) bool { return p.ID == person && p.Alone && !me.Alone })) {
		return fmt.Errorf("%w: others have to give this", ErrNotAllowed)
	}
	return nil
}

// forViewers says whether a change is about who sees recordings, or with which key. With a key of his own there,
// somebody would open recordings as that person. A lost one may go. So one of those who sign has to
// see them.
func (l List) forViewers(c text.ApprovalAccess) bool {
	return c.Settings != nil && c.Settings.Recordings != l.Settings.Recordings || slices.ContainsFunc(c.People, func(p text.AccessPerson) bool {
		before, _ := l.Person(p.ID)
		return p.Recordings && (!before.Recordings || !reflect.DeepEqual(p.HPKE, before.HPKE) || !within(p.Keys, before.Keys) || !subset(p.Computers, before.Computers) || !subset(p.Phones, before.Phones))
	})
}

// apply is the list once a change counts. by are all who have signed it.
func (l List) apply(c text.ApprovalAccess, by []string) (List, error) {
	if l.forViewers(c) && !slices.ContainsFunc(by, func(id string) bool { p, _ := l.Person(id); return p.Recordings }) {
		return l, fmt.Errorf("%w: somebody who sees recordings has to agree", ErrNotAllowed)
	}
	if c.Settings != nil && c.Settings.Recovery != l.Settings.Recovery {
		return l, fmt.Errorf("%w: only the main key changes for which recovery file recordings are locked", ErrNotAllowed)
	}
	n := l.With(c)
	n.Two = n.two(l.Two)
	other := n.Settings.OneAdmin != l.Settings.OneAdmin // what waits was signed under the other choice
	marks := !subset(n.Critical, l.Critical)            // with a new mark only signatures of security keys may loosen it, also those from before
	n.Waiting = slices.DeleteFunc(slices.Clone(l.Waiting), func(w Waiting) bool {
		return other || marks && slices.Contains(w.Code, true) || l.falls(w, c, n)
	})
	lost, own := false, false // own: whoever loses the right has signed it, and may know the new key, too
	for _, p := range l.People {
		if now, _ := n.Person(p.ID); p.Recordings && !now.Recordings {
			lost, own = true, own || slices.Contains(by, p.ID)
		}
	}
	n.OldKey = own || (l.OldKey || lost) && n.Settings.Recordings == l.Settings.Recordings
	if err := l.marks(c, n); err != nil {
		return l, err
	}
	return n, l.After(c)
}

// two is List.Two after a step. With one admin nobody has ever been the second one: if the recovery file chooses two people for somebody alone,
// the other one comes as at the beginning.
func (l List) two(before bool) bool { return !l.Settings.OneAdmin && (before || l.managers() > 1) }

// marks: a device becomes critical, or more critical, only if enough people are there who could take the
// mark away again.
func (l List) marks(c text.ApprovalAccess, n List) error {
	for _, d := range c.Critical {
		if int(d.Others) > l.Others(d.Device) && int(d.Others)+1 > n.agree() {
			return ErrTooFew
		}
	}
	return nil
}

// enough refuses a change that would wait for ever: too few people could sign it, or nobody could use
// the list afterwards.
func (l List) enough(c text.ApprovalAccess) error {
	n := l.With(c)
	could, can := 0, signs
	if l.onlyKeys(n.ApprovalAccess) {
		can = func(p text.AccessPerson) bool { return len(p.Keys) > 0 }
	}
	for _, p := range l.People {
		if can(p) && l.mayConfirm(p.ID, c) == nil {
			could++
		}
	}
	if could < l.Needs(c) && !l.Settings.OneAdmin {
		return ErrTooFew
	}
	if err := l.marks(c, n); err != nil {
		return err
	}
	return l.After(c)
}

// falls: with the change c, for the list n, a change that waits isn't any more what people have seen. Something
// that it names is another one now, or somebody who has signed it has lost a key or the right to. A new recordings
// key was locked for those who saw recordings then.
func (l List) falls(w Waiting, c text.ApprovalAccess, n List) bool {
	if s := w.Change.Settings; s != nil && s.Recordings != l.Settings.Recordings && !reflect.DeepEqual(l.viewers(), n.viewers()) {
		return true
	}
	return overlap(touches(c), append(touches(w.Change), refers(w.Change)...)) || slices.ContainsFunc(w.By, func(id string) bool {
		before, _ := l.Person(id)
		now, ok := n.Person(id)
		return !ok || before.Manages && !now.Manages || !within(before.Keys, now.Keys) || !subset(before.Computers, now.Computers)
	})
}

// viewers are those who see recordings, each with the own key.
func (l List) viewers() map[string]*text.HPKEKey {
	m := map[string]*text.HPKEKey{}
	for _, p := range l.People {
		if p.Recordings {
			m[p.ID] = p.HPKE
		}
	}
	return m
}

const settingsName = "settings"

// touches names everything that is another one after a change.
func touches(c text.ApprovalAccess) (names []string) {
	names = slices.Clone(c.Gone)
	if c.Settings != nil {
		names = append(names, settingsName)
	}
	for _, p := range c.People {
		names = append(names, PersonName(p.ID))
	}
	for _, r := range c.Roles {
		names = append(names, RoleName(r.ID))
	}
	for _, g := range c.Groups {
		names = append(names, GroupName(g.ID))
	}
	for _, g := range c.Grants {
		names = append(names, g.Who+" "+GroupName(g.Group))
	}
	for _, x := range c.Limited {
		names = append(names, PersonName(x.Person)+" "+DeviceName(x.Device))
	}
	for _, d := range c.Devices {
		names = append(names, DeviceName(d.Keys))
	}
	for _, d := range c.Critical {
		names = append(names, DeviceName(d.Device))
	}
	for _, s := range c.Scanners {
		names = append(names, DeviceName(scannerKeys(s)))
	}
	return names
}

// refers names what a change relies on without changing it.
func refers(c text.ApprovalAccess) (names []string) {
	for _, p := range c.People {
		if p.Recordings { // the recordings key was locked for this person
			names = append(names, settingsName)
		}
	}
	for _, r := range c.Roles {
		for _, id := range r.People {
			names = append(names, PersonName(id))
		}
	}
	for _, g := range c.Grants {
		names = append(names, g.Who, GroupName(g.Group))
	}
	for _, x := range c.Limited {
		names = append(names, PersonName(x.Person), DeviceName(x.Device))
	}
	return names
}

func overlap(a, b []string) bool {
	return slices.ContainsFunc(a, func(name string) bool { return slices.Contains(b, name) })
}

// body is a change without what says only where it stands.
func body(c text.ApprovalAccess) text.ApprovalAccess {
	c.MainKey, c.Server, c.Number, c.Previous, c.Made, c.Waits = text.Fingerprint{}, text.ID{}, 0, nil, 0, false
	return c
}

func empty(c text.ApprovalAccess) bool { return reflect.DeepEqual(c, text.ApprovalAccess{}) }

// ToSign is a change as it has to be signed: Waits says whether others have to agree. An error means that nobody
// would take it, so the app doesn't ask for a touch. ErrTooFew: the recovery file could do it.
func (l List) ToSign(c text.ApprovalAccess) (text.ApprovalAccess, error) {
	b, err := text.Bytes(c)
	if err == nil {
		c, err = text.Read[text.ApprovalAccess](b)
	}
	if err != nil {
		return c, err
	}
	if c.Answer != nil {
		return c, nil
	}
	if c.Waits = l.Needs(c) > 1; c.Waits {
		return c, l.enough(c)
	}
	return c, l.After(c)
}

// Answer is the step with which somebody says yes or no to a change that waits.
func (l List) Answer(number uint64, yes bool, made uint64) text.ApprovalAccess {
	c := l.Change(made)
	c.Answer = &text.AccessAnswer{Number: number, Yes: yes}
	return c
}

// WaitsFor says whether a change waits for this person. With one admin that may be the one who has proposed it (List.newHands).
func (l List) WaitsFor(person string, w Waiting) bool {
	p, _ := l.Person(person)
	can := manages
	if l.onlyKeys(l.with(w.Change)) {
		can = agrees
	}
	return can(p) && (l.Settings.OneAdmin || !slices.Contains(w.By, person)) && l.mayConfirm(person, w.Change) == nil
}

// Warning is something that the app says before the touch. The change is allowed, but the company could
// lock itself out with it.
type Warning struct {
	What   string    `json:"what"`
	Device text.Hash `json:"-"`      // with WarnFew: the critical device
	Others int       `json:"others"` // so many have to agree there
	Left   int       `json:"left"`   // people who may confirm afterwards
}

const (
	WarnOne = "one-left" // afterwards only one person may confirm. To add another one, the recovery file is needed
	WarnFew = "few-left" // so few that the mark of a critical device goes only with the recovery file, and that nobody opens it while one is away
	// WarnViewer: afterwards nobody may confirm and sees recordings. Without one, only the recovery file lets somebody see them.
	WarnViewer = "no-viewer-left"
)

func (l List) Warnings(c text.ApprovalAccess) (list []Warning) {
	n := l.With(c)
	viewer := func(p text.AccessPerson) bool { return manages(p) && p.Recordings }
	if slices.ContainsFunc(l.People, viewer) && !slices.ContainsFunc(n.People, viewer) {
		list = append(list, Warning{What: WarnViewer})
	}
	if left := n.managers(); left < l.managers() && left == 1 && !n.Settings.OneAdmin {
		list = append(list, Warning{What: WarnOne, Left: left})
	}
	left := n.agree()
	if left >= l.agree() {
		return list
	}
	for _, d := range n.Critical {
		if left < int(d.Others)+1 {
			list = append(list, Warning{WarnFew, d.Device, int(d.Others), left})
		}
	}
	return list
}

// OnlyKeys says whether whoever has only the code from the phone can't sign this change: it is about a critical device.
func (l List) OnlyKeys(c text.ApprovalAccess) bool {
	if a := c.Answer; a != nil {
		i := slices.IndexFunc(l.Waiting, func(w Waiting) bool { return w.Change.Number == a.Number })
		return i >= 0 && a.Yes && l.onlyKeys(l.with(l.Waiting[i].Change))
	}
	return l.onlyKeys(l.with(c))
}

// Signs says whether somebody has a security key or a computer, and not only a phone that approves.
func Signs(p text.AccessPerson) bool { return signs(p) }
