package access

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Critical devices, and access for a limited time.

var (
	// ErrOthers: everything is right, but not enough others have agreed yet.
	ErrOthers = errors.New("access: others have to agree to this connection first")
	// ErrCritical: a critical device refuses this however many agree.
	ErrCritical = errors.New("access: this isn't possible with a critical device")
	// ErrKeyGone: the key that has approved an open session doesn't count any more.
	ErrKeyGone = errors.New("access: the security key or phone that has approved this doesn't count any more")
)

// LimitedFor is how far away the end of an access for a limited time may be at most.
const LimitedFor = 7 * 24 * time.Hour

var (
	// criticalKinds are what a critical device can be used for. Whatever isn't here is refused there.
	criticalKinds = []string{text.SessionTerminal, text.SessionScreen, text.SessionScreenView, text.SessionWeb}
	// limitedKinds are what somebody can get for a limited time. RightDirect and watching aren't among them.
	limitedKinds = []string{text.SessionTerminal, text.SessionScreen, text.SessionScreenView, text.SessionWeb, text.SessionDesktop, text.SessionVNC,
		text.AbilityCopyTo, text.AbilityCopyFrom}
)

// OnCritical says whether a critical device can be used for this kind of session at all.
func OnCritical(kind string) bool { return slices.Contains(criticalKinds, kind) }

// Place is a device as rights see it.
type Place struct {
	Keys  text.Hash // as in the list (AccessDeviceHash)
	Group text.ID
}

func PlaceOf(d text.AccessDevice) (Place, error) {
	keys, err := text.Sum(d.KeyAgent)
	return Place{keys, d.Group}, err
}

func (t Target) Place() Place { return Place{t.Stands.Keys, t.Group} }

// wall is replaced in tests, which can't wait for days.
var wall = time.Now

// clock is the time by which an access ends. It is never earlier than the newest step, so a device whose
// clock has stopped doesn't go on with it for ever.
func (l List) clock() uint64 { return max(uint64(wall().Unix()), l.Made) }

// tooFar says whether an access ends later than LimitedFor after this time. The hour is for clocks that differ.
func tooFar(until, from uint64) bool {
	return until > from && until-from > uint64((LimitedFor+time.Hour)/time.Second)
}

// MayOn says whether a person has this right on one device, for good (until is 0) or for a limited time.
// An access counts only while its end is at most LimitedFor away by the clock of whoever asks. The time in a step is only the
// word of one person: it can end an access earlier, and never prolong it.
func (l List) MayOn(person string, at Place, kind string) (until uint64, ok bool) {
	if _, scans := l.scanner(at.Keys); scans { // it does nothing else, whatever its group allows
		return 0, false
	}
	if l.May(person, at.Group, kind) {
		return 0, true
	}
	for _, x := range l.Limited {
		if x.Person == person && x.Device == at.Keys && gives(x.Kinds, kind) && l.clock() < x.Until && !tooFar(x.Until, uint64(wall().Unix())) {
			until = max(until, x.Until)
		}
	}
	return until, until > 0
}

// Abilities are what a session of this kind can do beside it, for this person on this device. App and
// server ask for exactly these. A critical device has none, unless its files are checked, or its group allows some that aren't. through
// is as in papers.CheckAbilities.
func (l List) Abilities(person string, at Place, kind string, through bool) (list []string) {
	if l.noFiles(at) {
		return nil
	}
	for _, a := range []string{text.AbilityCopyTo, text.AbilityCopyFrom} {
		if _, ok := l.MayOn(person, at, a); ok && papers.CheckAbilities(kind, through, []string{a}) == nil {
			list = append(list, a)
		}
	}
	return list
}

func (l List) unscanned(group text.ID) bool {
	return slices.ContainsFunc(l.Groups, func(g text.AccessGroup) bool { return g.ID == group && g.Unscanned })
}

// Others says how many others have to agree before somebody connects to a device. 0: it isn't critical.
func (l List) Others(device text.Hash) int {
	if i := slices.IndexFunc(l.Critical, func(d text.AccessCritical) bool { return d.Device == device }); i >= 0 {
		return int(l.Critical[i].Others)
	}
	return 0
}

// critical says whether a session of this kind needs a line that says why, and the yes of so many others.
// Whoever watches a session that runs opens nothing, so that needs neither.
func (l List) critical(person text.AccessPerson, at Place, kind string) (critical bool, others int) {
	if others = l.Others(at.Keys); others == 0 || kind == text.SessionWatch {
		return false, 0
	}
	if person.Alone {
		return true, 0
	}
	return true, others
}

// possible says whether a critical device can be used like that, however many agree.
func (l List) possible(at Place, kind string, abilities []string) error {
	if !OnCritical(kind) || len(abilities) > 0 && l.noFiles(at) {
		return fmt.Errorf("%w: %q with %q", ErrCritical, kind, abilities)
	}
	return nil
}

// By is who has approved something, as the list names them, and the ID of the key or phone.
type By struct {
	text.AccessPerson
	Key text.Hash
	// Until is the end of the person's access, if it is one for a limited time.
	Until uint64
	// Critical: the device is a critical one. Agreed are the others who have said yes. Nobody: this
	// person opens it alone, and everybody who manages access hears of it.
	Critical bool
	Agreed   []text.AccessPerson
}

// connects checks everything about a connection but the ticket and the others: device, person, right,
// time, and that the person has approved exactly v. missing is how many others have to agree.
func (l List) connects(policy attest.Policy, device text.AccessDevice, target *Target, v text.ApprovalConnection, a papers.Approval) (p By, missing int, err error) {
	at, err := PlaceOf(device)
	if err != nil {
		return p, 0, err
	}
	keys := at.Keys
	if target != nil {
		at = target.Place()
	}
	var ok bool
	p.AccessPerson, ok = l.Person(v.Person)
	switch {
	case v.Kind == text.SessionScan || l.scans(keys): // see Door.OpenScan
		return p, 0, ErrNoRight
	case v.MainKey != l.MainKey || v.Agent != keys || v.Device != device.Name:
		return p, 0, ErrDevice
	case v.Access > l.Number:
		return p, 0, ErrOldList
	case !ok || p.Username != v.Username:
		return p, 0, ErrPerson
	case !target.approved(l, keys, v):
		return p, 0, ErrTarget
	}
	for i, right := range append([]string{v.Kind}, v.Abilities...) {
		until, ok := l.MayOn(p.ID, at, right)
		if !ok {
			return p, 0, ErrNoRight
		}
		if i == 0 || until > 0 && (p.Until == 0 || until < p.Until) {
			p.Until = until
		}
	}
	if err := papers.CheckAbilities(v.Kind, target != nil, v.Abilities); err != nil {
		return p, 0, err
	}
	if err := times(v.Asked, v.Until); err != nil {
		return p, 0, err
	}
	p.Critical, missing = l.critical(p.AccessPerson, at, v.Kind)
	switch {
	case a.Computer != nil && l.Others(at.Keys) > 0: // also to watch it
		return p, 0, ErrOnlyKey
	case p.Critical != (v.Why != nil):
		return p, 0, fmt.Errorf("%w: the line that says why is missing, or stands where nobody has asked for it", ErrCritical)
	case p.Critical: // on a phone there is no such line, so none can approve this (approval.ForPhone)
		if err := errors.Join(l.possible(at, v.Kind, v.Abilities), text.CheckWhy(*v.Why)); err != nil {
			return p, 0, err
		}
	}
	p.Key, err = l.Approved(policy, p.AccessPerson, v, a)
	return p, missing, err
}

// maxAgreed is how many answers of others anybody looks at.
const maxAgreed = 10

// agreed adds the others who have said yes to exactly v. It counts people, not keys.
func (l List) agreed(policy attest.Policy, p *By, v text.ApprovalConnection, others []papers.Approval) {
	for _, a := range others[:min(len(others), maxAgreed)] {
		who, err := l.Agreed(policy, v, a)
		if err == nil && !slices.ContainsFunc(p.Agreed, func(o text.AccessPerson) bool { return o.ID == who.ID }) {
			p.Agreed = append(p.Agreed, who)
		}
	}
}

// Agreed says who has said yes to the connection of somebody else: a person who may confirm steps, with a
// security key.
func (l List) Agreed(policy attest.Policy, v text.ApprovalConnection, a papers.Approval) (who text.AccessPerson, err error) {
	if a.Phone != nil {
		return who, ErrPhones
	}
	if a.Computer != nil {
		return who, ErrOnlyKey
	}
	err = approval.ErrUnknownKey
	for _, p := range l.People {
		if !p.Manages || p.ID == v.Person {
			continue
		}
		if _, e := l.Approved(policy, p, v, a); e == nil {
			return p, nil
		} else if !errors.Is(e, approval.ErrUnknownKey) {
			err = e
		}
	}
	return who, err
}

// ToAgree is what the app checks before it asks its person (me) for a yes to the connection v of somebody
// else: device and target are those that this app has checked itself, and a is the approval of whoever wants to
// connect. So nobody is asked for something that the person hasn't touched a key for. The app shows only what
// stands in v.
func (l List) ToAgree(policy attest.Policy, me string, device text.AccessDevice, target *Target, v text.ApprovalConnection, a papers.Approval) (By, error) {
	p, missing, err := l.connects(policy, device, target, v, a)
	if err != nil {
		return p, err
	}
	if who, _ := l.Person(me); missing == 0 || !who.Manages || me == p.ID {
		return p, fmt.Errorf("%w: nobody waits for this person's yes", ErrNotAllowed)
	}
	return p, nil
}

// Still says whether an open session may go on with this list: what couldn't be opened like that any more, ends. Device
// and Control ask it after each new step. beside are its abilities, and RightDirect if nobody at the device was asked.
func (l List) Still(p By, at Place, kind string, beside ...string) error {
	for _, right := range append([]string{kind}, beside...) {
		if _, ok := l.MayOn(p.ID, at, right); !ok {
			return ErrNoRight
		}
	}
	if !l.Counts(p.ID, p.Key) {
		return ErrKeyGone
	}
	me, _ := l.Person(p.ID)
	if l.Others(at.Keys) > 0 && hasComputer(me, p.Key) {
		return ErrOnlyKey
	}
	critical, others := l.critical(me, at, kind)
	if !critical {
		return nil
	}
	if err := l.possible(at, kind, slices.DeleteFunc(slices.Clone(beside), func(b string) bool { return b == text.RightDirect })); err != nil {
		return err
	}
	for _, o := range p.Agreed { // whoever has lost a key or the right since doesn't count, as with a change that waits
		if now, _ := l.Person(o.ID); now.Manages && within(o.Keys, now.Keys) {
			others--
		}
	}
	if !p.Critical || others > 0 { // it has become one, or a stricter one
		return ErrOthers
	}
	return nil
}
