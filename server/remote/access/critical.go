package access

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Critical devices, and access for a limited time.

var (
	// ErrOthers: everything is right, but not enough others have agreed yet, for a critical device or by a rule.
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
	// sessionKinds are what somebody can open or see. Files, and that nobody is asked at the PC, come only with one of them.
	sessionKinds = []string{text.SessionTerminal, text.SessionScreen, text.SessionScreenView, text.SessionWeb, text.SessionDesktop, text.SessionVNC, text.SessionWatch}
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

// MayOn says whether a person has this right on one device, for good (until is 0) or for a limited time. By a rule it may need
// somebody else's yes to each connection (Asks): then it is a right, too, but nothing opens with it alone.
func (l List) MayOn(person string, at Place, kind string) (until uint64, ok bool) {
	r := l.right(person, at, kind)
	return r.until, r.ok
}

// limited is the end of a person's access for a limited time to one device, 0 if there is none.
// An access counts only while its end is at most LimitedFor away by the clock of whoever asks. The time in a step is only the
// word of one person: it can end an access earlier, and never prolong it.
func (l List) limited(person string, device text.Hash, kinds ...string) (until uint64) {
	for _, x := range l.Limited {
		if x.Person == person && x.Device == device && gives(x.Kinds, kinds...) && l.clock() < x.Until && !tooFar(x.Until, uint64(wall().Unix())) {
			until = max(until, x.Until)
		}
	}
	return until
}

// Sees says whether a person has a right on one device with which something can be done there, or could be once somebody has looked there.
// Whoever has none hears nothing of this device, not even that it is there. system is as the device names it, t is set for one without a program of ours.
func (l List) Sees(person string, at Place, system string, t *Target) bool {
	return l.anyOn(person, at, func(kind string) bool {
		switch {
		case t != nil && t.Found != nil:
			return t.Has(kind)
		case t != nil: // nobody has looked there since somebody has added or changed it: then what that person has typed
			return kind == text.SessionWatch || kind == text.SessionWeb && len(t.Web) > 0 || kind == text.SessionTerminal && t.SSH > 0 ||
				kind == text.SessionDesktop && t.RDP > 0 || kind == text.SessionVNC && t.VNC > 0
		case kind == text.SessionWatch:
			return true
		case kind == text.SessionWeb, kind == text.SessionVNC: // only without a program of ours
			return false
		}
		return strings.HasPrefix(system, "windows-") != (kind == text.SessionTerminal)
	})
}

// Anywhere says whether a person has any right at all: on a group, also on one without devices, or on one device by a rule or for a limited time.
func (l List) Anywhere(person string) bool {
	return slices.ContainsFunc(sessionKinds, func(kind string) bool { return l.Somewhere(person, kind) })
}

func (l List) anyOn(person string, at Place, can func(kind string) bool) bool {
	return slices.ContainsFunc(sessionKinds, func(kind string) bool { _, ok := l.MayOn(person, at, kind); return ok && can(kind) })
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
	// Critical: the device is a critical one. If this person has the right Alone, everybody who manages access hears of it.
	Critical bool
	Agreed   []Yes // the others who have said yes, for a critical device or by a rule
}

// connects checks everything about a connection but the ticket and the others: device, person, right,
// time, and that the person has approved exactly v. Whose yes it needs besides, Asks says for the place at.
func (l List) connects(policy attest.Policy, device text.AccessDevice, target *Target, v text.ApprovalConnection, a papers.Approval) (p By, at Place, err error) {
	if at, err = PlaceOf(device); err != nil {
		return p, at, err
	}
	keys := at.Keys
	if target != nil {
		at = target.Place()
	}
	switch {
	case v.Kind == text.SessionScan || l.scans(keys): // see Door.OpenScan
		return p, at, ErrNoRight
	case v.MainKey != l.MainKey || v.Agent != keys || v.Device != device.Name:
		return p, at, ErrDevice
	case v.Access > l.Number:
		return p, at, ErrOldList
	}
	if p.AccessPerson, err = l.whose(v); err != nil {
		return p, at, err
	}
	if !target.approved(l, keys, v) {
		return p, at, ErrTarget
	}
	for i, right := range append([]string{v.Kind}, v.Abilities...) {
		until, ok := l.MayOn(p.ID, at, right)
		if !ok {
			return p, at, ErrNoRight
		}
		if i == 0 || until > 0 && (p.Until == 0 || until < p.Until) {
			p.Until = until
		}
	}
	p.Critical, _ = l.critical(p.AccessPerson, at, v.Kind)
	why := p.Critical || len(l.Asks(p.ID, at, v.Kind, v.Abilities...).Rules) > 0
	switch {
	case a.Computer != nil && l.Others(at.Keys) > 0: // also to watch it
		return p, at, ErrOnlyKey
	case why != (v.Why != nil) && l.Others(at.Keys) > 0:
		return p, at, fmt.Errorf("%w: %w", ErrCritical, ErrWhy)
	case why != (v.Why != nil):
		return p, at, ErrWhy
	case p.Critical: // no phone shows this (OnPhone)
		if err := l.possible(at, v.Kind, v.Abilities); err != nil {
			return p, at, err
		}
	}
	p.Key, err = l.touched(policy, p.AccessPerson, target != nil, v, a)
	return p, at, err
}

func (l List) whose(v text.ApprovalConnection) (text.AccessPerson, error) {
	p, ok := l.Person(v.Person)
	if !ok || p.Username != v.Username {
		return p, ErrPerson
	}
	return p, nil
}

// touched checks what hangs on no device: that v is one that somebody could approve, and that this person has done so.
func (l List) touched(policy attest.Policy, p text.AccessPerson, through bool, v text.ApprovalConnection, a papers.Approval) (key text.Hash, err error) {
	if err := papers.CheckAbilities(v.Kind, through, v.Abilities); err != nil {
		return key, err
	}
	if err := times(v.Asked, v.Until); err != nil {
		return key, err
	}
	if v.Why != nil {
		if err := text.CheckWhy(*v.Why); err != nil {
			return key, err
		}
	}
	return l.Approved(policy, p, v, a)
}

// maxAgreed is how many answers of others anybody looks at.
const maxAgreed = 10

// agreed adds the others who have said yes to exactly v. It counts people, not keys.
func (l List) agreed(policy attest.Policy, p *By, at Place, v text.ApprovalConnection, others []papers.Approval) {
	for _, a := range others[:min(len(others), maxAgreed)] {
		who, err := l.Agreed(policy, at, v, a)
		if err == nil && !slices.ContainsFunc(p.Agreed, func(o Yes) bool { return o.ID == who.ID }) {
			p.Agreed = append(p.Agreed, who)
		}
	}
}

// Agreed says who has said yes to the connection of somebody else: one of those whose yes it needs. With a critical device only a
// security key counts, otherwise whatever approves a connection of one's own.
func (l List) Agreed(policy attest.Policy, at Place, v text.ApprovalConnection, a papers.Approval) (who Yes, err error) {
	if l.Others(at.Keys) > 0 && a.Phone != nil {
		return who, ErrPhones
	}
	if l.Others(at.Keys) > 0 && a.Computer != nil {
		return who, ErrOnlyKey
	}
	err = approval.ErrUnknownKey
	for _, p := range l.People {
		if !l.MayAgree(p.ID, at, v) {
			continue
		}
		if key, e := l.Approved(policy, p, v, a); e == nil {
			return Yes{p, key}, nil
		} else if !errors.Is(e, approval.ErrUnknownKey) {
			err = e
		}
	}
	return who, err
}

// ToAgree is what the app checks before it asks its person (me) for a yes to the connection v of somebody
// else: device and target are those that this app has checked itself, and a is the approval of whoever wants to
// connect. So nobody is asked for something that the person hasn't touched a key for. The app shows only what
// stands in v. device is nil if this person doesn't see the machine and is only asked by a rule. Then nobody here can compare its name, but
// whoever connects has signed it, and the machine opens only if it is its own.
func (l List) ToAgree(policy attest.Policy, me string, device *text.AccessDevice, target *Target, v text.ApprovalConnection, a papers.Approval) (p By, err error) {
	var at Place
	if device != nil {
		p, at, err = l.connects(policy, *device, target, v, a)
	} else if known, ok := l.PlaceIn(v); !ok || v.MainKey != l.MainKey {
		err = ErrDevice
	} else if v.Access > l.Number {
		err = ErrOldList
	} else if p.AccessPerson, err = l.whose(v); err == nil {
		at = known
		p.Key, err = l.touched(policy, p.AccessPerson, v.Target != nil, v, a)
	}
	if err == nil && !l.MayAgree(me, at, v) {
		err = fmt.Errorf("%w: nobody waits for this person's yes", ErrNotAllowed)
	}
	return p, err
}

// Still says whether an open session may go on with this list: what couldn't be opened like that any more, ends, also because of whoever has
// said yes to it. Device and Control ask it after each new step. beside are its abilities, and RightDirect if nobody at the device was asked.
func (l List) Still(p By, at Place, kind string, beside ...string) error {
	if i := slices.Index(beside, text.RightDirect); i >= 0 {
		if beside = slices.Delete(slices.Clone(beside), i, i+1); !l.Direct(p, at, kind) {
			return ErrNoRight
		}
	}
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
	critical, _ := l.critical(me, at, kind)
	if critical {
		if err := l.possible(at, kind, beside); err != nil {
			return err
		}
	}
	if critical && !p.Critical || l.Lacks(l.Asks(p.ID, at, kind, beside...), p.Agreed) > 0 { // it has become critical, or somebody's yes is missing now
		return ErrOthers
	}
	return nil
}
