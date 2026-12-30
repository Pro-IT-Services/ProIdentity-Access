package access

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"proidentity/remote/approval"
	"proidentity/remote/text"
)

// Rules: rights on one machine alone, some of them only with somebody else's yes to each connection (first-terminal.md, "Rules on one machine").
//
// How they lie in the list is for the programs from before them. A rule is an ordinary AccessGrant with one word, for a group that holds nothing
// else, and in which no machine ever is. Those programs read such a step like every other one, want as many signatures for it, and give nobody
// anything by it. So nothing about who has to sign what (two.go) knows of rules, and nothing there may ever ask for them: whoever judges a step
// otherwise than the programs from before would lose them for good.

// Rule is one of them.
type Rule struct {
	ID     text.ID   // of the group that holds it
	Who    string    // as in AccessGrant
	Device text.Hash // as Keys in AccessDeviceHash
	text.AccessRule
}

var (
	// ErrWhy: with somebody else's yes, and only then, there is a line that says why.
	ErrWhy = errors.New("access: the line that says why is missing, or stands where nobody has asked for it")
	// ErrNobody: a rule asks for somebody's yes, and nobody is left who could give it.
	ErrNobody = errors.New("access: nobody is left who could say yes to this")
	// ErrRule: nobody could use this rule.
	ErrRule = errors.New("access: a rule needs somebody, a machine, at least one right, and with approval at least one who gives it")
)

const (
	ruleMark = "rule" // so begins the ID of a group that holds one
	ruleWord = "rule:"
	maxYes   = 20
)

// HoldsRule says whether a group is none of machines, but holds a rule. Nobody ever sees it as a group.
func HoldsRule(group text.ID) bool { return bytes.HasPrefix(group[:], []byte(ruleMark)) }

// holderName is what programs from before show in its place.
func holderName(id text.ID) string {
	return fmt.Sprintf("One machine only, needs version 0.8.1: %x", id[len(ruleMark):])
}

// MachineGroups are the groups in which machines lie.
func (l List) MachineGroups() []text.AccessGroup {
	return slices.DeleteFunc(slices.Clone(l.Groups), func(g text.AccessGroup) bool { return HoldsRule(g.ID) })
}

func wordFor(device text.Hash) string { return fmt.Sprintf("%s%x:", ruleWord, device) }

func (r Rule) word() (string, error) {
	b, err := text.Bytes(r.AccessRule)
	return wordFor(r.Device) + base64.RawURLEncoding.EncodeToString(b), err
}

func (r Rule) check() error {
	named := func(who string) bool {
		return strings.HasPrefix(who, PersonName("")) || strings.HasPrefix(who, RoleName(""))
	}
	twice := func(list []string) bool { return len(slices.Compact(slices.Sorted(slices.Values(list)))) != len(list) }
	noScreen := !gives(r.Kinds, text.SessionScreenView) // then "without asking" says nothing: see right
	if !named(r.Who) || r.Device == (text.Hash{}) || len(r.Kinds) == 0 || !subset(r.Kinds, known) || twice(r.Kinds) || twice(r.Yes) || noScreen && slices.Contains(r.Kinds, text.RightDirect) ||
		r.Ask != (len(r.Yes) > 0) || len(r.Yes) > maxYes || slices.ContainsFunc(r.Yes, func(who string) bool { return !named(who) }) {
		return ErrRule
	}
	return nil
}

// ruleOf reads the rule in a grant. There is only one form of it. Whatever else stands there gives nobody anything.
func ruleOf(g text.AccessGrant) (r Rule, ok bool) {
	if !HoldsRule(g.Group) || len(g.Kinds) != 1 {
		return r, false
	}
	device, body, _ := strings.Cut(strings.TrimPrefix(g.Kinds[0], ruleWord), ":")
	keys, e1 := hex.DecodeString(device)
	b, e2 := base64.RawURLEncoding.DecodeString(body)
	if e1 != nil || e2 != nil || len(keys) != len(r.Device) {
		return r, false
	}
	x, err := text.Read[text.AccessRule](b)
	if err != nil {
		return r, false
	}
	r = Rule{g.Group, g.Who, text.Hash(keys), x}
	word, err := r.word()
	return r, err == nil && word == g.Kinds[0] && r.check() == nil
}

// Rules are all that count: their machine stands in the list.
func (l List) Rules() []Rule {
	return l.rules(func(text.AccessGrant) bool { return true })
}

// rules are those of them in these grants. A server with many of them asks for each call, so it reads only what it has to.
func (l List) rules(fits func(text.AccessGrant) bool) (list []Rule) {
	for _, g := range l.Grants {
		if !HoldsRule(g.Group) || !fits(g) {
			continue
		}
		if r, ok := ruleOf(g); ok && len(l.entry(r.Device)) > 0 {
			list = append(list, r)
		}
	}
	return list
}

// SetRule puts a new rule into a change. To change one, DropRules takes the old one out in the same step.
func (l List) SetRule(c *text.ApprovalAccess, r Rule) error {
	rand.Read(r.ID[:])
	copy(r.ID[:], ruleMark)
	if err := r.check(); err != nil {
		return err
	}
	word, err := r.word()
	c.Groups = append(c.Groups, text.AccessGroup{ID: r.ID, Name: holderName(r.ID)})
	c.Grants = append(c.Grants, text.AccessGrant{Who: r.Who, Group: r.ID, Kinds: []string{word}})
	return err
}

// DropRules takes out those that fit, also with a change that takes out somebody or something in them.
func (l List) DropRules(c *text.ApprovalAccess, fits func(Rule) bool) {
	for _, g := range l.Grants {
		if r, ok := ruleOf(g); ok && fits(r) {
			c.Gone = append(c.Gone, GroupName(r.ID))
		}
	}
}

// is says whether a person is meant by a name as in AccessGrant.Who.
func (l List) is(person, who string) bool {
	return who == PersonName(person) || slices.ContainsFunc(l.Roles, func(r text.AccessRole) bool {
		return who == RoleName(r.ID) && slices.Contains(r.People, person)
	})
}

// rulesOn are those that say something about this person on this machine.
func (l List) rulesOn(person string, device text.Hash) []Rule {
	word := wordFor(device)
	return l.rules(func(g text.AccessGrant) bool {
		return len(g.Kinds) == 1 && strings.HasPrefix(g.Kinds[0], word) && l.is(person, g.Who)
	})
}

// right is how a person gets a right on one machine. This is the only place that decides about it. Rights add up: whatever gives one without
// somebody else's yes wins, be it a right for the group, a rule or an access for a limited time. Of several kinds one and the same of these has to
// give all: text.RightDirect belongs to the screen beside which it stands.
type right struct {
	ok    bool
	until uint64   // the end of an access for a limited time, if nothing else gives it
	rule  bool     // only a rule gives it, so programs from before 0.8.1 don't
	yes   []string // names as in AccessRule.Yes: each connection needs the yes of one of them. None: it needs none
}

func (l List) right(person string, at Place, kinds ...string) (r right) {
	if _, scans := l.scanner(at.Keys); scans { // it does nothing else, whatever its group allows
		return r
	}
	if l.May(person, at.Group, kinds...) {
		return right{ok: true}
	}
	if _, listed := l.Person(person); !listed {
		return r
	}
	for _, x := range l.rulesOn(person, at.Keys) {
		if gives(x.Kinds, kinds...) {
			if !x.Ask {
				return right{ok: true, rule: true}
			}
			r = right{ok: true, rule: true, yes: append(r.yes, x.Yes...)}
		}
	}
	if until := l.limited(person, at.Keys, kinds...); until > 0 { // never with text.RightDirect, see limitedKinds
		return right{ok: true, until: until}
	}
	return r
}

// MayAlone is MayOn for what needs nobody else's yes by a rule. Several kinds: one and the same has to give all of them.
func (l List) MayAlone(person string, at Place, kinds ...string) (until uint64, ok bool) {
	r := l.right(person, at, kinds...)
	return r.until, r.ok && len(r.yes) == 0
}

// ByRule says whether one of these rights comes only from a rule. A machine whose program is older than 0.8.1 doesn't give it yet.
func (l List) ByRule(person string, at Place, kinds ...string) bool {
	return slices.ContainsFunc(kinds, func(kind string) bool { return l.right(person, at, kind).rule })
}

// Somewhere says whether a person has this right on any machine.
func (l List) Somewhere(person, kind string) bool {
	return slices.ContainsFunc(l.Groups, func(g text.AccessGroup) bool { return l.May(person, g.ID, kind) }) ||
		slices.ContainsFunc(l.rules(func(g text.AccessGrant) bool { return l.is(person, g.Who) }), func(r Rule) bool { return l.right(person, Place{Keys: r.Device}, kind).ok }) ||
		slices.ContainsFunc(l.Limited, func(x text.AccessLimited) bool { return x.Person == person && l.limited(person, x.Device, kind) > 0 })
}

// Agrees says whether some rule asks for this person's yes.
func (l List) Agrees(person string) bool {
	return slices.ContainsFunc(l.Rules(), func(r Rule) bool {
		return slices.ContainsFunc(r.Yes, func(who string) bool { return l.is(person, who) })
	})
}

// Asks is whose yes a connection needs, beside that of the person who connects.
type Asks struct {
	Critical int // the machine is a critical one: so many of those who may confirm changes
	// Rules: and one out of each of these, by their user IDs. An empty one: nobody is left who could say it.
	Rules [][]string
}

func (a Asks) None() bool { return a.Critical == 0 && len(a.Rules) == 0 }

func (a Asks) Nobody() bool {
	return slices.ContainsFunc(a.Rules, func(who []string) bool { return len(who) == 0 })
}

// Asks says it for a session of this kind with these abilities.
func (l List) Asks(person string, at Place, kind string, abilities ...string) (a Asks) {
	me, _ := l.Person(person)
	_, a.Critical = l.critical(me, at, kind)
	for _, right := range append([]string{kind}, abilities...) {
		yes := l.right(person, at, right).yes
		if len(yes) == 0 {
			continue
		}
		if who := l.CanAgree(person, at.Keys, yes); !slices.ContainsFunc(a.Rules, func(o []string) bool { return slices.Equal(o, who) }) {
			a.Rules = append(a.Rules, who)
		}
	}
	return a
}

// CanAgree are those of these names who can say yes to a connection of this person now: with something that counts there, and never the person
// himself. Two accounts with the same full name are taken for one person: see sameName.
func (l List) CanAgree(person string, device text.Hash, yes []string) (ids []string) {
	me, _ := l.Person(person)
	for _, p := range l.People {
		counts := len(p.Keys) > 0 || l.Others(device) == 0 && (signs(p) || l.Settings.Phones && len(p.Phones) > 0)
		same := p.ID == person || p.Name != nil && me.Name != nil && sameName(*p.Name, *me.Name)
		if counts && !same && slices.ContainsFunc(yes, func(who string) bool { return l.is(p.ID, who) }) {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// sameName compares two full names without accents and capitals, and in any order: "Novák Peter" is "Peter Novak". It only helps against mistakes:
// a second account can have another name.
func sameName(a, b string) bool {
	words := func(name string) []string {
		plain := strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Mn, r) {
				return -1
			}
			return r
		}, norm.NFKD.String(cases.Fold().String(norm.NFKD.String(name))))
		return slices.Sorted(strings.FieldsSeq(strings.NewReplacer("ł", "l", "đ", "d", "ø", "o").Replace(plain)))
	}
	return strings.EqualFold(a, b) || slices.Equal(words(a), words(b))
}

// Yes is somebody who has said it, and the ID of the key, phone or computer with which.
type Yes struct {
	text.AccessPerson
	Key text.Hash
}

// Lacks is how many have still to say yes. Whoever has lost a key or the right to it since doesn't count any more.
func (l List) Lacks(a Asks, agreed []Yes) int {
	critical, rules := a.Critical, 0
	for _, y := range agreed {
		if now, _ := l.Person(y.ID); now.Manages && within(y.Keys, now.Keys) {
			critical--
		}
	}
	for _, who := range a.Rules {
		if !slices.ContainsFunc(agreed, func(y Yes) bool { return slices.Contains(who, y.ID) && l.Counts(y.ID, y.Key) }) {
			rules++
		}
	}
	return max(critical, rules, 0) // one person can be both
}

// MayAgree says whether this person's yes counts for the connection v of somebody else, with a machine at this place.
func (l List) MayAgree(me string, at Place, v text.ApprovalConnection) bool {
	a := l.Asks(v.Person, at, v.Kind, v.Abilities...)
	p, _ := l.Person(me)
	return me != v.Person && (a.Critical > 0 && p.Manages || slices.ContainsFunc(a.Rules, func(who []string) bool { return slices.Contains(who, me) }))
}

// WithoutMore are those of these abilities that need nobody's yes beside the one that the session needs anyway. The app asks for the others only
// if the person wants them.
func (l List) WithoutMore(person string, at Place, kind string, abilities []string) []string {
	needs := len(l.Asks(person, at, kind).Rules)
	return slices.DeleteFunc(slices.Clone(abilities), func(a string) bool { return len(l.Asks(person, at, kind, a).Rules) > needs })
}

// Direct says whether nobody at the machine is asked before this person sees or controls its screen, as kind says. If that comes from a rule with
// approval, it counts only with the yes of one of those whom that rule names.
func (l List) Direct(p By, at Place, kind string) bool {
	r := l.right(p.ID, at, kind, text.RightDirect)
	return r.ok && (len(r.yes) == 0 || l.Lacks(Asks{Rules: [][]string{l.CanAgree(p.ID, at.Keys, r.yes)}}, p.Agreed) == 0)
}

// DirectWith says whether nobody at the machine is asked once this person (me) has said yes to the connection v of somebody else. If me doesn't
// know the group of the machine, any group that would give it is enough: better said once too often.
func (l List) DirectWith(me string, at Place, v text.ApprovalConnection) bool {
	if v.Kind != text.SessionScreen && v.Kind != text.SessionScreenView {
		return false
	}
	some := func(g text.AccessGroup) bool { return l.May(v.Person, g.ID, v.Kind, text.RightDirect) }
	if at.Group == (text.ID{}) && slices.ContainsFunc(l.Groups, some) {
		return true
	}
	r := l.right(v.Person, at, v.Kind, text.RightDirect)
	return r.ok && (len(r.yes) == 0 || slices.Contains(l.CanAgree(v.Person, at.Keys, r.yes), me))
}

// PlaceIn finds the machine of a connection in the list. Without its entry nobody knows its group, so there only rules count.
func (l List) PlaceIn(v text.ApprovalConnection) (at Place, ok bool) {
	i := slices.IndexFunc(l.Devices, func(h text.AccessDeviceHash) bool {
		return v.Target == nil && h.Keys == v.Agent || v.Target != nil && h.Entry == v.Target.Entry
	})
	if i < 0 {
		return at, false
	}
	return Place{Keys: l.Devices[i].Keys}, true
}

// OnPhone is what somebody's phone shows and signs for a connection: for his own, or for that of somebody else who needs his yes.
func (l List) OnPhone(person string, v text.ApprovalConnection) (approval.PhoneRequest, error) {
	p, _ := l.Person(person)
	return approval.ForPhone(v, l.beside(p, v))
}

func (l List) beside(p text.AccessPerson, v text.Approval) approval.Extra {
	x := approval.Extra{Name: p.Name}
	if c, ok := v.(text.ApprovalConnection); ok {
		at, listed := l.PlaceIn(c)
		x.Why = listed && l.Others(at.Keys) == 0
		if x.Colleague = p.ID != c.Person; x.Colleague {
			p, _ = l.Person(c.Person)
			x.Name = p.Name
		}
	}
	return x
}
