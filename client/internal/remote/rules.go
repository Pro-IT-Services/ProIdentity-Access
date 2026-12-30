package remote

import (
	"context"
	"errors"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/text"
)

// Rules: what somebody may do on one machine alone, some of it only with somebody else's yes to each connection (first-terminal.md, "Rules on
// one machine"). They are steps of the signed list like every other change: see change.go. How the yes comes is the same as with critical
// devices: see critical.go and waiting.go.

const (
	codeOldServer = "old-server"       // it doesn't know rules yet
	warnAlready   = "already"          // Who has Kinds there already without approval, by a right for Group, or without Group by another rule. So the new rule asks for nothing there
	warnNobody    = "nobody-can-agree" // then nobody could say yes for Who on Name, so nobody connects by that rule
	warnUnseen    = "unseen"           // the server doesn't show the device with the code Name, so nobody here can tell whether its rules still ask for a yes after this
	warnAgrees    = "agrees"           // Who can say yes from now on when others connect to Name, by a role. It can be several devices
	warnUntil     = "without-yes"      // Who has access to Name for some hours. Until then nobody asks Yes for Kinds, although a rule says so
)

// Party is somebody whom a rule names.
type Party struct {
	ID   string `json:"id"`   // as in the signed list: "person:" and the ID of a Person, or "role:" and that of a Role
	Name string `json:"name"` // the username, or the name of the role
	Role bool   `json:"role"`
	// ByCode: this person has only the code from the phone for a yes, which only the server checks. Of a role: somebody in it.
	ByCode bool `json:"by_code"`
}

// Rule is one of a machine.
type Rule struct {
	ID    string   `json:"id"`
	Who   Party    `json:"who"`
	Kinds []string `json:"kinds"` // text.Session…, RightDirect and Ability…, as in a right for a group
	Ask   bool     `json:"ask"`   // each connection needs the yes of one of these
	Yes   []Party  `json:"yes"`
	// Nobody: with Ask, and none of them can say yes now. Then nobody connects by it.
	Nobody  bool      `json:"nobody"`
	Already []Already `json:"already"`
}

// Already is somebody of a rule for whom it changes nothing, or less than it says: he has these kinds there without approval.
type Already struct {
	Who   string   `json:"who"` // username
	Kinds []string `json:"kinds"`
	Group string   `json:"group"` // whose right gives it. "": another rule of the same machine
}

// NewRule is what the person chooses. Who and Yes are as Party.ID.
type NewRule struct {
	Who   string   `json:"who"`
	Kinds []string `json:"kinds"`
	Ask   bool     `json:"ask"`
	Yes   []string `json:"yes"`
}

// SetRule makes a new rule for a machine, or puts it into the place of an old one. A role of the server that isn't in the signed list yet comes
// into it with its members of today, and the draft says so.
func (s *Service) SetRule(list uint64, device, old string, n NewRule) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if !r.got.Rules {
			return problem(codeOldServer, nil)
		}
		d, err := s.confirmed(r, device)
		if err != nil {
			return err
		}
		if old != "" {
			if err := r.dropRule(c, func(x access.Rule) bool { return x.ID.String() == old && x.Device == d.hash }); err != nil {
				return err
			}
		}
		for _, who := range append([]string{n.Who}, n.Yes...) {
			if _, there := r.party(who); there {
				continue
			}
			if err := s.bringRole(r, c, who); err != nil {
				return err
			}
		}
		if err := r.list.SetRule(&c.ApprovalAccess, access.Rule{Who: n.Who, Device: d.hash, AccessRule: text.AccessRule{Kinds: n.Kinds, Ask: n.Ask, Yes: n.Yes}}); err != nil || r.scans(d.hash) {
			return problem(codeRequest, errors.Join(err, errors.New("this can't be a rule")))
		}
		return nil
	})
}

// bringRole puts a role of the server into the list, with those members who stand there already.
func (s *Service) bringRole(r *rights, c *change, who string) error {
	got, err := s.people(context.Background())
	if err != nil {
		return err
	}
	for _, x := range got.Roles {
		if access.RoleName(x.ID) != who {
			continue
		}
		role, ids, err := r.today(got, x)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(c.Roles, func(o text.AccessRole) bool { return o.ID == x.ID }) {
			c.Roles = append(c.Roles, text.AccessRole{ID: x.ID, Name: role.Name, People: ids})
		}
		return nil
	}
	return problem(codeRequest, errors.New("nobody with this name is there"))
}

// RemoveRule takes one away, at once.
func (s *Service) RemoveRule(list uint64, id string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		return r.dropRule(c, func(x access.Rule) bool { return x.ID.String() == id })
	})
}

func (r *rights) dropRule(c *change, fits func(access.Rule) bool) error {
	before := len(c.Gone)
	if r.list.DropRules(&c.ApprovalAccess, fits); len(c.Gone) == before {
		return problem(codeRequest, errors.New("this rule isn't there any more"))
	}
	return nil
}

// moveRules is for a machine that gets new keys: its rules go on with them. Whoever isn't in the list any more is left out, and with the last one who
// could say yes the rule goes: the change shows it.
func (r *rights) moveRules(c *text.ApprovalAccess, from, to text.Hash) error {
	for _, x := range r.list.Rules() {
		if x.Device != from {
			continue
		}
		id := x.ID
		r.list.DropRules(c, func(o access.Rule) bool { return o.ID == id })
		x.Yes = slices.DeleteFunc(slices.Clone(x.Yes), func(y string) bool { _, there := r.party(y); return !there })
		if x.Ask && len(x.Yes) == 0 {
			continue
		}
		if x.Device = to; r.list.SetRule(c, x) != nil {
			return problem(codeRequest, access.ErrRule)
		}
	}
	return nil
}

// inRules says whether some rule names this person or role.
func (r *rights) inRules(who string) bool {
	return slices.ContainsFunc(r.list.Rules(), func(x access.Rule) bool { return x.Who == who || slices.Contains(x.Yes, who) })
}

// party finds somebody by the name in the list.
func (r *rights) party(who string) (p Party, there bool) { return partyOf(r.list, who) }

func partyOf(l access.List, who string) (p Party, there bool) {
	for _, x := range l.People {
		if access.PersonName(x.ID) == who {
			return Party{ID: who, Name: x.Username, ByCode: onlyCode(x)}, true
		}
	}
	for _, x := range l.Roles {
		if access.RoleName(x.ID) == who {
			return Party{ID: who, Name: x.Name, Role: true, ByCode: slices.ContainsFunc(x.People, func(id string) bool { p, _ := l.Person(id); return onlyCode(p) })}, true
		}
	}
	return Party{ID: who}, false
}

func onlyCode(p text.AccessPerson) bool {
	return len(p.Computers) > 0 && len(p.Keys)+len(p.Phones) == 0
}

// members are the people behind a name in a rule.
func members(l access.List, who string) (ids []string) {
	for _, p := range l.People {
		if who == access.PersonName(p.ID) || slices.ContainsFunc(l.Roles, func(r text.AccessRole) bool { return who == access.RoleName(r.ID) && slices.Contains(r.People, p.ID) }) {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// nobody says whether a rule asks for a yes that nobody can give to anybody of it.
func nobody(l access.List, x access.Rule) bool {
	who := members(l, x.Who)
	return x.Ask && len(who) > 0 && !slices.ContainsFunc(who, func(id string) bool { return len(l.CanAgree(id, x.Device, x.Yes)) > 0 })
}

// together are the rights that one and the same has to give for this one of a rule: "without asking" belongs to the screen of the same rule.
func together(x access.Rule, kind string) []string {
	if kind != text.RightDirect {
		return []string{kind}
	}
	if slices.Contains(x.Kinds, text.SessionScreen) {
		return []string{text.SessionScreen, kind}
	}
	return []string{text.SessionScreenView, kind}
}

// already finds those for whom a rule in l changes nothing, or asks for less than it says.
func already(l access.List, x access.Rule, at access.Place) []Already {
	out := []Already{}
	c := l.Change(l.Made)
	l.DropRules(&c, func(o access.Rule) bool { return o.ID == x.ID })
	without := l.With(c)
	for _, id := range members(l, x.Who) {
		p, _ := l.Person(id)
		a := Already{Who: p.Username}
		for _, kind := range x.Kinds {
			kinds := together(x, kind)
			if until, ok := without.MayAlone(id, at, kinds...); ok && until == 0 {
				if a.Kinds = append(a.Kinds, kind); l.May(id, at.Group, kinds...) {
					a.Group = groupName(l, at.Group)
				}
			}
		}
		if len(a.Kinds) == len(x.Kinds) || x.Ask && len(a.Kinds) > 0 {
			out = append(out, a)
		}
	}
	return out
}

func groupName(l access.List, id text.ID) string {
	for _, g := range l.MachineGroups() {
		if g.ID == id {
			return g.Name
		}
	}
	return ""
}

// rulesOf are those of a machine, for whoever may confirm changes.
func (r *rights) rulesOf(at access.Place) (out []Rule) {
	for _, x := range r.list.Rules() {
		if x.Device != at.Keys {
			continue
		}
		who, _ := r.party(x.Who)
		one := Rule{ID: x.ID.String(), Who: who, Kinds: x.Kinds, Ask: x.Ask, Yes: []Party{}, Nobody: nobody(r.list, x), Already: already(r.list, x, at)}
		for _, y := range x.Yes {
			if p, there := r.party(y); there {
				one.Yes = append(one.Yes, p)
			}
		}
		out = append(out, one)
	}
	return out
}

// ruleWarnings are what the person has to know before the touch: a rule for which nobody can say yes, one that changes nothing for somebody, and
// whatever makes a yes superfluous that a rule asks for, also one from long ago. And who can say yes from now on.
func (r *rights) ruleWarnings(c text.ApprovalAccess, after access.List, look *beside) (out []Warning) {
	before := r.list.Rules()
	agree, unseen := map[string][]string{}, map[text.Hash]bool{}
	touches := len(c.Grants)+len(c.Roles)+len(c.People)+len(c.Devices)+len(c.Gone) > 0
	for _, x := range after.Rules() {
		there := slices.ContainsFunc(before, func(o access.Rule) bool { return o.ID == x.ID })
		who, _ := partyOf(after, x.Who)
		if nobody(after, x) && !(there && nobody(r.list, x)) {
			out = append(out, Warning{What: warnNobody, Name: look.name(after, x.Device), Who: who.Name})
		}
		if there && !x.Ask {
			continue
		}
		at, seen := look.place(after, x.Device)
		was, _ := look.place(r.list, x.Device)
		if touches && !seen && !unseen[x.Device] {
			unseen[x.Device] = true
			out = append(out, Warning{What: warnUnseen, Name: look.name(after, x.Device)})
		}
		var knew []Already
		if there {
			knew = already(r.list, x, was)
			for _, id := range agreeing(after, x) {
				if !slices.Contains(agreeing(r.list, x), id) {
					agree[id] = append(agree[id], look.name(after, x.Device))
				}
			}
		}
		for _, a := range already(after, x, at) {
			if !slices.ContainsFunc(knew, func(o Already) bool { return o.Who == a.Who && len(newIn(a.Kinds, o.Kinds)) == 0 }) {
				out = append(out, Warning{What: warnAlready, Name: look.name(after, x.Device), Who: a.Who, Kinds: a.Kinds, Group: a.Group})
			}
		}
		if x.Ask {
			out = append(out, r.forHours(after, x, at, was, there, look)...)
		}
	}
	for _, p := range after.People {
		if on := agree[p.ID]; len(on) > 0 {
			slices.Sort(on)
			out = append(out, Warning{What: warnAgrees, Name: strings.Join(slices.Compact(on), ", "), Who: p.Username})
		}
	}
	return out
}

// forHours are those who need no yes of this rule for some hours, if that is new or lasts longer now.
func (r *rights) forHours(after access.List, x access.Rule, at, was access.Place, there bool, look *beside) (out []Warning) {
	for _, id := range members(after, x.Who) {
		p, _ := after.Person(id)
		w := Warning{What: warnUntil, Who: p.Username}
		for _, kind := range x.Kinds {
			until, _ := after.MayAlone(id, at, together(x, kind)...)
			earlier, ok := r.list.MayAlone(id, was, together(x, kind)...)
			if until > 0 && !(there && ok && (earlier == 0 || earlier >= until)) {
				w.Kinds, w.Until = append(w.Kinds, kind), until
			}
		}
		if w.Until == 0 {
			continue
		}
		for _, y := range x.Yes {
			p, _ := partyOf(after, y)
			w.Yes = append(w.Yes, p)
		}
		w.Name = look.name(after, x.Device)
		out = append(out, w)
	}
	return out
}

// agreeing are the people whose yes a rule asks for.
func agreeing(l access.List, x access.Rule) (ids []string) {
	for _, y := range x.Yes {
		ids = append(ids, members(l, y)...)
	}
	return ids
}

func newIn(now, before []string) []string {
	return slices.DeleteFunc(slices.Clone(now), func(x string) bool { return slices.Contains(before, x) })
}

// place is a machine of the list as rights see it. Without seen the server doesn't show it, so nobody here knows its group.
func (b *beside) place(l access.List, device text.Hash) (at access.Place, seen bool) {
	for _, h := range l.Devices {
		if h.Keys != device {
			continue
		}
		if e, ok := b.entry(h); ok {
			return access.Place{Keys: device, Group: e.Group}, true
		}
	}
	return access.Place{Keys: device}, false
}

// asked are the usernames of all who can say one of the yes that a connection needs by rules.
func (r *rights) asked(a access.Asks) []string {
	var ids []string
	for _, who := range a.Rules {
		for _, id := range who {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return r.usernames(ids)
}
