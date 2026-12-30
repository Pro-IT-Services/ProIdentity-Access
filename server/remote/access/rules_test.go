package access_test

import (
	"errors"
	"slices"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// ruled is a company in which eve and mila have no right for the group. eve is an outside technician, and mila may say yes.
type ruled struct {
	*opening
	at               access.Place
	eve, mila, carla waytest.Person
}

func newRuled(t *testing.T) *ruled {
	x := &ruled{opening: newOpening(t)}
	x.eve, x.mila, x.carla = x.Person(t, "eve"), x.OnComputer(t, "mila"), x.Person(t, "carla")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { // for the codes a second look is needed, whoever may confirm
		s := *x.List.Settings
		s.Codes = true
		c.Settings, c.People = &s, []text.AccessPerson{x.eve.AccessPerson, x.mila.AccessPerson, x.carla.AccessPerson}
	}))
	x.at = vectors.Must(access.PlaceOf(x.d.door.Device))
	return x
}

func names(who ...waytest.Person) (list []string) {
	for _, p := range who {
		list = append(list, access.PersonName(p.ID))
	}
	return list
}

func (x *ruled) rule(who string, yes []string, kinds ...string) access.Rule {
	return access.Rule{Who: who, Device: x.at.Keys, AccessRule: text.AccessRule{Kinds: kinds, Ask: yes != nil, Yes: yes}}
}

func (x *ruled) setting(t *testing.T, list ...access.Rule) func(*text.ApprovalAccess) {
	return func(c *text.ApprovalAccess) {
		for _, r := range list {
			if err := x.List.SetRule(c, r); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// only takes out all rules and puts these there.
func (x *ruled) only(t *testing.T, list ...access.Rule) {
	t.Helper()
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		x.List.DropRules(c, func(access.Rule) bool { return true })
		x.setting(t, list...)(c)
	}))
	if n := len(x.List.Rules()); n != len(list) {
		t.Fatalf("%d rules instead of %d", n, len(list))
	}
}

// opens is a whole connection of somebody, for which these say yes.
func (x *ruled) opens(t *testing.T, who waytest.Person, kind string, abilities []string, others ...waytest.Person) (access.Opened, error) {
	t.Helper()
	why := ""
	if len(x.List.Asks(who.ID, x.at, kind, abilities...).Rules) > 0 {
		why = "The database is full"
	}
	k := x.ticket(who, why)
	k.Kind, k.Abilities = kind, abilities
	if kind == text.SessionWatch {
		k.Watched = &text.ID{7}
	}
	var yes []papers.Approval
	for _, p := range others {
		yes = append(yes, p.Sign(t, access.Connection(k)))
	}
	return x.open(k, who.Sign(t, access.Connection(k)), yes...)
}

// A rule gives a right on one machine, with or without somebody else's yes. The machine decides about it itself, for each right alone.
func TestRules(t *testing.T) {
	x := newRuled(t)
	terminal, screen, to := text.SessionTerminal, text.SessionScreen, text.AbilityCopyTo
	eve, technicians := access.PersonName(x.eve.ID), access.RoleName("r1") // peter is in it, and has terminal and watch for the group
	free, asks := x.rule(eve, nil, terminal), x.rule(eve, names(x.mila), terminal, to)
	files := x.rule(eve, names(x.carla), to)
	for name, c := range map[string]struct {
		rules     []access.Rule
		who       waytest.Person
		kind      string
		abilities []string
		yes       []waytest.Person
		want      error
	}{
		"no rule":                         {nil, x.eve, terminal, nil, nil, access.ErrNoRight},
		"without approval":                {[]access.Rule{free}, x.eve, terminal, nil, nil, nil},
		"another right":                   {[]access.Rule{free}, x.eve, screen, nil, nil, access.ErrNoRight},
		"files, which it doesn't give":    {[]access.Rule{free}, x.eve, terminal, []string{to}, nil, access.ErrNoRight},
		"somebody else":                   {[]access.Rule{free}, x.carla, terminal, nil, nil, access.ErrNoRight},
		"nobody has said yes":             {[]access.Rule{asks}, x.eve, terminal, nil, nil, access.ErrOthers},
		"with approval, by a code":        {[]access.Rule{asks}, x.eve, terminal, []string{to}, []waytest.Person{x.mila}, nil},
		"the yes of somebody else":        {[]access.Rule{asks}, x.eve, terminal, nil, []waytest.Person{x.carla, x.Admin}, access.ErrOthers},
		"her own yes":                     {[]access.Rule{x.rule(eve, names(x.eve, x.mila), terminal)}, x.eve, terminal, nil, []waytest.Person{x.eve}, access.ErrOthers},
		"only she could":                  {[]access.Rule{x.rule(eve, names(x.eve), terminal)}, x.eve, terminal, nil, []waytest.Person{x.eve}, access.ErrNobody},
		"one of a role":                   {[]access.Rule{x.rule(eve, []string{technicians}, terminal)}, x.eve, terminal, nil, []waytest.Person{x.peter}, nil},
		"a colleague of the same role":    {[]access.Rule{x.rule(technicians, []string{technicians}, screen)}, x.peter, screen, nil, []waytest.Person{x.peter}, access.ErrNobody},
		"for a role":                      {[]access.Rule{x.rule(technicians, names(x.mila), screen)}, x.peter, screen, nil, []waytest.Person{x.mila}, nil},
		"the group gives it":              {[]access.Rule{x.rule(technicians, names(x.mila), terminal)}, x.peter, terminal, nil, nil, nil},
		"the group gives only the kind":   {[]access.Rule{x.rule(technicians, names(x.mila), to)}, x.peter, terminal, []string{to}, nil, access.ErrOthers},
		"the one without approval wins":   {[]access.Rule{asks, free}, x.eve, terminal, nil, nil, nil},
		"for each right alone":            {[]access.Rule{asks, free}, x.eve, terminal, []string{to}, nil, access.ErrOthers},
		"one of any rule is enough":       {[]access.Rule{asks, x.rule(eve, names(x.carla), terminal)}, x.eve, terminal, nil, []waytest.Person{x.carla}, nil},
		"two rights, one yes":             {[]access.Rule{x.rule(eve, names(x.mila), terminal), files}, x.eve, terminal, []string{to}, []waytest.Person{x.mila}, access.ErrOthers},
		"two rights, both":                {[]access.Rule{x.rule(eve, names(x.mila), terminal), files}, x.eve, terminal, []string{to}, []waytest.Person{x.mila, x.carla}, nil},
		"a live view, too":                {[]access.Rule{x.rule(eve, names(x.mila), text.SessionWatch)}, x.eve, text.SessionWatch, nil, nil, access.ErrOthers},
		"a live view with a yes":          {[]access.Rule{x.rule(eve, names(x.mila), text.SessionWatch)}, x.eve, text.SessionWatch, nil, []waytest.Person{x.mila}, nil},
		"to see is less than to control":  {[]access.Rule{x.rule(eve, names(x.mila), screen)}, x.eve, text.SessionScreenView, nil, nil, access.ErrOthers},
		"on another machine of the group": {[]access.Rule{{Who: eve, Device: text.Hash{9}, AccessRule: free.AccessRule}}, x.eve, terminal, nil, nil, access.ErrNoRight},
	} {
		if name == "on another machine of the group" {
			x.names[text.AccessDeviceHash{Keys: text.Hash{9}, Entry: text.Hash{9}}] = access.Entry{Name: "SRV-WEB", Group: x.Group.ID}
			x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
				c.Devices = []text.AccessDeviceHash{{Keys: text.Hash{9}, Entry: text.Hash{9}}}
			}))
		}
		x.only(t, c.rules...)
		o, err := x.opens(t, c.who, c.kind, c.abilities, c.yes...)
		if !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v, expected %v", name, err, c.want)
		}
		if err == nil && (len(o.By.Agreed) != len(c.yes) || o.By.Critical) {
			t.Errorf("%s: %d have agreed", name, len(o.By.Agreed))
		}
	}

	t.Run("why, and a yes to another connection", func(t *testing.T) {
		x.only(t, asks)
		for name, why := range map[string]string{"without a reason": "", "another connection": "The database is full"} {
			k, other := x.ticket(x.eve, why), x.ticket(x.eve, why)
			want := access.ErrWhy
			if why != "" {
				want = access.ErrOthers
			}
			if _, err := x.open(k, x.eve.Sign(t, access.Connection(k)), x.mila.Sign(t, access.Connection(other))); !errors.Is(err, want) {
				t.Errorf("%s: %v", name, err)
			}
		}
		x.only(t, free)
		k := x.ticket(x.eve, "Nobody has asked")
		if _, err := x.open(k, x.eve.Sign(t, access.Connection(k))); !errors.Is(err, access.ErrWhy) {
			t.Error("a reason that nobody has asked for:", err)
		}
	})
	t.Run("for a limited time", func(t *testing.T) { // as before, without the approval of the rule
		x.only(t, asks)
		x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			c.Limited = []text.AccessLimited{{Person: x.eve.ID, Device: x.at.Keys, Kinds: []string{terminal}, Until: c.Made + 3600}}
		}))
		if o, err := x.opens(t, x.eve, terminal, nil); err != nil || o.By.Until == 0 {
			t.Error(err)
		}
		x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			c.Limited = []text.AccessLimited{{Person: x.eve.ID, Device: x.at.Keys, Until: c.Made + 3600}}
		}))
	})
	t.Run("nobody at the PC is asked", func(t *testing.T) {
		x.only(t, x.rule(eve, names(x.mila), screen, text.RightDirect))
		o, err := x.opens(t, x.eve, screen, nil, x.mila)
		if err != nil || !x.List.Direct(o.By, x.at, screen) {
			t.Error(err)
		}
		if o.By.Agreed = nil; x.List.Direct(o.By, x.at, screen) {
			t.Error("it counts without the yes")
		}
		x.only(t, x.rule(eve, nil, screen), x.rule(eve, names(x.mila), screen, text.RightDirect)) // the screen needs no yes, so there is none, and the person at the PC is asked
		if o, err := x.opens(t, x.eve, screen, nil); err != nil || x.List.Direct(o.By, x.at, screen) {
			t.Error(err)
		}
	})
	t.Run("a second account of hers", func(t *testing.T) {
		x.only(t, asks)
		for other, same := range map[string]bool{"Eva Łucka Nováková": true, "EVA ŁUCKA NOVÁKOVÁ": true, "Nováková  Eva Łucka": true, "Eva Łucka Nova\u0301kova\u0301": true, "Eva Lucka Novakova": true,
			"Ｅｖａ ＬＵＣＫＡ Novakova": true, "Eva Nováková": false, "Mila Nováková": false} {
			if access.SameName("Eva Łucka Nováková", other) != same {
				t.Errorf("%s: the same name: %v", other, !same)
			}
		}
		if !access.SameName("ΝΙΚΟΣ", "Νικος") || !access.SameName("Strauß", "STRAUSS") {
			t.Error("capitals of other languages count")
		}
		for other, want := range map[string]error{"Nováková Eva Łucka": access.ErrNobody, "Eva Nováková": nil} {
			l := x.List
			l.People = slices.Clone(l.People)
			for i, p := range l.People {
				if name := "Eva Łucka Nováková"; p.ID == x.eve.ID {
					l.People[i].Name = &name
				} else if p.ID == x.mila.ID {
					l.People[i].Name = &other
				}
			}
			k := x.ticket(x.eve, "The database is full")
			x.d.door.List = l
			if _, err := x.open(k, x.eve.Sign(t, access.Connection(k)), x.mila.Sign(t, access.Connection(k))); !errors.Is(err, want) || want == nil && err != nil {
				t.Errorf("%s: %v", other, err)
			}
		}
	})
	t.Run("a critical machine", func(t *testing.T) { // the mark stands above: its others with security keys, and the rule besides
		x.only(t, x.rule(eve, names(x.carla, x.mila), terminal))
		x.mark(t, 1)
		for name, c := range map[string]struct {
			yes  []waytest.Person
			want error
		}{
			"only the one of the rule":  {[]waytest.Person{x.carla}, access.ErrOthers},
			"only the other admin":      {[]waytest.Person{x.Second}, access.ErrOthers},
			"with a code":               {[]waytest.Person{x.Second, x.mila}, access.ErrOthers},
			"both, with a security key": {[]waytest.Person{x.Second, x.carla}, nil},
		} {
			if _, err := x.opens(t, x.eve, terminal, nil, c.yes...); !errors.Is(err, c.want) || c.want == nil && err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
}

// Nobody at the PC is asked only if what gives this kind of screen says so itself: two rights never make a third one. The machine, whoever says
// yes, and a session that is open already judge the same.
func TestWithoutAsking(t *testing.T) {
	x := newRuled(t)
	screen, see, direct, to := text.SessionScreen, text.SessionScreenView, text.RightDirect, text.AbilityCopyTo
	eve := access.PersonName(x.eve.ID)
	group := func(kinds ...string) {
		x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: eve, Group: x.Group.ID, Kinds: kinds}}
		}))
	}
	for name, c := range map[string]struct {
		group     []string
		rules     []access.Rule
		kind      string
		abilities []string
		want      bool
	}{
		"the group: to see, a rule: to control":                      {[]string{see, direct}, []access.Rule{x.rule(eve, nil, screen)}, screen, nil, false},
		"the same with approval":                                     {[]string{see, direct}, []access.Rule{x.rule(eve, names(x.mila), screen)}, screen, nil, false},
		"then only to see":                                           {[]string{see, direct}, []access.Rule{x.rule(eve, names(x.mila), screen)}, see, nil, true},
		"a rule: to see, another one: to control":                    {nil, []access.Rule{x.rule(eve, nil, see, direct), x.rule(eve, names(x.mila), screen)}, screen, nil, false},
		"the group: to control, a rule: to see":                      {[]string{screen}, []access.Rule{x.rule(eve, nil, see, direct)}, screen, nil, false},
		"the group gives both":                                       {[]string{screen, direct}, nil, screen, nil, true},
		"the group gives both, and files need a yes":                 {[]string{screen, direct}, []access.Rule{x.rule(eve, names(x.mila), to)}, screen, []string{to}, true},
		"the group and a rule give the screen, and files need a yes": {[]string{screen, direct}, []access.Rule{x.rule(eve, nil, screen), x.rule(eve, names(x.mila), to)}, screen, []string{to}, true},
		"a rule gives both":                                          {nil, []access.Rule{x.rule(eve, names(x.mila), screen, direct)}, screen, nil, true},
		"to control without asking is also to see without":           {nil, []access.Rule{x.rule(eve, names(x.mila), screen, direct)}, see, nil, true},
		"of two rules with approval the one that she speaks for":     {nil, []access.Rule{x.rule(eve, names(x.mila), screen), x.rule(eve, names(x.carla), screen, direct)}, screen, nil, false},
	} {
		group(c.group...)
		x.only(t, c.rules...)
		var yes []waytest.Person
		if len(x.List.Asks(x.eve.ID, x.at, c.kind, c.abilities...).Rules) > 0 {
			yes = []waytest.Person{x.mila}
		}
		o, err := x.opens(t, x.eve, c.kind, c.abilities, yes...)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := x.List.Direct(o.By, x.at, c.kind); got != c.want {
			t.Errorf("%s: nobody is asked: %v", name, got)
		}
		if err := x.List.Still(o.By, x.at, c.kind, append(slices.Clone(c.abilities), direct)...); (err == nil) != c.want {
			t.Errorf("%s: an open session without asking: %v", name, err)
		}
		v := text.ApprovalConnection{Person: x.eve.ID, Agent: x.at.Keys, Kind: c.kind, Abilities: c.abilities}
		if at, _ := x.List.PlaceIn(v); yes != nil && x.List.DirectWith(x.mila.ID, at, v) != c.want { // mila doesn't see the machine
			t.Errorf("%s: mila hears something else", name)
		}
	}

	if v := (text.ApprovalConnection{Person: x.eve.ID, Agent: x.at.Keys, Kind: text.SessionTerminal, Abilities: []string{to}}); x.List.DirectWith(x.mila.ID, x.at, v) {
		t.Error("a terminal asks nobody anyway, so there is nothing to say")
	}

	// In a group, too, one and the same right has to give both.
	group(see, direct)
	x.only(t)
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Roles = []text.AccessRole{{ID: "r2", Name: "Outside", People: []string{x.eve.ID}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r2"), Group: x.Group.ID, Kinds: []string{screen}}}
	}))
	for kind, want := range map[string]bool{screen: false, see: true} {
		if o, err := x.opens(t, x.eve, kind, nil); err != nil || x.List.Direct(o.By, x.at, kind) != want {
			t.Errorf("by a role and by her own right, %s: %v", kind, err)
		}
	}
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.RoleName("r2")} }))

	// Whoever may only see it for good, and control it for some hours, is announced for that.
	group(see, direct)
	x.only(t)
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Limited = []text.AccessLimited{{Person: x.eve.ID, Device: x.at.Keys, Kinds: []string{screen}, Until: c.Made + 3600}}
	}))
	for kind, want := range map[string]bool{screen: false, see: true} {
		if o, err := x.opens(t, x.eve, kind, nil); err != nil || x.List.Direct(o.By, x.at, kind) != want {
			t.Errorf("for some hours, %s: %v", kind, err)
		}
	}
	if err := x.List.SetRule(&text.ApprovalAccess{}, x.rule(eve, nil, text.SessionTerminal, direct)); !errors.Is(err, access.ErrRule) {
		t.Error("a rule that asks nobody for a screen that it doesn't give:", err)
	}
}

// A session ends when its right ends, and a yes doesn't outlive the rule.
func TestRuleEnds(t *testing.T) {
	x := newRuled(t)
	eve, terminal := access.PersonName(x.eve.ID), text.SessionTerminal
	x.only(t, x.rule(eve, append(names(x.mila), access.RoleName("r1")), terminal))
	o := vectors.Must(x.opens(t, x.eve, terminal, nil, x.mila))
	of := vectors.Must(x.opens(t, x.eve, terminal, nil, x.peter)) // he is one of the role
	would := func(f func(*text.ApprovalAccess)) access.List { return x.Would(t, x.Step(t, x.Admin, f)) }
	drop := func(c *text.ApprovalAccess) { x.List.DropRules(c, func(access.Rule) bool { return true }) }
	person := func(p waytest.Person, f func(*text.AccessPerson)) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			now, _ := x.List.Person(p.ID)
			f(&now)
			c.People = []text.AccessPerson{now}
		}
	}
	for name, c := range map[string]struct {
		l    access.List
		by   access.By
		want error
	}{
		"nothing has changed":             {x.List, o.By, nil},
		"the rule is gone":                {would(drop), o.By, access.ErrNoRight},
		"somebody else gives the yes now": {would(func(c *text.ApprovalAccess) { drop(c); x.setting(t, x.rule(eve, names(x.carla), terminal))(c) }), o.By, access.ErrOthers},
		"mila still does":                 {would(func(c *text.ApprovalAccess) { drop(c); x.setting(t, x.rule(eve, names(x.mila), terminal))(c) }), o.By, nil},
		"nobody has to any more":          {would(func(c *text.ApprovalAccess) { x.setting(t, x.rule(eve, nil, terminal))(c) }), o.By, nil},
		"mila is gone":                    {would(func(c *text.ApprovalAccess) { c.Gone = names(x.mila) }), o.By, access.ErrOthers},
		"mila has another computer":       {would(person(x.mila, func(p *text.AccessPerson) { p.Computers = x.OnComputer(t, "mila").Computers })), o.By, access.ErrOthers},
		"peter has left the role":         {would(func(c *text.ApprovalAccess) { c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians"}} }), of.By, access.ErrOthers},
		"for mila that says nothing":      {would(func(c *text.ApprovalAccess) { c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians"}} }), o.By, nil},
		"eve is gone":                     {would(func(c *text.ApprovalAccess) { c.Gone = names(x.eve) }), o.By, access.ErrNoRight},
	} {
		if err := c.l.Still(c.by, x.at, terminal); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v, expected %v", name, err, c.want)
		}
	}
	// What the group has given goes on only with the rule's yes once the group doesn't give it any more.
	x.only(t, x.rule(access.RoleName("r1"), names(x.mila), terminal))
	o = vectors.Must(x.opens(t, x.peter, terminal, nil))
	l := would(func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID}}
	})
	if err := l.Still(o.By, x.at, terminal); !errors.Is(err, access.ErrOthers) {
		t.Error(err)
	}
}

// Rules are steps like every other change, and nobody signs one that he can't read completely.
func TestRuleSteps(t *testing.T) {
	x := newRuled(t)
	eve, terminal := access.PersonName(x.eve.ID), text.SessionTerminal
	rule := x.rule(eve, append(names(x.mila), access.RoleName("r1")), terminal, text.SessionScreen, text.RightDirect)
	set := changed(x.List, x.setting(t, rule))
	if n := x.List.Needs(set); n != 2 {
		t.Error("so many sign it:", n)
	}
	facts, err := x.List.Facts(set, x.entry)
	if err != nil || len(facts) != 1 || facts[0].What != access.FactRule || !facts[0].More || facts[0].Who != "eve" || facts[0].Name != "SRV-DB01" || facts[0].Group != "Servers" || !facts[0].Ask ||
		!slices.Equal(facts[0].Yes, []access.Named{{Who: "mila"}, {Who: "Technicians", Role: true}}) || !slices.Equal(facts[0].Kinds, rule.Kinds) {
		t.Errorf("%+v, %v", facts, err)
	}
	if _, err := x.next(x.Step(t, x.eve, x.setting(t, rule))); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("eve gives it to herself:", err)
	}
	x.Next(t, x.Step(t, x.Admin, x.setting(t, rule)))
	if len(x.List.Rules()) != 0 || x.List.Anywhere(x.eve.ID) || x.List.Agrees(x.mila.ID) {
		t.Error("it counts before the second person has said yes")
	}
	x.Next(t, x.Answer(t, x.Second, x.List.Number, true))
	if !x.List.Anywhere(x.eve.ID) || !x.List.Sees(x.eve.ID, x.at, "linux-amd64", nil) || !x.List.Agrees(x.mila.ID) || !x.List.Agrees(x.peter.ID) || x.List.Agrees(x.carla.ID) {
		t.Error("eve sees nothing, or somebody else is asked")
	}
	if x.List.Sees(x.eve.ID, access.Place{Keys: text.Hash{9}, Group: x.at.Group}, "linux-amd64", nil) || x.List.Sees(x.mila.ID, x.at, "linux-amd64", nil) {
		t.Error("eve sees more than this machine, or mila sees it")
	}
	if n := len(x.List.MachineGroups()); n != 1 {
		t.Error("so many groups are shown:", n)
	}
	drop := func(c *text.ApprovalAccess) { x.List.DropRules(c, func(access.Rule) bool { return true }) }
	if gone := changed(x.List, drop); x.List.Needs(gone) != 1 {
		t.Error("one person can't take it away")
	} else if facts, err := x.List.Facts(gone, x.entry); err != nil || len(facts) != 1 || facts[0].What != access.FactRule || facts[0].More {
		t.Errorf("%+v, %v", facts, err)
	}

	// Whoever or whatever goes takes the rule along. If the same machine comes back, the rule does so with a line.
	without := x.Would(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(x.at.Keys)} }))
	if len(without.Rules()) != 0 || without.Anywhere(x.eve.ID) {
		t.Error("a rule without its machine")
	}
	back := changed(without, func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{x.List.Devices[0]} })
	if facts, err := without.Facts(back, x.entry); err != nil || len(facts) != 2 || facts[1].What != access.FactRule {
		t.Errorf("%+v, %v", facts, err)
	}
	if l := x.Would(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = names(x.eve) })); len(l.Rules()) != 0 {
		t.Error("a rule without its person")
	}

	// What nobody can read gives nothing and can't be signed: a word that somebody has changed, a rule beside a right, a machine in such a group.
	word := func(f func(*text.ApprovalAccess)) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { x.setting(t, x.rule(eve, nil, terminal))(c); f(c) }
	}
	moved := text.AccessDeviceHash{Keys: x.at.Keys, Entry: text.Hash{3}}
	for name, f := range map[string]func(*text.ApprovalAccess){
		"another word":              word(func(c *text.ApprovalAccess) { c.Grants[0].Kinds[0] += "=" }),
		"a right in its place":      word(func(c *text.ApprovalAccess) { c.Grants[0].Kinds = []string{terminal} }),
		"a right beside it":         word(func(c *text.ApprovalAccess) { c.Grants[0].Kinds = append(c.Grants[0].Kinds, terminal) }),
		"another name":              word(func(c *text.ApprovalAccess) { c.Groups[0].Name = "Servers of eve" }),
		"without anybody":           word(func(c *text.ApprovalAccess) { c.Grants = nil }),
		"somebody unknown says yes": x.setting(t, x.rule(eve, []string{access.PersonName("id-nobody")}, terminal)),
		"a machine that isn't there": func(c *text.ApprovalAccess) {
			x.setting(t, access.Rule{Who: eve, Device: text.Hash{8}, AccessRule: text.AccessRule{Kinds: []string{terminal}}})(c)
		},
		"a machine in the group of a rule": word(func(c *text.ApprovalAccess) {
			c.Grants[0].Kinds = []string{terminal}
			c.Devices = []text.AccessDeviceHash{moved}
			x.names[moved] = access.Entry{Name: "SRV-DB01", Group: c.Groups[0].ID}
		}),
	} {
		c := changed(x.List, f)
		if _, err := x.List.Facts(c, x.entry); !errors.Is(err, access.ErrNotShown) {
			t.Errorf("%s: it can be signed: %v", name, err)
		}
		after := x.Would(t, x.Step(t, x.Admin, f))
		at := x.at
		if name == "a machine in the group of a rule" {
			at.Group = after.Groups[len(after.Groups)-1].ID
		}
		if _, ok := after.MayAlone(x.eve.ID, at, terminal); ok && name != "another name" { // that one is only a false label
			t.Errorf("%s: it gives eve something", name)
		}
	}
	for name, r := range map[string]access.Rule{
		"no right":                      x.rule(eve, nil),
		"an unknown right":              x.rule(eve, nil, "everything"),
		"approval by nobody":            x.rule(eve, []string{}, terminal),
		"names, but no approval":        {Who: eve, Device: x.at.Keys, AccessRule: text.AccessRule{Kinds: []string{terminal}, Yes: names(x.mila)}},
		"for a group":                   x.rule(access.GroupName(x.Group.ID), nil, terminal),
		"the same right twice":          x.rule(eve, nil, terminal, terminal),
		"a yes of something else":       x.rule(eve, []string{"mila"}, terminal),
		"for no machine":                {Who: eve, AccessRule: text.AccessRule{Kinds: []string{terminal}}},
		"more people than anybody asks": x.rule(eve, slices.Repeat(names(x.mila), 21), terminal),
	} {
		if err := x.List.SetRule(&text.ApprovalAccess{}, r); err == nil {
			t.Errorf("a rule: %s", name)
		}
	}
}

// Whoever is asked reads what the other one has signed, also if he doesn't see the machine.
func TestRuleAsked(t *testing.T) {
	x := newRuled(t)
	eve := access.PersonName(x.eve.ID)
	x.only(t, x.rule(eve, names(x.mila, x.carla), text.SessionTerminal))
	k := x.ticket(x.eve, "The database is full")
	v := access.Connection(k)
	own := x.eve.Sign(t, v)
	if p, err := x.List.ToAgree(x.Policy, x.mila.ID, nil, nil, v, own); err != nil || p.ID != x.eve.ID {
		t.Error(err)
	}
	if _, err := x.List.ToAgree(x.Policy, x.mila.ID, &x.d.door.Device, nil, v, own); err != nil {
		t.Error("with the machine:", err)
	}
	elsewhere, late := v, v
	elsewhere.Agent, late.Access = text.Hash{9}, v.Access+1
	for name, c := range map[string]struct {
		me  string
		v   text.ApprovalConnection
		own papers.Approval
	}{
		"somebody whom nobody asks": {x.Admin.ID, v, own},
		"eve herself":               {x.eve.ID, v, own},
		"eve hasn't touched a key":  {x.mila.ID, v, x.carla.Sign(t, v)},
		"another machine":           {x.mila.ID, elsewhere, x.eve.Sign(t, elsewhere)},
		"a list from tomorrow":      {x.mila.ID, late, x.eve.Sign(t, late)},
	} {
		if _, err := x.List.ToAgree(x.Policy, c.me, nil, nil, c.v, c.own); err == nil {
			t.Errorf("%s: the app shows it", name)
		}
	}
	// On the phone it says that somebody else connects, and why. A critical machine never comes there.
	own1, err1 := x.List.OnPhone(x.eve.ID, v)
	other, err2 := x.List.OnPhone(x.mila.ID, v)
	if err1 != nil || err2 != nil || own1.Title == other.Title || !slices.Equal(own1.Fields, other.Fields) || own1.Fields[len(own1.Fields)-1] != (approval.Field{Label: "Reason", Value: *v.Why}) {
		t.Errorf("%+v %+v %v %v", own1, other, err1, err2)
	}
	x.mark(t, 1)
	if _, err := x.List.OnPhone(x.eve.ID, v); !errors.Is(err, approval.ErrNotOnPhone) {
		t.Error(err)
	}
}

// The machine in between judges for one without our program: its rules count for that one alone.
func TestRuleThrough(t *testing.T) {
	x := newRuled(t)
	target := text.AccessTarget{MainKey: x.List.MainKey, ID: text.ID{5}, Name: "SWITCH-3", Group: x.Group.ID, Through: x.at.Keys, Address: "192.0.2.7", Web: []uint64{443}, RDP: 3389, VNC: 5900, Finder: vectors.Pair("finder")}
	h := vectors.Must(access.TargetHash(target))
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h} }))
	found := &text.Found{Entry: h.Entry, Address: target.Address, Web: []text.FoundWeb{{Port: 443, Certificate: &text.Hash{1}}}, RDP: &text.FoundRDP{Certificate: text.Hash{1}}, VNC: true}
	there := access.Target{AccessTarget: target, Stands: h, Found: found}
	x.d.door.Targets = []access.Target{there}
	eve := access.PersonName(x.eve.ID)
	x.Add(t, x.Step(t, x.Admin, x.setting(t, access.Rule{Who: eve, Device: h.Keys, AccessRule: text.AccessRule{Kinds: []string{text.SessionWeb, text.SessionDesktop}, Ask: true, Yes: names(x.mila)}})))
	for _, kind := range []string{text.SessionWeb, text.SessionDesktop, text.SessionVNC} { // Remote Desktop gives VNC, too
		for _, asked := range []bool{false, true} {
			k := x.ticket(x.eve, "The network is slow")
			k.Kind, k.Target = kind, there.Named()
			var yes []papers.Approval
			if asked {
				yes = append(yes, x.mila.Sign(t, access.Connection(k)))
			}
			o, err := x.open(k, x.eve.Sign(t, access.Connection(k)), yes...)
			if asked != (err == nil) || !asked && !errors.Is(err, access.ErrOthers) || asked && o.Target.Name != "SWITCH-3" {
				t.Errorf("%s, with a yes %v: %v", kind, asked, err)
			}
		}
	}
	k := x.ticket(x.eve, "The network is slow")
	if _, err := x.open(k, x.eve.Sign(t, access.Connection(k)), x.mila.Sign(t, access.Connection(k))); !errors.Is(err, access.ErrNoRight) {
		t.Error("the one in between:", err)
	}
	if !x.List.ByRule(x.eve.ID, there.Place(), text.SessionWeb) || x.List.ByRule(x.peter.ID, x.at, text.SessionTerminal) {
		t.Error("what older programs give")
	}
}
