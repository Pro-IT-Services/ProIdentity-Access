package access_test

import (
	"crypto/hpke"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// company is a list with something of everything: anna and second may confirm, peter works, and there are two devices.
type company struct {
	*waytest.Access
	s     *waytest.Server
	peter waytest.Person
	d     *device
	names map[text.AccessDeviceHash]access.Entry
}

func newCompany(t *testing.T) *company {
	s := waytest.New(t)
	return filled(t, s, s.Access(t))
}

func filled(t *testing.T, s *waytest.Server, a *waytest.Access) *company {
	x := &company{Access: a, s: s, names: map[text.AccessDeviceHash]access.Entry{}}
	x.peter = x.Person(t, "peter")
	x.peter.Phones = []text.AccessPhone{{User: "peter", Organisation: "o", Key: vectors.Pair("peter's phone").Classic}}
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.People = []text.AccessPerson{x.peter.AccessPerson}
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{x.peter.ID}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID, Kinds: []string{text.SessionTerminal, text.SessionWatch}}}
	}))
	x.d = joins(t, s, x.Access, "SRV-DB01")
	x.names[x.List.Devices[0]] = access.Entry{Name: "SRV-DB01", Group: x.Group.ID}
	return x
}

func (x *company) entry(h text.AccessDeviceHash) (access.Entry, bool) {
	e, ok := x.names[h]
	return e, ok
}

// next is what every device says about a step.
func (x *company) next(s papers.Step) (access.List, error) {
	l, _, err := access.Next(x.s.Server.MainKey, &x.List, s)
	return l, err
}

// manager adds further people who may confirm.
func (x *company) manager(t *testing.T, name string) waytest.Person {
	p := x.Person(t, name)
	p.Manages = true
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{p.AccessPerson} }))
	return p
}

func (x *company) mark(t *testing.T, others uint64) {
	t.Helper()
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Critical = []text.AccessCritical{{Device: x.List.Devices[0].Keys, Through: x.List.Devices[0].Keys, Others: others}}
	}))
}

type lockKey = hpke.PrivateKey

type changes map[string]func(*text.ApprovalAccess)

// all are changes of every kind: those that give something, and those that only take something away.
func (x *company) all(t *testing.T) (give, take changes) {
	person := func(p waytest.Person, f func(*text.AccessPerson)) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			now, _ := x.List.Person(p.ID)
			now.Keys, now.Phones = slices.Clone(now.Keys), slices.Clone(now.Phones)
			f(&now)
			c.People = []text.AccessPerson{now}
		}
	}
	settings := func(f func(*text.AccessSettings)) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { now := *x.List.Settings; f(&now); c.Settings = &now }
	}
	eve, further, gone := x.Person(t, "eve"), x.Person(t, "peter"), x.List.Devices[0]
	fresh := text.AccessDeviceHash{Keys: text.Hash{1}, Entry: text.Hash{1}}
	moved := text.AccessDeviceHash{Keys: gone.Keys, Entry: text.Hash{2}}
	x.names[fresh], x.names[moved] = access.Entry{Name: "NEW", Group: x.Group.ID}, access.Entry{Name: "SRV-DB02", Group: x.Group.ID}
	role, group := x.List.Roles[0], x.List.Groups[0]
	grant := func(kinds ...string) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID, Kinds: kinds}}
		}
	}
	otherKey := lock.Public(vectors.Must(lock.NewKey()))
	give = changes{
		"a person":        func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} },
		"another name":    person(x.peter, func(p *text.AccessPerson) { p.Username = "petra" }),
		"a further key":   person(x.peter, func(p *text.AccessPerson) { p.Keys = append(p.Keys, further.Keys[0]) }),
		"another key":     person(x.peter, func(p *text.AccessPerson) { p.Keys, p.HPKE = further.Keys, further.HPKE }),
		"a phone":         person(x.peter, func(p *text.AccessPerson) { p.Phones[0].Key = vectors.Pair("another phone").Classic }),
		"may confirm":     person(x.peter, func(p *text.AccessPerson) { p.Manages = true }),
		"sees recordings": person(x.peter, func(p *text.AccessPerson) { p.Recordings = true }),
		"alone":           person(x.peter, func(p *text.AccessPerson) { p.Alone = true }),
		"more and less":   person(x.peter, func(p *text.AccessPerson) { p.Phones, p.Manages = nil, true }),
		"a role": func(c *text.ApprovalAccess) {
			c.Roles = []text.AccessRole{{ID: "r2", Name: "Office", People: []string{x.peter.ID}}}
		},
		"a role under another name": func(c *text.ApprovalAccess) { r := role; r.Name = "Admins"; c.Roles = []text.AccessRole{r} },
		"a member": func(c *text.ApprovalAccess) {
			r := role
			r.People = []string{x.peter.ID, x.Second.ID}
			c.Roles = []text.AccessRole{r}
		},
		"a group":                    func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "PCs"}} },
		"a group under another name": func(c *text.ApprovalAccess) { g := group; g.Name = "PCs"; c.Groups = []text.AccessGroup{g} },
		"files without a scan":       func(c *text.ApprovalAccess) { g := group; g.Unscanned = true; c.Groups = []text.AccessGroup{g} },
		"a right":                    grant(text.SessionTerminal, text.SessionWatch, text.SessionScreen),
		"another right":              grant(text.SessionWeb),
		"a right for somebody": func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.PersonName(x.peter.ID), Group: x.Group.ID, Kinds: []string{text.SessionTerminal}}}
		},
		"a device":                    func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{fresh} },
		"a device under another name": func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{moved} },
		"a critical device": func(c *text.ApprovalAccess) {
			c.Critical = []text.AccessCritical{{Device: gone.Keys, Through: gone.Keys, Others: 1}}
		},
		"no notice of a live view": settings(func(s *text.AccessSettings) { s.Quiet = true }),
		"phones":                   settings(func(s *text.AccessSettings) { s.Phones = true }),
	}
	take = changes{
		"a person":        func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(x.peter.ID)} },
		"the only key":    person(x.peter, func(p *text.AccessPerson) { p.Keys = nil }),
		"a phone":         person(x.peter, func(p *text.AccessPerson) { p.Phones = nil }),
		"may confirm":     person(x.Second, func(p *text.AccessPerson) { p.Manages = false }),
		"a role":          func(c *text.ApprovalAccess) { c.Gone = []string{access.RoleName("r1")} },
		"a member":        func(c *text.ApprovalAccess) { r := role; r.People = nil; c.Roles = []text.AccessRole{r} },
		"a group":         func(c *text.ApprovalAccess) { c.Gone = []string{access.GroupName(group.ID)} },
		"a right":         grant(text.SessionWatch),
		"all rights":      grant(),
		"a device":        func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(gone.Keys)} },
		"recordings, key": settings(func(s *text.AccessSettings) { s.Recordings = otherKey }),
	}
	return give, take
}

// What gives something waits until a second person agrees, on every device. What takes away counts at once.
func TestTwoPeople(t *testing.T) {
	x := newCompany(t)
	give, take := x.all(t)
	for name, change := range give {
		if c, err := x.List.ToSign(changed(x.List, change)); err != nil || !c.Waits || x.List.Needs(c) != 2 {
			t.Errorf("giving %s: it needs %d people, %v", name, x.List.Needs(c), err)
		}
		if _, err := x.next(x.Signed(t, x.Admin, changed(x.List, change))); !errors.Is(err, access.ErrNotAllowed) {
			t.Errorf("giving %s: one person is enough: %v", name, err)
		}
		if _, err := x.next(x.Step(t, x.peter, change)); err == nil && name != "a further key" && name != "another key" {
			t.Errorf("giving %s: somebody who may not confirm proposes it", name)
		}
		l, err := x.next(x.Step(t, x.Admin, change))
		if err != nil {
			t.Errorf("giving %s: %v", name, err)
			continue
		}
		same := l.ApprovalAccess
		same.Number, same.Made = x.List.Number, x.List.Made
		if len(l.Waiting) != 1 || !reflect.DeepEqual(same, x.List.ApprovalAccess) {
			t.Errorf("giving %s: it counts before anybody has agreed", name)
		}
		if !l.WaitsFor(x.Second.ID, l.Waiting[0]) || l.WaitsFor(x.Admin.ID, l.Waiting[0]) || l.WaitsFor(x.peter.ID, l.Waiting[0]) {
			t.Errorf("giving %s: it waits for somebody else than the second one", name)
		}
		y := *x.Access
		y.List = l
		for who, p := range map[string]waytest.Person{"the same person": x.Admin, "somebody who may not": x.peter} {
			if _, _, err := access.Next(x.s.Server.MainKey, &l, y.Answer(t, p, l.Number, true)); !errors.Is(err, access.ErrNotAllowed) {
				t.Errorf("giving %s: %s agrees: %v", name, who, err)
			}
		}
		done, by, err := access.Next(x.s.Server.MainKey, &l, y.Answer(t, x.Second, l.Number, true))
		if err != nil || by != x.Second.ID || len(done.Waiting) != 0 {
			t.Errorf("giving %s: the second one agrees, but %v", name, err)
			continue
		}
		want := x.List.With(changed(x.List, change)).ApprovalAccess
		want.Number, want.Made = done.Number, done.Made
		if !reflect.DeepEqual(done.ApprovalAccess, want) {
			t.Errorf("giving %s: afterwards the list is another one", name)
		}
		no, _, err := access.Next(x.s.Server.MainKey, &l, y.Answer(t, x.Second, l.Number, false))
		if err != nil || len(no.Waiting) != 0 || !slices.Equal(no.Devices, x.List.Devices) || len(no.People) != len(x.List.People) {
			t.Errorf("giving %s: refused: %v", name, err)
		}
	}
	for name, change := range take {
		if c, err := x.List.ToSign(changed(x.List, change)); err != nil || c.Waits {
			t.Errorf("taking away %s: it waits, %v", name, err)
		}
		l, err := x.next(x.Step(t, x.Admin, change))
		if err != nil || len(l.Waiting) != 0 {
			t.Errorf("taking away %s: %v", name, err)
		}
		if _, err := x.next(x.Step(t, x.peter, change)); err == nil && name != "a phone" && name != "the only key" {
			t.Errorf("taking away %s: somebody who may not confirm does it", name)
		}
		c := changed(x.List, change)
		c.Waits = true
		if _, err := x.next(x.Signed(t, x.Admin, c)); !errors.Is(err, access.ErrNotAllowed) {
			t.Errorf("taking away %s: it can be made to wait: %v", name, err)
		}
	}
}

func changed(l access.List, change func(*text.ApprovalAccess)) text.ApprovalAccess {
	c := l.Change(uint64(time.Now().Unix()))
	change(&c)
	return c
}

// Whoever comes later with a new field must decide who signs it: until then it needs two people.
func TestUnknownGives(t *testing.T) {
	x := newCompany(t)
	x.mark(t, 1)
	whole := reflect.ValueOf(x.List.ApprovalAccess)
	for i := range whole.NumField() {
		f, name := whole.Field(i), whole.Type().Field(i).Name
		if f.Kind() != reflect.Slice || f.Len() == 0 || f.Type().Elem().Kind() != reflect.Struct {
			continue
		}
		for n := range f.Type().Elem().NumField() {
			c := x.List.Change(1)
			list := reflect.MakeSlice(f.Type(), 1, 1)
			list.Index(0).Set(f.Index(0))
			switch v := list.Index(0).Field(n); v.Kind() {
			case reflect.String:
				v.SetString("something else")
			case reflect.Bool:
				v.SetBool(true)
			case reflect.Uint64:
				v.SetUint(v.Uint() + 1)
			case reflect.Array:
				v.Index(0).SetUint(v.Index(0).Uint() + 1)
			case reflect.Slice:
				v.Set(reflect.AppendSlice(reflect.MakeSlice(v.Type(), 1, 1), v))
			case reflect.Pointer:
				v.Set(reflect.New(v.Type().Elem()))
			}
			if reflect.DeepEqual(list.Index(0).Interface(), f.Index(0).Interface()) {
				continue // anna sees recordings and may confirm already
			}
			reflect.ValueOf(&c).Elem().Field(i).Set(list)
			if x.List.Needs(c) < 2 {
				t.Errorf("another %s.%s needs one person", name, f.Type().Elem().Field(n).Name)
			}
		}
	}
}

// As long as only one person may confirm, this one can add the second one and nothing else. Once there was a second one, only
// the main key helps.
func TestSecondPerson(t *testing.T) {
	s := waytest.New(t)
	a := s.Alone(t)
	next := func(step papers.Step) (access.List, error) {
		l, _, err := access.Next(s.Server.MainKey, &a.List, step)
		return l, err
	}
	boss, worker := a.Person(t, "second"), a.Person(t, "peter")
	boss.Manages = true
	keyless, alone := boss, boss
	keyless.Keys, alone.Alone = nil, true
	may := func(p text.AccessPerson) text.AccessGrant {
		return text.AccessGrant{Who: access.PersonName(p.ID), Group: a.Group.ID, Kinds: []string{text.SessionTerminal}}
	}
	for name, change := range (changes{
		"somebody who may not confirm":   func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{worker.AccessPerson} },
		"a second one without a key":     func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{keyless.AccessPerson} },
		"a second one and somebody else": func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{boss.AccessPerson, worker.AccessPerson} },
		"a second one and an own right": func(c *text.ApprovalAccess) {
			c.People, c.Grants = []text.AccessPerson{boss.AccessPerson}, []text.AccessGrant{{Who: access.PersonName(a.Admin.ID), Group: a.Group.ID, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}}}
		},
		"a second one and a device": func(c *text.ApprovalAccess) {
			c.People, c.Devices = []text.AccessPerson{boss.AccessPerson}, []text.AccessDeviceHash{{Keys: text.Hash{1}, Entry: text.Hash{1}}}
		},
		"a second one who needs no others": func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{alone.AccessPerson} },
		"a device": func(c *text.ApprovalAccess) {
			c.Devices = []text.AccessDeviceHash{{Keys: text.Hash{1}, Entry: text.Hash{1}}}
		},
		"a further own key": func(c *text.ApprovalAccess) {
			me := a.Admin.AccessPerson
			me.Keys = append(me.Keys[:1:1], a.Person(t, "anna").Keys[0])
			c.People = []text.AccessPerson{me}
		},
	}) {
		if _, err := a.List.ToSign(changed(a.List, change)); !errors.Is(err, access.ErrTooFew) {
			t.Errorf("%s: the app asks for a touch: %v", name, err)
		}
		if _, err := next(a.Step(t, a.Admin, change)); err == nil {
			t.Errorf("one person alone adds %s", name)
		}
	}
	a.Next(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
		c.People, c.Grants = []text.AccessPerson{boss.AccessPerson}, []text.AccessGrant{may(boss.AccessPerson)}
	}))
	if len(a.List.People) != 2 || !a.List.Two || !a.List.May(boss.ID, a.Group.ID, text.SessionTerminal) {
		t.Fatal("the second one isn't there")
	}
	// anna takes the second one out and wants somebody of her own there.
	out := func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(boss.ID)} }
	if w := a.List.Warnings(changed(a.List, out)); len(w) != 1 || w[0].What != access.WarnOne || w[0].Left != 1 {
		t.Error("the app doesn't warn:", w)
	}
	a.Next(t, a.Step(t, a.Admin, out))
	accomplice := a.Person(t, "mallory")
	accomplice.Manages = true
	add := func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{accomplice.AccessPerson} }
	if _, err := next(a.Step(t, a.Admin, add)); err == nil {
		t.Error("whoever has taken the second one out adds another one alone")
	}
	var again access.List
	if err := json.Unmarshal(vectors.Must(json.Marshal(a.List)), &again); err != nil || !again.Two {
		t.Error("the file forgets that there was a second one:", err)
	}
	whole := s.Whole(t, a.List.With(changed(a.List, add)).ApprovalAccess)
	if l, err := next(whole); err != nil || len(l.People) != 2 {
		t.Error("the main key can't add one:", err)
	}
	waits, answers := a.List.ApprovalAccess, a.List.ApprovalAccess
	waits.Waits, answers.Answer = true, &text.AccessAnswer{Number: 1, Yes: true}
	for _, l := range []text.ApprovalAccess{waits, answers} {
		if _, err := next(s.Whole(t, l)); err == nil {
			t.Error("a whole list waits, or answers")
		}
	}
	if l, err := next(s.Whole(t, a.List.ApprovalAccess)); err != nil || l.Two {
		t.Error("after a whole list with one person this one can't add a second one:", err)
	}
}

// Nobody can be let in to recordings any more once nobody has both rights: whoever agrees to that has to see them, too.
func TestWarnsOfNoViewer(t *testing.T) {
	x := newCompany(t)
	without := func(change func(*text.AccessPerson)) []access.Warning {
		return x.List.Warnings(changed(x.List, func(c *text.ApprovalAccess) {
			p, _ := x.List.Person(x.Admin.ID)
			change(&p)
			c.People = []text.AccessPerson{p}
		}))
	}
	viewer := func(w access.Warning) bool { return w.What == access.WarnViewer }
	recordings, manages := func(p *text.AccessPerson) { p.Recordings = false }, func(p *text.AccessPerson) { p.Manages = false }
	for what, change := range map[string]func(*text.AccessPerson){"sees recordings": recordings, "may confirm": manages} {
		if w := without(change); !slices.ContainsFunc(w, viewer) {
			t.Errorf("the only one with both doesn't %q any more, and the app doesn't say what that means: %v", what, w)
		}
	}
	other, _ := x.List.Person(x.Second.ID)
	other.Recordings = true
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{other} }))
	if w := without(recordings); len(w) > 0 {
		t.Error("a warning although somebody else has both:", w)
	}
}

// The second person signs a line with a name in it, so there is only one group and one role with each.
func TestSameNames(t *testing.T) {
	x := newCompany(t)
	for what, change := range (changes{
		"groups, one with the long s": func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "\u017fervers"}} },
		"groups": func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "SERVERS"}} },
		"roles":  func(c *text.ApprovalAccess) { c.Roles = []text.AccessRole{{ID: "r2", Name: "technicians"}} },
	}) {
		if _, err := x.next(x.Step(t, x.Admin, change)); err == nil {
			t.Errorf("two %s with the same name", what)
		}
	}
	if _, err := x.next(x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "Technicians"}} })); err != nil {
		t.Error("a group can't be called like a role:", err)
	}
}

// What happens to changes that wait while something else changes.
func TestWaiting(t *testing.T) {
	x := newCompany(t)
	third := x.manager(t, "mila")
	jana, dora := x.Person(t, "jana"), x.Person(t, "dora")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{jana.AccessPerson, dora.AccessPerson} }))
	grant := func(who string) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: who, Group: x.Group.ID, Kinds: []string{text.SessionScreen}}}
		}
	}
	person := func(id string, f func(*text.AccessPerson)) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { p, _ := x.List.Person(id); f(&p); c.People = []text.AccessPerson{p} }
	}
	x.Next(t, x.Step(t, x.Admin, grant(access.PersonName(jana.ID))))
	x.Next(t, x.Step(t, x.Admin, grant(access.PersonName(dora.ID))))
	x.Next(t, x.Step(t, x.Admin, grant(access.RoleName("r1"))))
	x.Next(t, x.Step(t, third, person(third.ID, func(p *text.AccessPerson) { p.Keys = append(p.Keys[:1:1], x.Person(t, "mila").Keys[0]) })))
	left := func() (numbers []int) {
		base := x.List.Waiting
		for _, w := range base {
			numbers = append(numbers, int(w.Change.Number))
		}
		return numbers
	}
	n := left()
	if len(n) != 4 {
		t.Fatal(n)
	}
	var again access.List
	if err := json.Unmarshal(vectors.Must(json.Marshal(x.List)), &again); err != nil || len(again.Waiting) != 4 || !reflect.DeepEqual(again.Waiting[1].By, []string{x.Admin.ID}) ||
		!reflect.DeepEqual(vectors.Must(text.Bytes(again.Waiting[3].Change)), vectors.Must(text.Bytes(x.List.Waiting[3].Change))) {
		t.Error("the file loses what waits:", err)
	}
	for name, c := range map[string]struct {
		by     waytest.Person
		change func(*text.ApprovalAccess)
		want   []int
	}{
		"one of several in the role goes":     {x.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(x.peter.ID)} }, n},
		"the person goes":                     {x.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(jana.ID)} }, []int{n[1], n[2], n[3]}},
		"the group goes":                      {x.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.GroupName(x.Group.ID)} }, []int{n[3]}},
		"whoever has proposed them goes":      {x.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(third.ID)} }, []int{n[0], n[1], n[2]}},
		"whoever has proposed them may not":   {third, person(x.Admin.ID, func(p *text.AccessPerson) { p.Manages = false }), []int{n[3]}},
		"the key that has proposed them goes": {x.Second, person(third.ID, func(p *text.AccessPerson) { p.Keys = nil }), []int{n[0], n[1], n[2]}},
		"another device":                      {x.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(x.List.Devices[0].Keys)} }, n},
	} {
		l, err := x.next(x.Step(t, c.by, c.change))
		var got []int
		for _, w := range l.Waiting {
			got = append(got, int(w.Change.Number))
		}
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v still wait, not %v, %v", name, got, c.want, err)
		}
	}
	// One is agreed to, the others go on waiting. mila's further key doesn't make hers fall, and she counts for others.
	x.Next(t, x.Answer(t, x.Second, uint64(n[3]), true))
	x.Next(t, x.Answer(t, x.Second, uint64(n[0]), true))
	if !slices.Equal(left(), n[1:3]) || !x.List.May(jana.ID, x.Group.ID, text.SessionScreen) || x.List.May(dora.ID, x.Group.ID, text.SessionScreen) {
		t.Error("still waiting:", left())
	}
	// No is one person's word. But not that of somebody who has nothing to do with it.
	if _, err := x.next(x.Answer(t, x.peter, uint64(n[1]), false)); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("somebody who may not confirm refuses it:", err)
	}
	if _, err := x.next(x.Answer(t, x.Admin, uint64(n[1]), false)); err != nil {
		t.Error("whoever has proposed it takes it back:", err)
	}
	x.Next(t, x.Answer(t, third, uint64(n[1]), false))
	if _, err := x.next(x.Answer(t, x.Second, uint64(n[1]), true)); !errors.Is(err, access.ErrGone) {
		t.Error("agreed after a no:", err)
	}
	both := x.Step(t, x.Second, func(c *text.ApprovalAccess) {
		c.Answer, c.Gone = &text.AccessAnswer{Number: uint64(n[2]), Yes: true}, []string{access.PersonName(jana.ID)}
	})
	if _, err := x.next(both); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("an answer with something beside it:", err)
	}
	// The same thing once more takes the place of the first one, and there is an end to it.
	x.Next(t, x.Step(t, x.Admin, grant(access.RoleName("r1"))))
	if len(x.List.Waiting) != 1 {
		t.Error("the same change waits twice")
	}
	for i := range 19 {
		x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			c.Groups = []text.AccessGroup{{ID: text.ID{byte(i + 1)}, Name: string(rune('a' + i))}}
		}))
	}
	if _, err := x.next(x.Step(t, third, grant(access.PersonName(dora.ID)))); err == nil {
		t.Error("21 changes wait")
	}
}

// Somebody without the right to confirm proposes only a further key of his own, and one of the others agrees.
func TestOwnFurtherKey(t *testing.T) {
	x := newCompany(t)
	further := x.Person(t, "peter").Keys[0]
	own := func(c *text.ApprovalAccess) {
		p, _ := x.List.Person(x.peter.ID)
		p.Keys = append(p.Keys[:1:1], further)
		c.People = []text.AccessPerson{p}
	}
	x.Next(t, x.Step(t, x.peter, own))
	if p, _ := x.List.Person(x.peter.ID); len(p.Keys) != 1 {
		t.Fatal("whoever has peter's computer and one touch has a key for good")
	}
	if !x.List.WaitsFor(x.Admin.ID, x.List.Waiting[0]) {
		t.Error("it waits for nobody")
	}
	x.Next(t, x.Answer(t, x.Admin, x.List.Number, true))
	if p, _ := x.List.Person(x.peter.ID); len(p.Keys) != 2 {
		t.Error("it doesn't count")
	}
}

// Everything that makes a critical device easier to open needs one person more than a connection.
func TestLoosen(t *testing.T) {
	x := newCompany(t)
	if _, err := x.List.ToSign(changed(x.List, func(c *text.ApprovalAccess) {
		c.Critical = []text.AccessCritical{{Device: x.List.Devices[0].Keys, Through: x.List.Devices[0].Keys, Others: 2}}
	})); !errors.Is(err, access.ErrTooFew) {
		t.Error("two people mark a device that needs three:", err)
	}
	x.mark(t, 1)
	third, fourth := x.manager(t, "mila"), x.manager(t, "dora")
	x.mark(t, 2)
	give, take := x.all(t)
	h := x.List.Devices[0]
	marks := func(others uint64) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			c.Critical = []text.AccessCritical{{Device: h.Keys, Through: h.Keys, Others: others}}
		}
	}
	for name, change := range (changes{"no mark": marks(0), "a lower number": marks(1), "without the device": take["a device"], "another entry": give["a device under another name"],
		"files without a scan": give["files without a scan"], "somebody more who may agree": give["may confirm"], "somebody who opens it alone": give["alone"],
		"a further key of somebody who may agree": func(c *text.ApprovalAccess) {
			p, _ := x.List.Person(third.ID)
			p.Keys = append(p.Keys[:1:1], x.Person(t, "mila").Keys[0])
			c.People = []text.AccessPerson{p}
		}}) {
		l, err := x.next(x.Step(t, x.Admin, change))
		if err != nil || x.List.Needs(changed(x.List, change)) != 3 {
			t.Errorf("%s: %d people, %v", name, x.List.Needs(changed(x.List, change)), err)
			continue
		}
		y := *x.Access
		for i, p := range []waytest.Person{x.Second, fourth} {
			y.List = l
			if l, _, err = access.Next(x.s.Server.MainKey, &l, y.Answer(t, p, x.List.Number+1, true)); err != nil || len(l.Waiting) != 1-i {
				t.Errorf("%s: with %d people it waits: %v, %v", name, i+2, l.Waiting != nil, err)
			}
		}
	}
	if n := x.List.Needs(changed(x.List, give["a right"])); n != 2 {
		t.Error("everything else needs", n)
	}
	out := changed(x.List, func(c *text.ApprovalAccess) {
		c.Gone = []string{access.PersonName(third.ID), access.PersonName(fourth.ID)}
	})
	if w := x.List.Warnings(out); len(w) != 1 || w[0] != (access.Warning{What: access.WarnFew, Device: h.Keys, Others: 2, Left: 2}) {
		t.Error("the app doesn't say that too few people are left:", w)
	}
	// Nobody gets the right to open them alone with an own signature.
	me := func(c *text.ApprovalAccess) {
		p := x.Admin.AccessPerson
		p.Alone = true
		c.People = []text.AccessPerson{p}
	}
	if _, err := x.next(x.Step(t, x.Admin, me)); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("anna proposes it for herself:", err)
	}
	x.Next(t, x.Step(t, third, me))
	if _, err := x.next(x.Answer(t, x.Admin, x.List.Number, true)); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("anna agrees to it for herself:", err)
	}
}

// The app shows everything that a change does, or nobody signs it.
func TestFacts(t *testing.T) {
	x := newCompany(t)
	give, take := x.all(t)
	for _, c := range []struct {
		more bool
		list changes
	}{{true, give}, {false, take}} {
		for name, change := range c.list {
			facts, err := x.List.Facts(changed(x.List, change), x.entry)
			if err != nil || len(facts) == 0 {
				t.Errorf("%s: %v, %v", name, facts, err)
			}
			if more := slices.ContainsFunc(facts, func(f access.Fact) bool { return f.More && f.What != access.FactRecordingsKey }); more != c.more {
				t.Errorf("%s: %+v", name, facts)
			}
		}
	}
	further := x.Person(t, "peter")
	for name, c := range map[string]struct {
		change func(*text.ApprovalAccess)
		want   []access.Fact
	}{
		"a right and less of it": {func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID, Kinds: []string{text.SessionWatch, text.SessionScreen}}}
		}, []access.Fact{{What: access.FactRight, More: true, Who: "Technicians", Role: true, Group: "Servers", Kinds: []string{text.SessionScreen}},
			{What: access.FactRight, Who: "Technicians", Role: true, Group: "Servers", Kinds: []string{text.SessionTerminal}}}},
		"a new key in place of a lost one": {give["another key"], []access.Fact{{What: access.FactKey, More: true, Who: "peter", Code: "new"}, {What: access.FactKey, Who: "peter", Code: "old"}}},
		"a device under another name": {give["a device under another name"], []access.Fact{{What: access.FactDevice, More: true, Name: "SRV-DB02", Was: "SRV-DB01", Group: "Servers", WasGroup: "Servers",
			Code: text.ShortCode(x.List.Devices[0].Keys)}}},
		"a critical device": {give["a critical device"], []access.Fact{{What: access.FactCritical, More: true, Name: "SRV-DB01", Group: "Servers", Code: text.ShortCode(x.List.Devices[0].Keys), Others: 1}}},
	} {
		facts, err := x.List.Facts(changed(x.List, c.change), x.entry)
		for i, f := range c.want { // the codes are those that the owner of the key reads out
			switch f.Code {
			case "new":
				c.want[i].Code = facts[i].Code
			case "old":
				c.want[i].Code = vectors.Must(x.peter.Code())
			}
		}
		if err != nil || !reflect.DeepEqual(facts, c.want) {
			t.Errorf("%s:\n%+v, not\n%+v, %v", name, facts, c.want, err)
		}
	}
	for name, change := range (changes{
		"a mark that names another device in between": func(c *text.ApprovalAccess) {
			c.Critical = []text.AccessCritical{{Device: x.List.Devices[0].Keys, Through: text.Hash{1}, Others: 1}}
		},
		"an unknown device": func(c *text.ApprovalAccess) {
			c.Devices = []text.AccessDeviceHash{{Keys: text.Hash{7}, Entry: text.Hash{7}}}
		},
		"an unknown right": func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID, Kinds: []string{"everything"}}}
		},
		"a member nobody knows": func(c *text.ApprovalAccess) {
			c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"id-x"}}}
		},
		"another own key of a person": func(c *text.ApprovalAccess) { // for which the server could have the private half
			p := x.peter.AccessPerson
			p.HPKE = further.HPKE
			c.People = []text.AccessPerson{p}
		},
		"another own key beside something else": func(c *text.ApprovalAccess) {
			p := x.peter.AccessPerson
			p.HPKE, p.Manages = further.HPKE, true
			c.People = []text.AccessPerson{p}
		},
	}) {
		if facts, err := x.List.Facts(changed(x.List, change), x.entry); !errors.Is(err, access.ErrNotShown) {
			t.Errorf("%s: %+v, %v", name, facts, err)
		}
	}
	device := vectors.Must(text.Bytes(x.d.door.Device))
	if e, err := access.EntryOf(x.List.MainKey, x.List.Devices[0], device); err != nil || e.Name != "SRV-DB01" {
		t.Error(e, err)
	}
	if _, err := access.EntryOf(x.List.MainKey, text.AccessDeviceHash{Keys: x.List.Devices[0].Keys, Entry: text.Hash{1}}, device); err == nil {
		t.Error("another entry than the one in the list has a name")
	}
}

// A phone takes a phone away, and nothing else.
func TestPhoneSignsOnlyLess(t *testing.T) {
	x := newCompany(t)
	give, take := x.all(t)
	for name, change := range give {
		if _, err := x.List.ForPhone(changed(x.List, change)); !errors.Is(err, approval.ErrNotOnPhone) {
			t.Errorf("giving %s on the phone: %v", name, err)
		}
	}
	for name, change := range take {
		if _, err := x.List.ForPhone(changed(x.List, change)); (err == nil) != (name == "a phone") {
			t.Errorf("taking away %s on the phone: %v", name, err)
		}
	}
	for name, change := range take {
		if name == "a phone" || name == "the only key" || name == "may confirm" { // these are about a person, too
			continue
		}
		both := func(c *text.ApprovalAccess) { change(c); take["a phone"](c) }
		if _, err := x.List.ForPhone(changed(x.List, both)); !errors.Is(err, approval.ErrNotOnPhone) {
			t.Errorf("a phone and %s: %v", name, err)
		}
	}
	x.Next(t, x.Step(t, x.Admin, give["a device"]))
	if _, err := x.List.ForPhone(x.List.Answer(x.List.Number, true, 1)); !errors.Is(err, approval.ErrNotOnPhone) {
		t.Error("a yes on the phone:", err)
	}
}

// When somebody loses the right to see recordings, there is a new key. The older ones hang on it, and all of them on the
// recovery file.
func TestRecordingsKey(t *testing.T) {
	s := waytest.New(t)
	x := &company{Access: s.Access(t), s: s}
	first := vectors.Must(appside.OpenRecordings(x.List, x.Admin.AccessPerson, x.Admin.Private, x.Setup.Recordings))
	x.peter = x.Person(t, "peter")
	x.peter.Recordings = true
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{x.peter.AccessPerson} }))

	// Whoever doesn't see recordings takes the right away. The next one who does is told that a new key is due.
	out := func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(x.peter.ID)} }
	if l, err := x.next(x.Step(t, x.Second, out)); err != nil || !l.OldKey {
		t.Error("nobody says that somebody else still knows the key:", err)
	}
	keys := []lockKey{first}
	a := papers.Access{Recordings: x.Setup.Recordings, Recovery: x.Setup.Recovery} // what an honest server keeps for anna, and for the recovery file
	open := func(a papers.Access) []appside.Key {
		return appside.AllRecordings(x.List, x.Admin.AccessPerson, x.Admin.Private, a)
	}
	for range 2 {
		c := x.List.Change(uint64(time.Now().Unix()))
		if _, ok := x.List.Person(x.peter.ID); ok {
			out(&c)
		}
		var n papers.NewStep
		if err := vectors.Must(appside.NewRecordingsKey(x.List, &c))(open(a), &n); err != nil {
			t.Fatal(err)
		}
		c, err := x.List.ToSign(c)
		if err != nil || c.Waits {
			t.Fatal("it waits:", err)
		}
		if _, err := x.next(x.Signed(t, x.Second, c)); !errors.Is(err, access.ErrNotAllowed) {
			t.Error("somebody who sees no recordings makes their key:", err)
		}
		x.Next(t, x.Signed(t, x.Admin, c))
		if x.List.OldKey || len(n.Recordings) != 1 || len(n.Older) != 1 {
			t.Error("the new key isn't for exactly those who see recordings, or with more than the one before:", len(n.Recordings), len(n.Older))
		}
		now := vectors.Must(appside.OpenRecordings(x.List, x.Admin.AccessPerson, x.Admin.Private, n.Recordings[x.Admin.ID]))
		o := n.Older[0]
		o.Mine, o.Recovery = a.Recordings, a.Recovery
		a.Older, a.Recordings, a.Recovery = append(a.Older, o), n.Recordings[x.Admin.ID], n.Recovery
		keys = append([]lockKey{now}, keys...)
	}
	check := func(got []appside.Key, want ...lockKey) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%d keys, not %d", len(got), len(want))
		}
		for i, k := range got {
			if k.Viewers.Key != lock.Public(want[i]) || lock.Public(k.Private) != k.Viewers.Key || k.Viewers.MainKey != x.List.MainKey {
				t.Error("another key than the one before")
			}
		}
	}
	// Whoever gives up his own right may make the new key, but knows it then. So the next one who sees them makes another one.
	x.peter.Recordings, x.peter.Manages = true, true
	b := *x.Access
	b.Add(t, b.Step(t, b.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{x.peter.AccessPerson} }))
	own := b.List.Change(uint64(time.Now().Unix()))
	me := x.peter.AccessPerson
	me.Recordings = false
	own.People = []text.AccessPerson{me}
	vectors.Must(appside.NewRecordingsKey(b.List, &own))
	if b.Next(t, b.Signed(t, x.peter, vectors.Must(b.List.ToSign(own)))); !b.List.OldKey {
		t.Error("nobody says that whoever sees no recordings any more has made their key")
	}
	own = b.List.Change(uint64(time.Now().Unix()))
	vectors.Must(appside.NewRecordingsKey(b.List, &own))
	if b.Next(t, b.Signed(t, b.Admin, vectors.Must(b.List.ToSign(own)))); b.List.OldKey {
		t.Error("a new key is due for ever")
	}
	// A new key waits, because the change gives something, too. It was locked for those who saw recordings then, so
	// it falls when somebody comes or goes.
	for what, change := range map[string]func(*text.ApprovalAccess){
		"somebody new":       func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{x.peter.AccessPerson} },
		"nobody who sees it": func(c *text.ApprovalAccess) { p := x.Person(t, "jana").AccessPerson; c.People = []text.AccessPerson{p} },
	} {
		b := *x.Access
		c := b.List.Change(uint64(time.Now().Unix()))
		c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "New"}}
		vectors.Must(appside.NewRecordingsKey(b.List, &c))
		c = vectors.Must(b.List.ToSign(c))
		b.Next(t, b.Signed(t, b.Admin, c))
		b.Next(t, b.Step(t, b.Admin, change))
		b.Next(t, b.Answer(t, b.Second, b.List.Number, true))
		if falls := len(b.List.Waiting) == 0; falls != (what == "somebody new") {
			t.Errorf("%s: it has fallen: %v", what, falls)
		}
	}
	check(open(a), keys...)
	recovery := func(m appside.MainKey, a papers.Access) []appside.Key {
		return vectors.Must(appside.AllRecovery(x.List, m, a))
	}
	check(recovery(s.Secret(), a), keys...)
	check(recovery(appside.NewMainKey(), a))
	check(appside.AllRecordings(x.List, x.peter.AccessPerson, x.peter.Private, a)) // whoever was taken out

	// Somebody who sees recordings has locked rubbish beside the newest key, for everybody. What was recorded before still
	// opens, and whoever makes the next key locks all of it for that one: also for those who come later.
	rubbish := papers.Bytes("rubbish")
	spoiled := papers.Access{Recordings: rubbish, Recovery: rubbish, Older: slices.Clone(a.Older)}
	spoiled.Older[1].Box = rubbish
	check(open(spoiled), keys[1:]...)
	check(recovery(s.Secret(), spoiled), keys[1:]...)
	c := x.List.Change(uint64(time.Now().Unix()))
	var n papers.NewStep
	if err := vectors.Must(appside.NewRecordingsKey(x.List, &c))(open(spoiled), &n); err != nil {
		t.Fatal(err)
	}
	x.Next(t, x.Signed(t, x.Admin, vectors.Must(x.List.ToSign(c))))
	later := papers.Access{Recordings: n.Recordings[x.Admin.ID], Older: slices.Concat(spoiled.Older, []papers.OlderKey{{Key: a.Older[1].Key, Box: rubbish}}, n.Older)}
	for i := range later.Older {
		later.Older[i].Mine = nil
	}
	now := vectors.Must(appside.OpenRecordings(x.List, x.Admin.AccessPerson, x.Admin.Private, n.Recordings[x.Admin.ID]))
	check(open(later), append([]lockKey{now}, keys[1:]...)...)
	later.Older = later.Older[:3] // and if the server leaves something out, that is closed and nothing else
	check(open(later), now)
}
