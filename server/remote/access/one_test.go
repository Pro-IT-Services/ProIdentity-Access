package access_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// oneAdmin is a company in which anna is enough for every change. mila may confirm, too, and peter works.
func oneAdmin(t *testing.T) (x *company, mila waytest.Person) {
	s := waytest.New(t)
	x = filled(t, s, s.OneAdmin(t))
	return x, x.manager(t, "mila")
}

func (x *company) choose(oneAdmin bool) func(*text.ApprovalAccess) {
	return func(c *text.ApprovalAccess) { x.List.Choose(c, oneAdmin) }
}

// With one admin every change counts with one touch. Only a new security key or phone, or somebody else who may confirm, needs a second look,
// and nobody without the right to confirm gives anything.
func TestOneAdmin(t *testing.T) {
	x, mila := oneAdmin(t)
	x.Second = mila // for what takes something from her
	give, take := x.all(t)
	twice := []string{"a person", "a further key", "another key", "a phone", "phones", "may confirm", "more and less"}
	for name, change := range give {
		if name == "a critical device" || name == "alone" {
			if _, err := x.List.ToSign(changed(x.List, change)); !errors.Is(err, access.ErrOneAdmin) {
				t.Errorf("%s with one admin: %v", name, err)
			}
			if _, err := x.next(x.Step(t, x.Admin, change)); !errors.Is(err, access.ErrOneAdmin) {
				t.Errorf("%s with one admin counts: %v", name, err)
			}
			continue
		}
		again := slices.Contains(twice, name)
		if c, err := x.List.ToSign(changed(x.List, change)); err != nil || c.Waits != again {
			t.Errorf("giving %s: it waits: %v, %v", name, c.Waits, err)
		}
		if l, err := x.next(x.Step(t, x.peter, change)); err == nil && len(l.Waiting) != 1 {
			t.Errorf("giving %s: somebody who may not confirm does it alone", name)
		}
		want := x.List.With(changed(x.List, change)).ApprovalAccess
		l, err := x.next(x.Signed(t, x.Admin, changed(x.List, change)))
		if again {
			if !errors.Is(err, access.ErrNotAllowed) {
				t.Errorf("giving %s: one touch is enough: %v", name, err)
			}
			l, err = x.next(x.Step(t, x.Admin, change))
			if err != nil || len(l.Waiting) != 1 || !reflect.DeepEqual(l.People, x.List.People) || !l.WaitsFor(x.Admin.ID, l.Waiting[0]) || !l.WaitsFor(mila.ID, l.Waiting[0]) || l.WaitsFor(x.peter.ID, l.Waiting[0]) {
				t.Errorf("giving %s: %v, %+v", name, err, l.Waiting)
				continue
			}
			y := *x.Access
			y.List = l
			if _, _, err := access.Next(x.s.Server.MainKey, &l, y.Answer(t, x.peter, l.Number, true)); !errors.Is(err, access.ErrNotAllowed) {
				t.Errorf("giving %s: somebody who may not confirm agrees: %v", name, err)
			}
			if _, _, err := access.Next(x.s.Server.MainKey, &l, y.Answer(t, mila, l.Number, true)); err != nil {
				t.Errorf("giving %s: mila agrees: %v", name, err)
			}
			l, _, err = access.Next(x.s.Server.MainKey, &l, y.Answer(t, x.Admin, l.Number, true))
		}
		if want.Number, want.Made = l.Number, l.Made; err != nil || len(l.Waiting) != 0 || !reflect.DeepEqual(l.ApprovalAccess, want) {
			t.Errorf("giving %s: %v, or the list is another one", name, err)
		}
	}
	for name, change := range take {
		if l, err := x.next(x.Step(t, x.Admin, change)); err != nil || len(l.Waiting) != 0 {
			t.Errorf("taking away %s: %v", name, err)
		}
	}
	// Somebody who works adds a further key: it waits for an admin, and one touch of that one is enough.
	x.Next(t, x.Step(t, x.peter, give["a further key"]))
	if _, err := x.next(x.Answer(t, x.peter, x.List.Number, true)); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("peter agrees to his own key:", err)
	}
	x.Next(t, x.Answer(t, x.Admin, x.List.Number, true))
	if p, _ := x.List.Person(x.peter.ID); len(p.Keys) != 2 {
		t.Error("peter's key doesn't count")
	}
	// An admin takes himself what he lacks for some hours, because he could also give it to himself for good.
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Limited = []text.AccessLimited{{Person: x.Admin.ID, Device: x.List.Devices[0].Keys, Kinds: []string{text.SessionVNC}, Until: c.Made + 3600}}
	}))
}

// Whatever a person can get is a new hand, until somebody has named it as harmless: a later field needs the second look, too.
func TestNewHands(t *testing.T) {
	x, _ := oneAdmin(t)
	harmless := []string{"Username", "Name", "Recordings"}
	other := x.Person(t, "eve")
	other.Phones = []text.AccessPhone{{User: "peter", Organisation: "o", Key: vectors.Pair("another phone").Classic}}
	other.Computers = []text.AccessComputer{{Name: "PC"}}
	other.Name, other.Manages, other.Recordings, other.Alone = &other.Username, true, true, true
	before, _ := x.List.Person(x.peter.ID)
	for i := range reflect.TypeFor[text.AccessPerson]().NumField() {
		p, name := before, reflect.TypeFor[text.AccessPerson]().Field(i).Name
		if name == "ID" {
			continue
		}
		reflect.ValueOf(&p).Elem().Field(i).Set(reflect.ValueOf(other.AccessPerson).Field(i))
		if reflect.DeepEqual(p, before) {
			t.Errorf("nothing is tried for %s", name)
		}
		want := 2
		if slices.Contains(harmless, name) {
			want = 1
		}
		if n := x.List.Needs(changed(x.List, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{p} })); n != want {
			t.Errorf("another %s needs %d touches, expected %d", name, n, want)
		}
	}
	p := before // his phone was there already
	p.Phones = slices.Clone(p.Phones)
	p.Phones[0].Compared = true
	if n := x.List.Needs(changed(x.List, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{p} })); n != 1 {
		t.Error("a code that was compared later needs a second look")
	}
}

// One person chooses two people. Back need two, or the main key, and nobody shows anybody the list from before.
func TestChoose(t *testing.T) {
	x, mila := oneAdmin(t)
	before := x.List
	group := func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "PCs"}} }
	early := x.Step(t, x.Admin, group)
	old := x.s.Whole(t, x.List.ApprovalAccess)
	if _, err := x.next(x.Step(t, x.peter, x.choose(false))); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("somebody who may not confirm chooses:", err)
	}
	x.Next(t, x.Step(t, x.Admin, x.choose(false)))
	if x.List.Settings.OneAdmin || !x.List.Two {
		t.Fatal("one touch doesn't switch to two people")
	}
	if facts, err := before.Facts(changed(before, x.choose(false)), x.entry); err != nil || !reflect.DeepEqual(facts, []access.Fact{{What: access.FactOneAdmin}}) {
		t.Errorf("%+v, %v", facts, err)
	}
	for what, step := range map[string]papers.Step{"a step from before": early, "a whole list from before": old} {
		if _, err := x.next(step); !errors.Is(err, access.ErrNotNext) {
			t.Errorf("%s counts: %v", what, err)
		}
	}
	if c, err := x.List.ToSign(changed(x.List, group)); err != nil || !c.Waits {
		t.Error("one person goes on alone:", err)
	}
	if _, err := x.next(x.Signed(t, x.Admin, changed(x.List, x.choose(true)))); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("one of two chooses one admin:", err)
	}

	// anna proposes it, and says yes herself. Then mila does. What else waits has been signed under the other choice.
	x.Second = mila
	x.mark(t, 1)
	if _, err := x.List.ToSign(changed(x.List, func(c *text.ApprovalAccess) { x.List.Choose(c, true); c.Critical = nil })); !errors.Is(err, access.ErrOneAdmin) {
		t.Error("the mark of a critical device stays:", err)
	}
	x.Next(t, x.Step(t, x.Admin, group))
	x.Next(t, x.Step(t, x.Admin, x.choose(true)))
	number := x.List.Number
	if _, err := x.next(x.Answer(t, x.Admin, number, true)); !errors.Is(err, access.ErrNotAllowed) {
		t.Error("the same person twice is two people:", err)
	}
	x.Next(t, x.Answer(t, mila, number, true))
	if !x.List.Settings.OneAdmin || x.List.Two || len(x.List.Critical) != 0 || len(x.List.Waiting) != 0 {
		t.Errorf("back with two: %+v", x.List)
	}
	var again access.List
	if err := json.Unmarshal(vectors.Must(json.Marshal(x.List)), &again); err != nil || !again.Settings.OneAdmin || again.Two {
		t.Error("the file forgets the choice:", err)
	}

	// Where three have to sign a loosening, three have to choose one admin.
	x.Next(t, x.Step(t, x.Admin, x.choose(false)))
	x.manager(t, "dora")
	x.mark(t, 2)
	if n := x.List.Needs(changed(x.List, x.choose(true))); n != 3 {
		t.Errorf("%d people take the mark away", n)
	}
}

// One of two takes the other one out, to be the only one who decides. Only the main key helps him.
func TestOneOfTwoStaysAlone(t *testing.T) {
	x := newCompany(t)
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(x.Second.ID)} }))
	if _, err := x.List.ToSign(changed(x.List, x.choose(true))); !errors.Is(err, access.ErrTooFew) {
		t.Error("the app asks for a touch:", err)
	}
	for _, waits := range []bool{false, true} {
		c := changed(x.List, x.choose(true))
		c.Waits = waits
		if _, err := x.next(x.Signed(t, x.Admin, c)); err == nil {
			t.Error("whoever has taken the other one out chooses one admin")
		}
	}
	x.Next(t, x.s.Whole(t, x.List.With(changed(x.List, x.choose(true))).ApprovalAccess))
	x.Second = x.Admin
	x.manager(t, "mila") // a colleague may come at any time, without root
	bad := x.List.ApprovalAccess
	bad.Critical = []text.AccessCritical{{Device: bad.Devices[0].Keys, Through: bad.Devices[0].Keys, Others: 1}}
	if _, err := x.next(x.s.Whole(t, bad)); !errors.Is(err, access.ErrOneAdmin) {
		t.Error("a critical device with one admin:", err)
	}
	// Alone again: without a colleague nobody chooses two people but with the recovery file. Then the second one comes as at the beginning.
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("id-mila")} }))
	if _, err := x.List.ToSign(changed(x.List, x.choose(false))); !errors.Is(err, access.ErrTooFew) {
		t.Error("the app asks for a touch for two people, but there is only one:", err)
	}
	if _, err := x.next(x.Signed(t, x.Admin, changed(x.List, x.choose(false)))); !errors.Is(err, access.ErrTooFew) {
		t.Error("two people, but there is only one:", err)
	}
	x.Next(t, x.s.Whole(t, x.List.With(changed(x.List, x.choose(false))).ApprovalAccess))
	dora := x.Person(t, "dora")
	dora.Manages = true
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{dora.AccessPerson} }))
	if !x.List.Two || len(x.List.Waiting) != 0 {
		t.Error("the second one doesn't come")
	}
}
