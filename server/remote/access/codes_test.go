package access_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// withCodes is a company in which nobody has a security key: anna, with two people also second, may confirm, and peter works.
func withCodes(t *testing.T, oneAdmin bool) *opening {
	s := waytest.New(t)
	x := &opening{company: filled(t, s, s.Codes(t, oneAdmin))}
	x.app, x.keys = s.App("PC-TEST")
	return x
}

func criticalMark(d text.AccessDeviceHash, others uint64) func(*text.ApprovalAccess) {
	return func(c *text.ApprovalAccess) {
		c.Critical = []text.AccessCritical{{Device: d.Keys, Through: d.Keys, Others: others}}
	}
}

func withComputer(p text.AccessPerson, c *text.AccessComputer) func(*text.ApprovalAccess) {
	return func(change *text.ApprovalAccess) {
		p.Computers = append(slices.Clone(p.Computers), *c)
		change.People = []text.AccessPerson{p}
	}
}

// Whoever has no security key does everything that others do, in both choices of the company. What gives something needs as many signatures.
func TestCodes(t *testing.T) {
	for _, oneAdmin := range []bool{true, false} {
		x := withCodes(t, oneAdmin)
		if oneAdmin {
			mila := x.OnComputer(t, "mila")
			mila.Manages = true
			x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{mila.AccessPerson} }))
			x.Second = mila // for what takes something from her
		}
		give, take := x.all(t)
		for name, change := range give {
			c := changed(x.List, change)
			if name == "a critical device" || name == "alone" {
				continue // TestCodesAndCritical, and with one admin there is none
			}
			needs := x.List.Needs(c)
			if _, err := x.List.ToSign(c); err != nil {
				t.Errorf("one admin %v, giving %s: %v", oneAdmin, name, err)
				continue
			}
			want := x.List.With(c).ApprovalAccess
			l := x.Would(t, x.Step(t, x.Admin, change))
			if want.Number, want.Made = l.Number, l.Made; len(l.Waiting) != 0 || !reflect.DeepEqual(l.ApprovalAccess, want) {
				t.Errorf("one admin %v, giving %s: another list", oneAdmin, name)
			}
			if needs > 1 {
				if l, err := x.next(x.Step(t, x.Admin, change)); err != nil || len(l.Waiting) != 1 || !slices.Equal(l.Waiting[0].Code, []bool{true}) || !reflect.DeepEqual(l.People, x.List.People) {
					t.Errorf("one admin %v, giving %s with one signature: %v", oneAdmin, name, err)
				}
			}
		}
		for name, change := range take {
			if l, err := x.next(x.Step(t, x.Admin, change)); err != nil || len(l.Waiting) != 0 {
				t.Errorf("one admin %v, taking away %s: %v", oneAdmin, name, err)
			}
		}
		// A connection opens by the signature of the computer, and nothing else passes for it.
		k := x.ticket(x.Admin, "")
		if o, err := x.open(k, x.Admin.Sign(t, access.Connection(k))); err != nil || !x.List.Counts(x.Admin.ID, o.By.Key) || x.List.Still(o.By, vectors.Must(access.PlaceOf(x.d.door.Device)), text.SessionTerminal) != nil {
			t.Error("a terminal with a code:", err)
		}
		other := x.ticket(x.Admin, "")
		stranger := x.OnComputer(t, "anna") // a computer of hers that nobody has let in
		k = x.ticket(x.Admin, "")
		mine := x.Admin.Sign(t, access.Connection(k))
		both := mine
		both.KeyID = both.Computer.ID
		for name, c := range map[string]struct {
			yes  papers.Approval
			want error
		}{
			"for another connection":      {x.Admin.Sign(t, access.Connection(other)), approval.ErrSignature},
			"of a computer that isn't in": {stranger.Sign(t, access.Connection(k)), approval.ErrUnknownKey},
			"as a security key":           {papers.Approval{KeyID: mine.Computer.ID, AuthData: papers.Bytes{1}, Signature: mine.Computer.Signature}, approval.ErrUnknownKey},
			"as two kinds at once":        {both, errAny},
		} {
			_, err := x.List.Approved(x.Policy, x.Admin.AccessPerson, access.Connection(k), c.yes)
			if err == nil || c.want != errAny && !errors.Is(err, c.want) {
				t.Errorf("a signature %s: %v", name, err)
			}
		}
		// It keeps its meaning in the file.
		waits := vectors.Must(x.next(x.Step(t, x.Admin, withComputer(x.Admin.AccessPerson, stranger.OnComputer))))
		var again access.List
		if err := json.Unmarshal(vectors.Must(json.Marshal(waits)), &again); err != nil || !reflect.DeepEqual(again, waits) || !again.Waiting[0].Code[0] {
			t.Error("the list after a new start is another one:", err)
		}
	}
}

// The company forbids it with one person, at once, and then no computer counts any more. Back needs the second look or two people, and none comes
// back by itself. Nobody forbids it as long as no security key is there that confirms and sees recordings.
func TestForbidCodes(t *testing.T) {
	x := withCodes(t, true)
	set := func(on bool) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { s := *x.List.Settings; s.Codes = on; c.Settings = &s }
	}
	if _, err := x.next(x.Step(t, x.Admin, set(false))); err == nil {
		t.Fatal("nobody can confirm anything any more")
	}
	key := x.Person(t, "anna") // the same person gets a security key
	me := x.Admin.AccessPerson
	me.Keys = key.Keys
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{me} }))
	if key.AccessPerson = me; x.List.Needs(changed(x.List, set(false))) != 1 {
		t.Fatal("one person isn't enough")
	}
	k := x.ticket(x.Admin, "")
	opened, err := x.open(k, x.Admin.Sign(t, access.Connection(k)))
	if err != nil {
		t.Fatal(err)
	}
	early := x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "Late"}} })
	facts, err := x.List.Facts(changed(x.List, set(false)), x.entry)
	if want := []access.Fact{{What: access.FactComputer, Who: "anna", Name: "PC-anna"}, {What: access.FactCodes}}; err != nil || len(facts) != 2 || facts[0].Name != want[0].Name || facts[0].What != want[0].What || facts[1].What != want[1].What || facts[0].More || facts[1].More {
		t.Errorf("%+v, %v", facts, err)
	}
	x.Next(t, x.Step(t, key, set(false)))
	if p, _ := x.List.Person(me.ID); len(p.Computers) != 0 {
		t.Fatal("the computer is still there")
	}
	if err := x.List.Still(opened.By, vectors.Must(access.PlaceOf(x.d.door.Device)), text.SessionTerminal); !errors.Is(err, access.ErrKeyGone) {
		t.Error("the open terminal goes on:", err)
	}
	k = x.ticket(x.Admin, "")
	if _, err := x.open(k, x.Admin.Sign(t, access.Connection(k))); !errors.Is(err, approval.ErrUnknownKey) {
		t.Error("the computer opens a terminal:", err)
	}
	if _, err := x.next(early); err == nil {
		t.Error("the computer signs a step")
	}
	if _, err := x.next(x.Step(t, key, withComputer(key.AccessPerson, x.Admin.OnComputer))); err == nil {
		t.Error("a computer comes in although the company forbids it")
	}
	if n := x.List.Needs(changed(x.List, set(true))); n != 2 {
		t.Errorf("to allow it again needs %d signatures", n)
	}
	x.Second = key
	x.Add(t, x.Step(t, key, set(true)))
	if p, _ := x.List.Person(me.ID); !x.List.Settings.Codes || len(p.Computers) != 0 {
		t.Error("the computer came back by itself")
	}
}

// For everything about critical devices only security keys count. anna and second have both, dora has only a code, and she may confirm.
func TestCodesAndCritical(t *testing.T) {
	x := newOpening(t)
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { s := *x.List.Settings; s.Codes = true; c.Settings = &s }))
	pc := x.OnComputer(t, "anna")
	x.Add(t, x.Step(t, x.Admin, withComputer(x.Admin.AccessPerson, pc.OnComputer)))
	x.Admin.AccessPerson, _ = x.List.Person(x.Admin.ID)
	pc.AccessPerson = x.Admin.AccessPerson
	dora := x.OnComputer(t, "dora")
	dora.Manages = true
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{dora.AccessPerson} }))
	x.scanner(t)
	device, now := x.List.Devices[0], x.List

	// Three people may confirm, but only two of them could agree to a connection.
	if _, err := x.List.ToSign(changed(x.List, criticalMark(device, 2))); !errors.Is(err, access.ErrTooFew) {
		t.Error("a mark for which two others are too few with a security key:", err)
	}
	if _, err := x.next(x.Step(t, dora, criticalMark(device, 1))); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("a code marks a device:", err)
	}
	mark := x.Step(t, x.Admin, criticalMark(device, 1))
	x.Next(t, mark)
	if _, err := x.next(x.Answer(t, dora, x.List.Number, true)); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("a code agrees to a mark:", err)
	}
	if w := x.List.Waiting[0]; x.List.WaitsFor(dora.ID, w) || !x.List.WaitsFor(x.Second.ID, w) {
		t.Error("the mark waits for somebody who can't sign it")
	}

	// The order that the attack has found: a change waits with the signature of a code, then a device becomes critical. The change would loosen
	// that one, and the second signature would make it count.
	x.List = now
	eve := x.Person(t, "eve")
	eve.Manages = true
	x.Next(t, x.Step(t, dora, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} }))
	number := x.List.Number
	x.Add(t, x.Step(t, x.Admin, criticalMark(device, 1)))
	if len(x.List.Waiting) != 0 {
		t.Error("a change that was signed with a code still waits after a device was marked")
	}
	if _, err := x.next(x.Answer(t, x.Second, number, true)); !errors.Is(err, access.ErrGone) {
		t.Error("it counts with one security key:", err)
	}
	loosens := map[string]func(*text.ApprovalAccess){
		"no mark any more":        criticalMark(device, 0),
		"somebody else may agree": func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} },
		"the device goes":         func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(device.Keys)} },
		"files without a check": func(c *text.ApprovalAccess) {
			s := *x.List.Settings
			s.Checked, c.Gone = false, []string{access.DeviceName(x.List.Devices[1].Keys)}
			c.Settings = &s
		},
		"files that nobody could check": func(c *text.ApprovalAccess) {
			g := x.List.Groups[0]
			g.Unscanned = true
			c.Groups = []text.AccessGroup{g}
		},
		"a key for one who may agree": func(c *text.ApprovalAccess) {
			p := dora.AccessPerson
			p.Keys = eve.Keys
			c.People = []text.AccessPerson{p}
		},
	}
	for name, change := range loosens {
		for who, by := range map[string]waytest.Person{"dora": dora, "anna, who also has a key,": pc} {
			if _, err := x.next(x.Step(t, by, change)); !errors.Is(err, access.ErrOnlyKey) {
				t.Errorf("%s: %s signs with a code: %v", name, who, err)
			}
		}
		if _, err := x.next(x.Step(t, x.Admin, change)); err != nil {
			t.Errorf("%s: with a security key: %v", name, err)
		}
	}
	// Whatever isn't about it goes on as before.
	x.Add(t, x.Step(t, dora, func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{7}, Name: "Laptops"}} }))

	// Nobody opens it, watches it or agrees with a code.
	const why = "The database is full"
	k := x.ticket(x.Admin, why)
	v := access.Connection(k)
	if _, err := x.open(k, pc.Sign(t, v), x.Second.Sign(t, v)); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("anna opens it with a code:", err)
	}
	k = x.ticket(x.Admin, why)
	v = access.Connection(k)
	if _, err := x.List.Agreed(x.Policy, vectors.Must(access.PlaceOf(x.d.door.Device)), v, dora.Sign(t, v)); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("dora agrees with a code:", err)
	}
	if _, err := x.open(k, x.Admin.Sign(t, v), dora.Sign(t, v)); !errors.Is(err, access.ErrOthers) {
		t.Error("her code counts as the yes of somebody else:", err)
	}
	k = x.ticket(x.Admin, "")
	k.Kind, k.Watched = text.SessionWatch, &text.ID{7}
	if _, err := x.open(k, pc.Sign(t, access.Connection(k))); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("anna watches it with a code:", err)
	}
	// What was open when the device was marked ends.
	place := access.Place{Keys: device.Keys, Group: x.Group.ID}
	by := access.By{AccessPerson: x.Admin.AccessPerson, Key: text.Hash(pc.Sign(t, v).Computer.ID)}
	if err := x.List.Still(by, place, text.SessionWatch); !errors.Is(err, access.ErrOnlyKey) {
		t.Error("a live view with a code goes on:", err)
	}
	// Whoever gives the last security key back that could agree is warned.
	second, _ := x.List.Person(x.Second.ID)
	laptop := x.OnComputer(t, "second")
	x.Add(t, x.Step(t, x.Admin, withComputer(second, laptop.OnComputer)))
	second, _ = x.List.Person(x.Second.ID)
	second.Keys = nil
	c := changed(x.List, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{second} })
	if w := x.List.Warnings(c); len(w) != 1 || w[0].What != access.WarnFew || w[0].Left != 1 {
		t.Errorf("only one person is left who could agree: %+v", w)
	}
}

// What is locked for a computer opens there and nowhere else, and only as the own key that the list names.
func TestLockedForComputer(t *testing.T) {
	x := withCodes(t, true)
	me, _ := x.List.Person(x.Admin.ID)
	_, id, ok := x.Admin.On.Of(me)
	if !ok {
		t.Fatal("the computer doesn't find itself")
	}
	locked := x.Setup.Locked
	own, err := x.Admin.On.Open(x.List, locked, id, *me.HPKE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appside.OpenRecordings(x.List, me, own, x.Setup.Recordings); err != nil {
		t.Error(err)
	}
	if _, err := x.OnComputer(t, "anna").On.Open(x.List, locked, id, *me.HPKE); err == nil {
		t.Error("another computer opens it")
	}
	if _, err := x.Admin.On.Open(x.List, locked, id, *x.peter.HPKE); err == nil {
		t.Error("it passes for another own key")
	}
}
