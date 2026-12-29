package access_test

import (
	"errors"
	"slices"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

func (x *company) scanner(t *testing.T) (*device, text.Hash) {
	d := &device{name: "SCAN-01"}
	d.Way, d.keys = x.s.Agent()
	entry := x.Access.Scanner(t, d.name, d.keys)
	d.door = access.Door{Policy: x.Policy, Working: x.d.door.Working, Self: d.Self.ID, List: x.List, Device: vectors.Must(x.List.Device(entry))}
	return d, vectors.Must(text.Sum(d.keys))
}

func (x *company) place(t *testing.T) access.Place {
	return vectors.Must(access.PlaceOf(x.d.door.Device))
}

// What counts for files, before and after there is a scanner, and once the last one is gone.
func TestFilesRule(t *testing.T) {
	x := newCompany(t)
	at := x.place(t)
	copyTo := func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: x.Group.ID, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}}}
	}
	x.Add(t, x.Step(t, x.Admin, copyTo))
	is := func(what string, want scan.Rule, files bool) {
		t.Helper()
		if got := x.List.Files(at); got != want {
			t.Errorf("%s: rule %d instead of %d", what, got, want)
		}
		if got := x.List.Abilities(x.peter.ID, at, text.SessionTerminal, false); (len(got) > 0) != files {
			t.Errorf("%s: %q", what, got)
		}
	}
	unscanned := func(on bool) {
		t.Helper()
		x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			g := x.List.Groups[0]
			g.Unscanned = on
			c.Groups = []text.AccessGroup{g}
		}))
	}
	is("without a scanner", scan.Free, true)
	_, keys := x.scanner(t)
	if pair, ok := x.List.Scanner(keys); !ok || pair == (text.Pair{}) {
		t.Error("its keys aren't in the list")
	}
	if _, ok := x.List.Scanner(at.Keys); ok {
		t.Error("another device signs results")
	}
	is("with a scanner", scan.Only, true)
	unscanned(true)
	is("also those that couldn't be checked", scan.Noted, true)
	unscanned(false)
	// One person takes the scanner away, at once, and then nothing is copied. It doesn't switch the check off.
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(keys)} }))
	if len(x.List.Waiting) > 0 || len(x.List.Scanners) > 0 {
		t.Error("the scanner is still there")
	}
	is("the scanner is gone", scan.Only, true)
	off := func(c *text.ApprovalAccess) { s := *x.List.Settings; s.Checked = false; c.Settings = &s }
	if n := x.List.Needs(changed(x.List, off)); n != 2 {
		t.Errorf("%d people switch the check off", n)
	}
	x.Add(t, x.Step(t, x.Admin, off))
	is("switched off", scan.Free, true)
	x.mark(t, 1)
	is("critical, without a check", scan.Only, false)
	unscanned(true)
	is("critical, allowed without a check", scan.Free, true)
	unscanned(false)
	x.scanner(t)
	is("critical, with a scanner", scan.Only, true)
	x.manager(t, "mila")
	x.mark(t, 2)
	if n := x.List.Needs(changed(x.List, func(c *text.ApprovalAccess) {
		off(c)
		c.Gone = []string{access.DeviceName(vectors.Must(text.Sum(x.List.Scanners[0].KeyAgent)))}
	})); n != 3 {
		t.Errorf("%d people switch the check off beside a critical device that needs 2 others", n)
	}
}

// Two people let a scanner in, and both see what it is.
func TestScannerStep(t *testing.T) {
	x := newCompany(t)
	_, keys := x.s.Agent()
	d := text.AccessDevice{KeyAgent: keys, Name: "SCAN-01", Group: x.Group.ID, Compared: true}
	h := vectors.Must(access.HashOf(d))
	x.names[h] = access.Entry{Name: d.Name, Group: d.Group}
	add := func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h}; *c = x.List.AddScanner(*c, d) }
	if n := x.List.Needs(changed(x.List, add)); n != 2 {
		t.Errorf("%d people let one in", n)
	}
	facts, err := x.List.Facts(changed(x.List, add), x.entry)
	has := func(what string) bool {
		return slices.ContainsFunc(facts, func(f access.Fact) bool { return f.What == what && f.More })
	}
	if err != nil || !has(access.FactDevice) || !has(access.FactScanner) || !has(access.FactChecked) {
		t.Errorf("%+v, %v", facts, err)
	}
	x.names[h] = access.Entry{Name: d.Name, Group: d.Group, NotCompared: true}
	if _, err := x.List.Facts(changed(x.List, add), x.entry); !errors.Is(err, access.ErrNotShown) {
		t.Error("one whose code nobody has compared:", err)
	}
	for name, change := range (changes{
		"keys of no device":         func(c *text.ApprovalAccess) { add(c); c.Devices = nil },
		"nothing has to be checked": func(c *text.ApprovalAccess) { add(c); c.Settings = nil },
		"a critical one": func(c *text.ApprovalAccess) {
			add(c)
			c.Critical = []text.AccessCritical{{Device: h.Keys, Through: h.Keys, Others: 1}}
		},
	}) {
		if _, err := x.next(x.Step(t, x.Admin, change)); err == nil {
			t.Errorf("%s: it counts", name)
		}
	}
}

// With one admin one signature lets a scanner in, takes the last one out and switches the check off, with the code from the phone, too. Our server wants
// a fresh code for a scanner in any case: it is never one of the computers that an own installer brings.
func TestScannerOfOneAdmin(t *testing.T) {
	x := withCodes(t, true)
	_, keys := x.s.Agent()
	installer := text.ID{9}
	d := text.AccessDevice{KeyAgent: keys, Name: "SCAN-01", Group: x.Group.ID, Installer: &installer}
	h := vectors.Must(access.HashOf(d))
	beside := papers.NewStep{Devices: []papers.Bytes{vectors.Must(text.Bytes(d))}}
	add := func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h} }
	if !x.List.WithoutCode(changed(x.List, add), beside) {
		t.Error("an ordinary computer of an own installer needs a code")
	}
	scanner := func(c *text.ApprovalAccess) { add(c); *c = x.List.AddScanner(*c, d) }
	if x.List.WithoutCode(changed(x.List, scanner), beside) {
		t.Error("a scanner comes in without a code")
	}
	one := func(what string, change func(*text.ApprovalAccess), scanners int, checked bool) {
		t.Helper()
		c, err := x.List.ToSign(changed(x.List, change))
		if err != nil || c.Waits {
			t.Fatalf("%s: it waits: %v, %v", what, c.Waits, err)
		}
		if _, err := x.next(x.Signed(t, x.peter, c)); !errors.Is(err, access.ErrNotAllowed) {
			t.Errorf("%s: somebody who may not confirm: %v", what, err)
		}
		if x.Next(t, x.Signed(t, x.Admin, c)); len(x.List.Scanners) != scanners || x.List.Settings.Checked != checked {
			t.Errorf("%s: %d scanners, checked %v", what, len(x.List.Scanners), x.List.Settings.Checked)
		}
	}
	one("a scanner", scanner, 1, true)
	one("the last one goes", func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(h.Keys)} }, 0, true)
	one("no check any more", func(c *text.ApprovalAccess) { s := *x.List.Settings; s.Checked = false; c.Settings = &s }, 0, false)
}

// A scanner checks files of somebody who may copy, and opens nothing else, for nobody. Other devices never take a ticket for a scan.
func TestOpenScan(t *testing.T) {
	x := newCompany(t)
	d, _ := x.scanner(t)
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName(x.peter.ID), Group: x.Group.ID, Kinds: []string{text.SessionTerminal, text.AbilityCopyFrom}}}
	}))
	app, keys := x.s.App("PC-TEST")
	ticket := func(to *device, by waytest.Person) text.TicketSession {
		to.door.List = x.List
		id := papers.NewID()
		k := x.Access.Ticket(app, keys, by.AccessPerson, to.Way, to.name, to.keys, id, to.Give(id))
		k.Kind, k.For = text.SessionScan, &text.ID{7}
		return k
	}
	open := func(to *device, k text.TicketSession) error {
		_, err := to.door.OpenScan(&to.Values, k.Session, x.s.Sign(k))
		return err
	}
	k := ticket(d, x.peter)
	if s, err := d.door.OpenScan(&d.Values, k.Session, x.s.Sign(k)); err != nil || s.Ticket.Username != "peter" || s.Left <= 0 {
		t.Fatal(err)
	}
	if err := open(d, k); !errors.Is(err, access.ErrValue) {
		t.Error("twice:", err)
	}
	if err := open(d, ticket(d, x.Second)); !errors.Is(err, access.ErrNoRight) {
		t.Error("somebody who may copy nothing:", err)
	}
	if err := open(x.d, ticket(x.d, x.peter)); !errors.Is(err, access.ErrNoScanner) {
		t.Error("a device that is no scanner:", err)
	}
	stranger := x.peter
	stranger.Username = "anna"
	if err := open(d, ticket(d, stranger)); !errors.Is(err, access.ErrPerson) {
		t.Error("under another name:", err)
	}
	for name, change := range map[string]func(*text.TicketSession){
		"a terminal":          func(k *text.TicketSession) { k.Kind, k.For = text.SessionTerminal, nil },
		"without its session": func(k *text.TicketSession) { k.For = nil },
		"with an ability":     func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyFrom} },
		"longer than 8 hours": func(k *text.TicketSession) { k.Until = k.Asked + 9*3600 },
		"for another scanner": func(k *text.TicketSession) { k.Device = "SCAN-02" },
	} {
		k := ticket(d, x.peter)
		if change(&k); open(d, k) == nil {
			t.Errorf("%s: it opens", name)
		}
	}
	// With a genuine approval for a terminal, too: nobody has a session with a scanner.
	k = ticket(d, x.peter)
	k.Kind, k.For = text.SessionTerminal, nil
	if err := d.open(x.s, k, x.peter.Sign(t, access.Connection(k))); !errors.Is(err, access.ErrNoRight) {
		t.Error("a terminal on a scanner:", err)
	}
	k = ticket(x.d, x.peter)
	if err := x.d.open(x.s, k, x.peter.Sign(t, access.Connection(k))); !errors.Is(err, access.ErrNoRight) {
		t.Error("a scan as an ordinary session:", err)
	}
}
