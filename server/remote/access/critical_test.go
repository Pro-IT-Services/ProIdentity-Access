package access_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

// opening is a connection of somebody with the device of a company, as an honest server prepares it.
type opening struct {
	*company
	app  way.Way
	keys text.Hash
}

func (x *opening) ticket(by waytest.Person, why string) text.TicketSession {
	x.d.door.List = x.List
	id := papers.NewID()
	k := x.Access.Ticket(x.app, x.keys, by.AccessPerson, x.d.Way, x.d.name, x.d.keys, id, x.d.Give(id))
	if why != "" {
		k.Why = &why
	}
	return k
}

func (x *opening) open(k text.TicketSession, own papers.Approval, others ...papers.Approval) (access.Opened, error) {
	return x.d.door.Open(&x.d.Values, k.Session, x.s.Sign(k), own, others...)
}

func newOpening(t *testing.T) *opening {
	x := &opening{company: newCompany(t)}
	x.app, x.keys = x.s.App("PC-TEST")
	return x
}

// A critical device opens only when enough other people have agreed to exactly this connection. It counts them itself.
func TestCritical(t *testing.T) {
	x := newOpening(t)
	mila, dora := x.manager(t, "mila"), x.manager(t, "dora")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName(x.peter.ID), Group: x.Group.ID, Kinds: []string{text.SessionTerminal, text.SessionWatch, text.SessionDesktop, text.AbilityCopyTo}},
			{Who: access.PersonName(mila.ID), Group: x.Group.ID, Kinds: []string{text.SessionTerminal}}}
	}))
	x.mark(t, 2)
	const why = "The database is full"
	type try struct {
		by     waytest.Person
		others []waytest.Person
		change func(*text.TicketSession) // before anybody signs
		after  func(*text.TicketSession) // by our server, afterwards
		want   error                     // nil: it opens
	}
	for name, c := range map[string]try{
		"two others":                  {x.peter, []waytest.Person{x.Second, dora}, nil, nil, nil},
		"one who may confirm himself": {mila, []waytest.Person{x.Second, dora}, nil, nil, nil},
		"nobody":                      {x.peter, nil, nil, nil, access.ErrOthers},
		"one of two":                  {x.peter, []waytest.Person{dora}, nil, nil, access.ErrOthers},
		"one of them twice":           {x.peter, []waytest.Person{dora, dora}, nil, nil, access.ErrOthers},
		"himself and one other":       {mila, []waytest.Person{mila, dora}, nil, nil, access.ErrOthers},
		"somebody who may not agree":  {mila, []waytest.Person{dora, x.peter}, nil, nil, access.ErrOthers},
		"without a reason":            {x.peter, []waytest.Person{x.Second, dora}, func(k *text.TicketSession) { k.Why = nil }, nil, access.ErrCritical},
		"an empty reason":             {x.peter, []waytest.Person{x.Second, dora}, func(k *text.TicketSession) { s := "  "; k.Why = &s }, nil, errAny},
		"another reason afterwards":   {x.peter, []waytest.Person{x.Second, dora}, nil, func(k *text.TicketSession) { s := "Nothing much"; k.Why = &s }, approval.ErrSignature},
		"Remote Desktop":              {x.peter, []waytest.Person{x.Second, dora}, func(k *text.TicketSession) { k.Kind = text.SessionDesktop }, nil, access.ErrCritical},
		"with files":                  {x.peter, []waytest.Person{x.Second, dora}, func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyTo} }, nil, access.ErrCritical},
	} {
		k := x.ticket(c.by, why)
		if c.change != nil {
			c.change(&k)
		}
		var others []papers.Approval
		if c.want != errAny {
			for _, p := range c.others {
				others = append(others, p.Sign(t, access.Connection(k)))
			}
			own := c.by.Sign(t, access.Connection(k))
			if c.after != nil {
				c.after(&k)
			}
			o, err := x.open(k, own, others...)
			if !errors.Is(err, c.want) || err == nil && (!o.By.Critical || len(o.By.Agreed) != 2) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if _, err := x.open(k, c.by.Sign(t, access.Connection(k)), others...); err == nil {
			t.Errorf("%s: it opens", name)
		}
	}

	t.Run("a yes to another connection", func(t *testing.T) {
		k, other := x.ticket(x.peter, why), x.ticket(x.peter, why)
		if _, err := x.open(k, x.peter.Sign(t, access.Connection(k)), x.Second.Sign(t, access.Connection(k)), dora.Sign(t, access.Connection(other))); !errors.Is(err, access.ErrOthers) {
			t.Error(err)
		}
	})
	t.Run("with a phone", func(t *testing.T) {
		k := x.ticket(x.peter, why)
		if _, err := approval.ForPhone(access.Connection(k), approval.Extra{}); !errors.Is(err, approval.ErrNotOnPhone) {
			t.Error("the phone shows it:", err)
		}
		phone := papers.ByPhone(approval.PhoneAnswer{Payload: []byte("{}")})
		if _, err := x.List.Agreed(x.Policy, vectors.Must(access.PlaceOf(x.d.door.Device)), access.Connection(k), phone); !errors.Is(err, access.ErrPhones) {
			t.Error("a colleague's phone:", err)
		}
		on := *x.List.Settings
		on.Phones, x.d.door.List.Settings = true, &on
		if _, err := x.open(k, phone, x.Second.Sign(t, access.Connection(k)), dora.Sign(t, access.Connection(k))); !errors.Is(err, approval.ErrNotOnPhone) {
			t.Error(err)
		}
	})
	t.Run("only watching", func(t *testing.T) {
		k := x.ticket(x.peter, "")
		k.Kind, k.Watched = text.SessionWatch, &text.ID{7}
		if o, err := x.open(k, x.peter.Sign(t, access.Connection(k))); err != nil || o.By.Critical {
			t.Error(err)
		}
	})
	t.Run("what the others see", func(t *testing.T) {
		k := x.ticket(x.peter, why)
		v := access.Connection(k)
		device, own := x.d.door.Device, x.peter.Sign(t, v)
		if p, err := x.List.ToAgree(x.Policy, dora.ID, &device, nil, v, own); err != nil || p.ID != x.peter.ID {
			t.Error(err)
		}
		otherName, foreign := v, device
		otherName.Username, foreign.Name = "mila", "SRV-WEB"
		for name, c := range map[string]struct {
			me     string
			device text.AccessDevice
			v      text.ApprovalConnection
			own    papers.Approval
		}{
			"peter hasn't touched his key": {dora.ID, device, v, dora.Sign(t, v)},
			"another name":                 {dora.ID, device, otherName, own},
			"another device":               {dora.ID, foreign, v, own},
			"asked is peter himself":       {x.peter.ID, device, v, own},
			"asked is nobody":              {"id-eve", device, v, own},
		} {
			if _, err := x.List.ToAgree(x.Policy, c.me, &c.device, nil, c.v, c.own); err == nil {
				t.Errorf("%s: the app shows it", name)
			}
		}
	})
	t.Run("files that nobody scans", func(t *testing.T) {
		at := vectors.Must(access.PlaceOf(x.d.door.Device))
		if got := x.List.Abilities(x.peter.ID, at, text.SessionTerminal, false); got != nil {
			t.Error(got)
		}
		y := *x
		y.company = &company{Access: &waytest.Access{List: x.List, Policy: x.Policy}, d: x.d, s: x.s}
		y.List.Groups = []text.AccessGroup{{ID: x.Group.ID, Name: "Servers", Unscanned: true}}
		if got := y.List.Abilities(x.peter.ID, at, text.SessionTerminal, false); !slices.Equal(got, []string{text.AbilityCopyTo}) {
			t.Error(got)
		}
		k := x.ticket(x.peter, why)
		k.Abilities = []string{text.AbilityCopyTo}
		x.d.door.List = y.List
		if _, err := x.open(k, x.peter.Sign(t, access.Connection(k)), x.Second.Sign(t, access.Connection(k)), dora.Sign(t, access.Connection(k))); err != nil {
			t.Error(err)
		}
	})
	t.Run("alone", func(t *testing.T) {
		alone := x.List
		alone.People = slices.Clone(alone.People)
		i := slices.IndexFunc(alone.People, func(p text.AccessPerson) bool { return p.ID == x.peter.ID })
		alone.People[i].Alone = true
		k := x.ticket(x.peter, why)
		x.d.door.List = alone
		o, err := x.open(k, x.peter.Sign(t, access.Connection(k)))
		if err != nil || !o.By.Critical || len(o.By.Agreed) != 0 {
			t.Fatal(err)
		}
		at := vectors.Must(access.PlaceOf(x.d.door.Device))
		if err := alone.Still(o.By, at, text.SessionTerminal); err != nil {
			t.Error("it goes on:", err)
		}
		if err := x.List.Still(o.By, at, text.SessionTerminal); !errors.Is(err, access.ErrOthers) {
			t.Error("without the right to open it alone it goes on:", err)
		}
	})
	t.Run("a session that runs", func(t *testing.T) {
		at := vectors.Must(access.PlaceOf(x.d.door.Device))
		k := x.ticket(x.peter, why)
		o := vectors.Must(x.open(k, x.peter.Sign(t, access.Connection(k)), x.Second.Sign(t, access.Connection(k)), dora.Sign(t, access.Connection(k))))
		if err := x.List.Still(o.By, at, text.SessionTerminal); err != nil {
			t.Error(err)
		}
		stricter, before := x.List, o.By
		stricter.Critical = []text.AccessCritical{{Device: at.Keys, Through: at.Keys, Others: 3}}
		before.Critical, before.Agreed = false, nil
		for name, err := range map[string]error{"more others": stricter.Still(o.By, at, text.SessionTerminal), "opened before it was critical": x.List.Still(before, at, text.SessionTerminal)} {
			if !errors.Is(err, access.ErrOthers) {
				t.Errorf("%s: %v", name, err)
			}
		}
		// It asks what opening asks: who agreed, and what is possible there.
		change := func(id string, f func(*text.AccessPerson)) access.List {
			l := x.List
			l.People = slices.Clone(l.People)
			f(&l.People[slices.IndexFunc(l.People, func(p text.AccessPerson) bool { return p.ID == id })])
			return l
		}
		less := change(dora.ID, func(p *text.AccessPerson) { p.Manages = false })
		lost := change(dora.ID, func(p *text.AccessPerson) { p.Keys = x.Person(t, "dora").Keys })
		scanned, free := x.List, x.List
		free.Groups = []text.AccessGroup{{ID: x.Group.ID, Name: "Servers", Unscanned: true}}
		for name, c := range map[string]struct {
			l    access.List
			kind string
			with []string
			want error
		}{
			"dora may not agree any more": {less, text.SessionTerminal, nil, access.ErrOthers},
			"dora has lost her key":       {lost, text.SessionTerminal, nil, access.ErrOthers},
			"Remote Desktop":              {x.List, text.SessionDesktop, nil, access.ErrCritical},
			"files":                       {scanned, text.SessionTerminal, []string{text.AbilityCopyTo}, access.ErrCritical},
			"files that nobody scans":     {free, text.SessionTerminal, []string{text.AbilityCopyTo}, nil},
		} {
			if err := c.l.Still(o.By, at, c.kind, c.with...); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, expected %v", name, err, c.want)
			}
		}
	})
}

// errAny is for a try that has to fail, whyever.
var errAny = errors.New("anything")

// One person who may confirm lets somebody else in for a limited time, and the device ends it by its own clock.
func TestLimited(t *testing.T) {
	x := newOpening(t)
	eve := x.Person(t, "eve")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} }))
	device, now := x.List.Devices[0].Keys, time.Now()
	limited := func(who string, until time.Time, kinds ...string) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			c.Limited = []text.AccessLimited{{Person: who, Device: device, Kinds: kinds, Until: uint64(until.Unix())}}
		}
	}
	for name, step := range map[string]papers.Step{
		"for himself":               x.Step(t, x.Admin, limited(x.Admin.ID, now.Add(time.Hour), text.SessionTerminal)),
		"by somebody who may not":   x.Step(t, x.peter, limited(eve.ID, now.Add(time.Hour), text.SessionTerminal)),
		"by the one who needs it":   x.Step(t, eve, limited(eve.ID, now.Add(time.Hour), text.SessionTerminal)),
		"nobody at the PC is asked": x.Step(t, x.Admin, limited(eve.ID, now.Add(time.Hour), text.SessionScreen, text.RightDirect)),
		"to watch":                  x.Step(t, x.Admin, limited(eve.ID, now.Add(time.Hour), text.SessionWatch)),
	} {
		if _, err := x.next(step); err == nil {
			t.Errorf("access for a limited time %s", name)
		}
	}
	x.Next(t, x.Step(t, x.Admin, limited(eve.ID, now.Add(2*time.Hour), text.SessionTerminal, text.AbilityCopyTo)))
	at := vectors.Must(access.PlaceOf(x.d.door.Device))
	if x.List.May(eve.ID, x.Group.ID, text.SessionTerminal) || !slices.Equal(x.List.Abilities(eve.ID, at, text.SessionTerminal, false), []string{text.AbilityCopyTo}) {
		t.Error("it counts for the whole group, or without its abilities")
	}
	if _, ok := x.List.MayOn(eve.ID, access.Place{Keys: text.Hash{1}, Group: at.Group}, text.SessionTerminal); ok {
		t.Error("it counts for another device")
	}
	open := func(kind string, until time.Duration) (access.Opened, error) {
		k := x.ticket(eve, "")
		k.Kind, k.Until = kind, k.Asked+uint64(until/time.Second)
		return x.open(k, eve.Sign(t, access.Connection(k)))
	}
	o, err := open(text.SessionTerminal, 8*time.Hour)
	if err != nil || o.Left > 2*time.Hour || o.Left < 2*time.Hour-time.Minute {
		t.Error("eight hours are asked for, two are left, and the device gives", o.Left, err)
	}
	if o, err := open(text.SessionTerminal, time.Hour); err != nil || o.Left > time.Hour {
		t.Error("one hour is asked for, and the device gives", o.Left, err)
	}
	if _, err := open(text.SessionScreen, time.Hour); !errors.Is(err, access.ErrNoRight) {
		t.Error("another kind:", err)
	}
	if err := x.List.Still(o.By, at, text.SessionTerminal); err != nil {
		t.Error(err)
	}
	for name, clock := range map[string]time.Time{"after its end": now.Add(3 * time.Hour), "eight days before its end": now.Add(-8 * 24 * time.Hour)} {
		back := access.SetWall(func() time.Time { return clock })
		list := x.List
		if clock.Before(now) { // nobody can sign one for next year: here the list is as old as the clock
			list.Made = uint64(clock.Unix())
		}
		x.d.door.List = list
		if _, ok := list.MayOn(eve.ID, at, text.SessionTerminal); ok {
			t.Error("it counts", name)
		}
		if err := list.Still(o.By, at, text.SessionTerminal); !errors.Is(err, access.ErrNoRight) {
			t.Errorf("a session goes on %s: %v", name, err)
		}
		back()
	}
	// A device whose clock has stopped: the newest step says that it is later.
	stopped := x.List
	stopped.Made = uint64(now.Add(3 * time.Hour).Unix())
	if _, ok := stopped.MayOn(eve.ID, at, text.SessionTerminal); ok {
		t.Error("with a clock that has stopped it never ends")
	}
	// Taking it away is again one person's work, and one whose time is over leaves the list by itself.
	if l, err := x.next(x.Step(t, x.Second, limited(eve.ID, now.Add(time.Hour)))); err != nil || len(l.Limited) != 0 {
		t.Error("taken away:", err)
	}
	if l, err := x.next(x.Step(t, x.Second, func(c *text.ApprovalAccess) { c.Made += 3 * 3600 })); err != nil || len(l.Limited) != 0 {
		t.Error("after its time:", err)
	}
	facts, err := x.List.Facts(changed(x.List, limited(x.peter.ID, now.Add(time.Hour), text.SessionTerminal)), x.entry)
	if err != nil || len(facts) != 1 || facts[0].What != access.FactLimited || facts[0].Who != "peter" || facts[0].Name != "SRV-DB01" || facts[0].Until == 0 {
		t.Errorf("%+v, %v", facts, err)
	}
}

// Somebody hears of a device only with a right that does something there. Whatever else he may, he isn't told that it exists.
func TestSees(t *testing.T) {
	x := newOpening(t)
	eve := x.Person(t, "eve")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} }))
	at := vectors.Must(access.PlaceOf(x.d.door.Device))
	page := &access.Target{AccessTarget: text.AccessTarget{Web: []uint64{443}, SSH: 22}, Found: &text.Found{Web: []text.FoundWeb{{Port: 443}}}}
	for name, of := range map[string]struct {
		system string
		target *access.Target
		with   []string // each of these rights alone shows it
	}{
		"a server":   {"linux-amd64", nil, []string{text.SessionTerminal, text.SessionWatch}},
		"a Mac":      {"darwin-arm64", nil, []string{text.SessionTerminal, text.SessionWatch}},
		"a PC":       {"windows-amd64", nil, []string{text.SessionScreen, text.SessionScreenView, text.SessionDesktop, text.SessionWatch}},
		"a web page": {"", page, []string{text.SessionWeb, text.SessionWatch}},
		// Nobody has looked there yet, or not since it got another name: what somebody has typed.
		"a page and SSH": {"", &access.Target{AccessTarget: page.AccessTarget}, []string{text.SessionWeb, text.SessionTerminal, text.SessionWatch}},
		"RDP":            {"", &access.Target{AccessTarget: text.AccessTarget{RDP: 3389}}, []string{text.SessionDesktop, text.SessionWatch}},
		"VNC":            {"", &access.Target{AccessTarget: text.AccessTarget{VNC: 5900}}, []string{text.SessionDesktop, text.SessionVNC, text.SessionWatch}},
	} {
		for _, kind := range []string{text.SessionTerminal, text.SessionScreen, text.SessionScreenView, text.SessionWeb, text.SessionDesktop, text.SessionWatch, text.RightDirect, text.AbilityCopyTo, text.AbilityCopyFrom} {
			l := x.List
			l.Grants = []text.AccessGrant{{Who: access.PersonName(eve.ID), Group: at.Group, Kinds: []string{kind}}}
			if l.Sees(eve.ID, at, of.system, of.target) != slices.Contains(of.with, kind) {
				t.Errorf("%s with %q: %v", name, kind, !slices.Contains(of.with, kind))
			}
			if l.Sees(x.Second.ID, at, of.system, of.target) || l.Sees(eve.ID, access.Place{Keys: at.Keys, Group: text.ID{9}}, of.system, of.target) {
				t.Errorf("%s: somebody else sees it, or it is seen in another group", name)
			}
			if some := kind != text.RightDirect && kind != text.AbilityCopyTo && kind != text.AbilityCopyFrom; l.Anywhere(eve.ID) != some {
				t.Errorf("with %q she has a right: %v", kind, !some)
			}
		}
	}
	// One for a limited time shows only this device, and only until its end.
	x.Next(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
		c.Limited = []text.AccessLimited{{Person: eve.ID, Device: at.Keys, Kinds: []string{text.SessionTerminal}, Until: c.Made + 3600}}
	}))
	sees := func() bool { return x.List.Sees(eve.ID, at, "linux-amd64", nil) }
	if !sees() || !x.List.Anywhere(eve.ID) || x.List.Sees(eve.ID, access.Place{Keys: text.Hash{1}, Group: at.Group}, "linux-amd64", nil) {
		t.Error("for a limited time she sees nothing, or another device")
	}
	defer access.SetWall(func() time.Time { return time.Now().Add(2 * time.Hour) })()
	if sees() || x.List.Anywhere(eve.ID) {
		t.Error("she sees it after the end")
	}
}

// One person can't give access without an end: neither with a time in the step that isn't true, nor with an end far away. The
// device counts the days from its own clock, and the next step of anybody takes such an access out.
func TestLimitedForEver(t *testing.T) {
	x := newOpening(t)
	eve := x.Person(t, "eve")
	x.Add(t, x.Step(t, x.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{eve.AccessPerson} }))
	device, at := x.List.Devices[0].Keys, vectors.Must(access.PlaceOf(x.d.door.Device))
	const day = 24 * time.Hour
	now := time.Now()
	step := func(made, until time.Time) papers.Step {
		return x.Step(t, x.Admin, func(c *text.ApprovalAccess) {
			c.Made = uint64(made.Unix())
			c.Limited = []text.AccessLimited{{Person: eve.ID, Device: device, Kinds: []string{text.SessionTerminal}, Until: uint64(until.Unix())}}
		})
	}
	for name, until := range map[string]time.Time{"in eight days": now.Add(8 * day), "in a year": now.Add(365 * day)} {
		if _, err := x.next(step(now, until)); err == nil {
			t.Errorf("a step with an end %s counts", name)
		}
	}
	if _, err := x.next(step(now, now.Add(7*day))); err != nil {
		t.Error("seven days:", err)
	}
	for name, made := range map[string]time.Time{"in the year 2100": time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), "in 358 days": now.Add(358 * day)} {
		l, err := x.next(step(made, made.Add(7*day)))
		if err != nil {
			t.Fatal(err)
		}
		x.d.door.List = l
		for _, days := range []int{0, 30, 300} {
			back := access.SetWall(func() time.Time { return now.Add(time.Duration(days) * day) })
			if _, ok := l.MayOn(eve.ID, at, text.SessionTerminal); ok {
				t.Errorf("signed %s, it counts after %d days", name, days)
			}
			back()
		}
		y := *x.Access
		y.List = l
		y.Next(t, y.Step(t, y.Second, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("id-nobody")} }))
		if len(y.List.Limited) != 0 {
			t.Errorf("signed %s, it still sleeps in the list after another step", name)
		}
	}
}

// Several entries of the same device: the strictest mark counts, by its name and by its address. Through another machine the
// same address can be another device.
func TestSameDevice(t *testing.T) {
	entry := func(n byte, address, found string, through byte) access.Target {
		x := access.Target{AccessTarget: text.AccessTarget{ID: text.ID{n}, Address: address, Through: text.Hash{through}}, Stands: text.AccessDeviceHash{Keys: text.Hash{n}}}
		if found != "" {
			x.Found = &text.Found{Address: found}
		}
		return x
	}
	strict, loose, named, far := entry(1, "db.lan", "192.0.2.7", 9), entry(2, "192.0.2.7", "", 9), entry(3, "db.lan", "", 9), entry(4, "192.0.2.7", "192.0.2.7", 8)
	all := []access.Target{strict, loose, named, far}
	l := access.List{ApprovalAccess: text.ApprovalAccess{Critical: []text.AccessCritical{strict.Mark(3), loose.Mark(1), named.Mark(3)}}}
	for _, x := range []struct {
		of   access.Target
		want text.ID
	}{{strict, text.ID{}}, {loose, strict.ID}, {named, text.ID{}}, {far, text.ID{}}} {
		if o := l.Unmarked(x.of, all); (o == nil) != (x.want == text.ID{}) || o != nil && o.ID != x.want {
			t.Errorf("%v: %+v", x.of.ID, o)
		}
	}
	if n := l.Hidden(text.Hash{9}, all); n != 3 { // nobody has seen yet where the one with only a name is
		t.Error(n)
	}
	// Another address, and the same SSH host key: it is the same device. The same certificate alone says only that it could be.
	for name, c := range map[string]struct {
		of, is     *text.Found
		same, like bool
	}{
		"the same host key":    {&text.Found{SSH: &text.FoundSSH{HostKey: []byte{1}}}, &text.Found{SSH: &text.FoundSSH{HostKey: []byte{1}, Old: true}}, true, true},
		"another host key":     {&text.Found{SSH: &text.FoundSSH{HostKey: []byte{1}}}, &text.Found{SSH: &text.FoundSSH{HostKey: []byte{2}}}, false, false},
		"none on both":         {&text.Found{SSH: &text.FoundSSH{}}, &text.Found{SSH: &text.FoundSSH{}}, false, false},
		"no SSH":               {&text.Found{VNC: true}, &text.Found{VNC: true}, false, false},
		"nobody has looked":    {&text.Found{SSH: &text.FoundSSH{HostKey: []byte{1}}}, nil, false, false},
		"the same certificate": {&text.Found{Web: []text.FoundWeb{{Port: 443, Certificate: &text.Hash{1}}}}, &text.Found{Web: []text.FoundWeb{{Port: 80}, {Port: 8443, Certificate: &text.Hash{1}}}}, false, true},
		"Remote Desktop, too":  {&text.Found{RDP: &text.FoundRDP{Certificate: text.Hash{1}}}, &text.Found{Web: []text.FoundWeb{{Port: 443, Certificate: &text.Hash{1}}}}, false, true},
		"another certificate":  {&text.Found{RDP: &text.FoundRDP{Certificate: text.Hash{1}}}, &text.Found{RDP: &text.FoundRDP{Certificate: text.Hash{2}}}, false, false},
	} {
		a, b := entry(5, "192.0.2.50", "", 9), entry(6, "192.0.2.60", "", 9)
		c.of.Address = a.Address
		if a.Found, b.Found = c.of, c.is; c.is != nil {
			c.is.Address = b.Address
		}
		if a.SameAs(b) != c.same || b.SameAs(a) != c.same || a.Like(b) != c.like || b.Like(a) != c.like {
			t.Errorf("%s: the same %v, like it %v", name, a.SameAs(b), a.Like(b))
		}
	}
	named.Found = strict.Found
	if n := l.Hidden(text.Hash{9}, []access.Target{strict, loose, named}); n != 0 {
		t.Error(n)
	}
	if n := l.Hidden(text.Hash{9}, []access.Target{strict, named}); n != 1 {
		t.Error(n)
	}
	if n := l.Hidden(text.Hash{8}, nil); n != 0 {
		t.Error(n)
	}
}
