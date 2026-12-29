//go:build linux && lab

package remote

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

// with has an app type this instead, once.
func with1(a *client.App, code string, f func() error) error {
	phone := a.Typed
	a.Typed = func() string { return code }
	defer func() { a.Typed = phone }()
	return f()
}

// coder is somebody with an app and a phone, and without a security key.
func (m *machine) coder(id string) *client.App {
	m.t.Helper()
	a, pc := m.human(id), appside.NewComputer()
	a.On, a.Typed = &pc, m.codes.phone(id)
	return a
}

// startCodes is a company whose first admin has no security key.
func startCodes(t *testing.T, one bool) *machine {
	m, pc := newMachine(t), appside.NewComputer()
	m.pc, m.one, m.alone = &pc, one, true
	m.startAll()
	return m
}

// Nobody needs a code at the set-up, or for a computer that came with an own installer. A connection, a live view, a recording and each change need
// one, which counts once, and only after everything else is right.
func TestCodes(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	if n := m.codes.looks(); n != 0 || !m.c.list.Settings.Codes || len(m.c.list.People[0].Computers) != 1 || m.c.codes["u0"].Which != "phone of u0" {
		t.Fatalf("after the set-up %d codes were looked at: %+v, %+v", n, m.c.list.People, m.c.codes)
	}
	d := m.joined("computer") // with a line, so somebody has compared its code
	add := func() error { return m.add(d.Code(), "SRV-ONE") }
	refused(t, papers.CodeNeeded, with1(boss, "", add))
	refused(t, papers.CodeWrong, with1(boss, "phone of u1 7", add))
	check(t, add())
	m.serve(d)

	begin := func() (papers.Ticket, error) { return boss.Ticket(t.Context(), m.find(boss, "SRV-ONE"), nil) }
	_, err := begin()
	check(t, err)
	if l := m.lastLog(sessionApproved); !strings.Contains(l, "approved with the code from the phone, on the computer ") {
		t.Error(l)
	}
	looks := m.codes.looks()
	refused(t, papers.CodeUsed, with1(boss, "phone of u0 "+fmt.Sprint(m.codes.n), func() error { _, err := begin(); return err }))
	if len(m.c.codes["u0"].Wrong) != 1 {
		t.Error("a used code counts as a wrong one, or the wrong one was forgotten:", m.c.codes["u0"])
	}
	m.codes.away = true
	_, err = begin()
	refused(t, papers.CodePhoneAway, err)
	m.codes.away = false
	if len(m.c.codes["u0"].Wrong) != 1 {
		t.Error("no answer counts as a wrong code")
	}

	// Without the key of the computer nobody finds out whether a code is right: another app of the same person, and one whose signature is for
	// something else.
	looks = m.codes.looks()
	thief := m.coder("u0")
	_, err = thief.Ticket(t.Context(), m.find(thief, "SRV-ONE"), nil)
	refused(t, papers.CodeNotAllowed, err)
	if n := m.codes.looks(); n != looks {
		t.Errorf("a code was looked at %d times although the signature didn't count", n-looks)
	}
	m.first.Policy.Models = nil // the thief's app took the place of the first one
	boss = m.boss()

	// One change for each code.
	c := boss.List.Change(uint64(time.Now().Unix()))
	c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "PCs"}}
	code := m.codes.phone("u0")()
	check(t, with1(boss, code, func() error {
		return boss.Change(t.Context(), func(x *text.ApprovalAccess) { x.Groups = c.Groups }, nil)
	}))
	refused(t, papers.CodeUsed, with1(boss, code, func() error {
		return boss.Change(t.Context(), func(x *text.ApprovalAccess) { x.Groups = nil; x.Gone = []string{access.GroupName(c.Groups[0].ID)} }, nil)
	}))

	// A colleague with a code comes in by the second look, and everybody hears at once that no security key was there.
	told := m.tells()
	check(t, boss.Call("POST", "/v1/app/people/u4/invite", nil, nil))
	dora := m.coder("u4")
	r, err := dora.Register(t.Context())
	check(t, err)
	check(t, boss.LetIn(t.Context(), codeOf(r), true, nil))
	if len(m.c.list.People) != 1 || len(m.c.list.Waiting) != 1 {
		t.Fatal("one signature lets a new hand in")
	}
	check(t, boss.Answer(t.Context(), boss.List.Number, true))
	if l := told.one(t, "Rights, keys or devices"); !strings.Contains(l, "Confirmed with the code from the phone only") || !strings.Contains(l, "proidentity remote off") {
		t.Error(l)
	}
	if m.c.codes["u4"].Which != "phone of u4" {
		t.Error("the codes of the colleague don't count:", m.c.codes)
	}
	if p := m.c.panelRights().People; len(p) != 2 || p[1].Computers != 1 {
		t.Errorf("%+v", p)
	}
}

// Whatever new thing could open computers, everybody hears at once how to stop it, if nobody has touched a security key for it.
func TestOnlyByCodes(t *testing.T) {
	pc, other := text.AccessComputer{Name: "PC-1"}, text.AccessComputer{Name: "PC-1", Key: text.P256Key{1}}
	phone, compared, swapped := text.AccessPhone{User: "1"}, text.AccessPhone{User: "1", Compared: true}, text.AccessPhone{User: "1", Key: text.P256Key{1}}
	person := func(p text.AccessPerson) (l access.List) {
		p.ID, p.Manages = "u0", true
		l.People = []text.AccessPerson{p}
		return l
	}
	b, err := text.Bytes(text.ApprovalAccess{MainKey: text.Fingerprint{1}, Server: papers.NewID(), Previous: &text.Hash{1}, Number: 2, Made: 1})
	check(t, err)
	n := papers.NewStep{Step: papers.Step{Text: b, By: &papers.Approval{Computer: &papers.ComputerApproval{}}}}
	for name, x := range map[string]struct {
		old, now text.AccessPerson
		warns    bool
	}{
		"nothing new":                    {text.AccessPerson{Computers: []text.AccessComputer{pc}, Phones: []text.AccessPhone{phone}}, text.AccessPerson{Computers: []text.AccessComputer{pc}, Phones: []text.AccessPhone{phone}}, false},
		"a computer is gone":             {text.AccessPerson{Computers: []text.AccessComputer{pc, other}}, text.AccessPerson{Computers: []text.AccessComputer{pc}}, false},
		"a further computer":             {text.AccessPerson{Computers: []text.AccessComputer{pc}}, text.AccessPerson{Computers: []text.AccessComputer{pc, other}}, true},
		"another computer in its place":  {text.AccessPerson{Computers: []text.AccessComputer{pc}}, text.AccessPerson{Computers: []text.AccessComputer{other}}, true},
		"a new phone":                    {text.AccessPerson{}, text.AccessPerson{Phones: []text.AccessPhone{phone}}, true},
		"another phone in its place":     {text.AccessPerson{Phones: []text.AccessPhone{phone}}, text.AccessPerson{Phones: []text.AccessPhone{swapped}}, true},
		"a phone whose code is compared": {text.AccessPerson{Phones: []text.AccessPhone{phone}}, text.AccessPerson{Phones: []text.AccessPhone{compared}}, false},
	} {
		if got := onlyByCodes(person(x.old), person(x.now), n); strings.Contains(got, "proidentity remote off") != x.warns {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Whatever computers an own installer brings are let in without a code, because that gives nobody anything. Nothing else is.
func TestWithoutCode(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	made := func(by string) (papers.Installer, *client.Device) {
		i, err := m.c.newInstaller(papers.NewInstaller{Group: boss.List.Groups[0].ID, Computers: 5, Days: 7}, store.Event{Username: by})
		check(t, err)
		s := m.line()
		s.Installer, s.JoinCode, s.Group = i.ID, i.Code, &i.Group
		d, err := client.NewDevice(s, "PC-"+by, client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
		check(t, err)
		if said, err := d.Join(); err != nil || said != "waiting" {
			t.Fatal(said, err)
		}
		return i, d
	}
	mine, own := made("somebody")
	theirs, foreign := made("anna")
	entry := func(d *client.Device, i text.ID, name string) text.AccessDevice {
		return text.AccessDevice{KeyAgent: d.Keys, Name: name, Group: boss.List.Groups[0].ID, Installer: &i}
	}
	enter := func(x text.AccessDevice, more func(*text.ApprovalAccess)) error {
		h, err := access.HashOf(x)
		check(t, err)
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			c.Devices = []text.AccessDeviceHash{h}
			if more != nil {
				more(c)
			}
		}, func(n *papers.NewStep) error {
			b, err := text.Bytes(x)
			n.Devices = []papers.Bytes{b}
			return err
		})
	}
	without := func(x text.AccessDevice, more func(*text.ApprovalAccess)) error {
		return with1(boss, "", func() error { return enter(x, more) })
	}
	refused(t, papers.CodeNeeded, without(entry(foreign, theirs.ID, "PC-FOREIGN"), nil)) // an installer of somebody else
	refused(t, papers.CodeNeeded, without(entry(foreign, mine.ID, "PC-FOREIGN"), nil))   // it came with another one
	plain := entry(own, mine.ID, "PC-OWN")
	plain.Installer, plain.Compared = nil, true
	refused(t, papers.CodeNeeded, without(plain, nil))
	refused(t, papers.CodeNeeded, without(entry(own, mine.ID, "PC-OWN"), func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "Beside it"}}
	}))
	scanner := entry(own, mine.ID, "PC-OWN") // it would check the files of everybody
	scanner.Compared = true
	refused(t, papers.CodeNeeded, without(scanner, func(c *text.ApprovalAccess) { *c = boss.List.AddScanner(*c, scanner) }))
	outside := func(yes bool) {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		m.c.installers.List[slices.IndexFunc(m.c.installers.List, func(i groupInstaller) bool { return i.ID == mine.ID })].Outside = yes
	}
	outside(true)
	refused(t, papers.CodeNeeded, without(entry(own, mine.ID, "PC-OWN"), nil)) // from there an installer proves nothing
	outside(false)
	looks := m.codes.looks()
	check(t, without(entry(own, mine.ID, "PC-OWN"), nil))
	if n := m.codes.looks(); n != looks {
		t.Error("a code was looked at")
	}
	refused(t, papers.CodeNeeded, without(entry(own, mine.ID, "PC-RENAMED"), nil)) // it is there already

	// Beside an own new computer that is named twice stands something else: a switch, new or there already.
	again, next := made("somebody")
	h, err := access.HashOf(entry(next, again.ID, "PC-NEXT"))
	check(t, err)
	b, err := text.Bytes(entry(next, again.ID, "PC-NEXT"))
	check(t, err)
	through, err := text.Sum(own.Keys)
	check(t, err)
	v := aSwitch(boss.List.Groups[0].ID)
	v.MainKey, v.Through = boss.List.MainKey, through
	x, err := appside.NewTarget(v)
	check(t, err)
	beside := func(x appside.Adding, devices ...papers.Bytes) error {
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			if c.Devices = []text.AccessDeviceHash{x.Stands}; len(devices) > 0 {
				c.Devices = append(c.Devices, h)
			}
		}, func(n *papers.NewStep) error {
			e, err := text.Bytes(x.AccessTarget)
			n.Devices, n.Targets = devices, []papers.Bytes{e}
			return err
		})
	}
	refused(t, papers.CodeNeeded, with1(boss, "", func() error { return beside(x, b, b) }))
	check(t, beside(x))
	there, err := text.Bytes(x.AccessTarget)
	check(t, err)
	refused(t, papers.CodeNeeded, with1(boss, "", func() error {
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h} }, func(n *papers.NewStep) error {
			n.Devices, n.Targets = []papers.Bytes{b}, []papers.Bytes{there}
			return nil
		})
	}))
	v.ID, v.Name = x.ID, "SWITCH-4"
	x, err = appside.NewTarget(v)
	check(t, err)
	refused(t, papers.CodeNeeded, with1(boss, "", func() error { return beside(x, b, b) }))
	check(t, without(entry(next, again.ID, "PC-NEXT"), nil))
}

// Wrong codes are counted over a day, whatever right ones come between, also after a new start of the server. At the fifth everybody hears of it.
func TestWrongCodes(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	told := m.tells()
	n := 0
	change := func() error {
		n++
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: fmt.Sprint("Group ", n)}}
		}, nil)
	}
	for range 4 {
		refused(t, papers.CodeWrong, with1(boss, "000000", change))
		check(t, change()) // of the person, meanwhile
	}
	refused(t, papers.CodePause, with1(boss, "000000", change))
	if l := told.one(t, "Somebody has typed several wrong codes"); !strings.Contains(l, "PC-SOMEBODY") || !strings.Contains(l, "5 wrong codes") || !strings.Contains(l, "Devices, Revoke") {
		t.Error(l)
	}
	looks := m.codes.looks()
	refused(t, papers.CodePause, change()) // a right one isn't looked at now
	if m.codes.looks() != looks {
		t.Error("a code was looked at in the pause")
	}
	if until := time.Until(m.c.codes["u0"].pause()); until < 14*time.Minute || until > 15*time.Minute {
		t.Error("the first pause lasts", until)
	}
	m.stop()
	m.start()
	m.bothReady()
	boss = m.boss()
	refused(t, papers.CodePause, change())

	// The later ones last longer, and never more than a day.
	x := codesOf{}
	for i := range 40 {
		x.Wrong = append(x.Wrong, 1000)
		if p := x.pause().Sub(time.Unix(1000, 0)); i >= 4 && p != min(firstPause<<min(i-4, 10), countWrong) || i < 4 && !x.pause().IsZero() {
			t.Errorf("after %d wrong ones: %v", i+1, p)
		}
	}
	if x = x.recent(time.Unix(1000, 0).Add(countWrong)); len(x.Wrong) != 0 {
		t.Error("they are never forgotten")
	}
}

// One stolen code gives no later ones: if the person's phone is another one, its codes count for nothing until a security key, somebody else, the
// recovery file or root has confirmed it.
func TestNewPhone(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	n := 0
	change := func() error {
		n++
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: fmt.Sprint("Group ", n)}}
		}, nil)
	}
	check(t, change())
	line := func() string { // what the app shows for root
		var got papers.Access
		check(t, boss.Call("GET", "/v1/app/access", nil, &got))
		if len(got.NewCodes) != 1 || got.NewCodes[0].Person != "u0" {
			t.Fatalf("%+v", got.NewCodes)
		}
		return got.NewCodes[0].Code
	}

	m.codes.set("u0", "another phone")
	looks := m.codes.looks()
	refused(t, papers.CodeNewPhone, change())
	if m.codes.looks() != looks {
		t.Error("a code of a phone that nobody has confirmed was looked at")
	}
	refused(t, papers.CodeOnlyKey, boss.NewPhone(t.Context(), "u0")) // it doesn't confirm itself
	code := line()
	m.codes.set("u0", "a third phone")
	if said, no := m.c.run([]string{"confirm", code}); no == 0 {
		t.Error("root confirms a phone that isn't there any more:", said)
	}
	if said, no := m.c.run([]string{"confirm", strings.ToLower(line())}); no != 0 || !strings.Contains(said, "somebody") {
		t.Fatal(said)
	}
	check(t, change())

	// Root resets the second factor of somebody alone, and the next phone counts at once.
	told := m.tells()
	if said, no := m.c.run([]string{"reset-2fa", "nobody"}); no == 0 {
		t.Error(said)
	}
	if said, no := m.c.run([]string{"reset-2fa", "somebody"}); no != 0 {
		t.Fatal(said)
	}
	if l := told.one(t, "The codes of somebody come from a new phone"); !strings.Contains(l, "root has reset the 2FA") {
		t.Error(l)
	}
	refused(t, papers.CodeNewPhone, change()) // there is none yet
	m.codes.set("u0", "a fourth phone")
	check(t, change())
	m.mistyped("u0")
	refused(t, papers.CodePause, change())
	if said, no := m.c.run([]string{"reset-2fa", "somebody"}); no != 0 {
		t.Fatal(said)
	}
	m.codes.set("u0", "a fourth phone")
	check(t, change()) // what was typed wrong before doesn't count any more
	m.codes.set("u0", "a fifth phone")
	refused(t, papers.CodeNewPhone, change()) // only that one

	// Somebody else who may confirm does it with a code of an own phone.
	check(t, m.c.remember("u0", "a fifth phone"))
	check(t, boss.Call("POST", "/v1/app/people/u4/invite", nil, nil))
	dora := m.coder("u4")
	r, err := dora.Register(t.Context())
	check(t, err)
	check(t, m.manager(r))
	check(t, boss.Answer(t.Context(), boss.List.Number, true))
	check(t, dora.Load())
	m.codes.set("u0", "a sixth phone")
	refused(t, papers.CodeNewPhone, change())
	check(t, dora.NewPhone(t.Context(), "u0"))
	check(t, change())
	refused(t, papers.CodeGone, dora.NewPhone(t.Context(), "u0")) // nothing waits any more

	// A security key of the person does it, too.
	key := softkey.Token{Key: softkey.New(m.maker)}
	check(t, boss.Further(t.Context(), key))
	check(t, boss.Answer(t.Context(), boss.List.Number, true))
	m.codes.set("u0", "a seventh phone")
	refused(t, papers.CodeNewPhone, change())
	on := boss.On
	boss.On, boss.Token = nil, key
	check(t, boss.NewPhone(t.Context(), "u0"))
	boss.On = on
	check(t, change())
	m.codes.set("u0", "an eighth phone") // and the recovery file: TestLostComputer
	refused(t, papers.CodeNewPhone, change())
	refused(t, papers.CodeGone, m.coder("u1").NewPhone(t.Context(), "u0"))
}

// A further computer proves its key to the first one with 16 typed characters, and the server its main key. A hacked server that puts a key of its own there
// gets nowhere.
func TestFurtherComputer(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	who := m.who("u0")
	who.Installation, who.SignedInOn = "i-laptop", "i-laptop"
	invites := func() (i papers.Invitation) {
		check(t, client.Call(http.DefaultClient, "GET", m.web(who)+"/computer", nil, &i))
		return i
	}
	refused(t, papers.CodeNotFound, client.Call(http.DefaultClient, "GET", m.web(who)+"/computer", nil, nil))
	code, err := boss.Invite()
	check(t, err)
	pc := appside.NewComputer()
	laptop, err := client.NewApp(t.Context(), m.c.keys.server, "u0", who.Installation, newKey(), client.Post(http.DefaultClient, m.web(who)+"/app/certificate"))
	check(t, err)
	laptop.On, laptop.Typed, laptop.Policy, laptop.Computer = &pc, m.codes.phone("u0"), m.maker.Policy(), "PC-SOMEBODY"
	if err := laptop.Joins(papers.NewJoinCode(), invites()); err == nil {
		t.Error("another code fits")
	}
	other := m.c.keys.server
	other.MainKey.Classic[7]++
	if a, _ := papers.InvitationProof(code, other.MainKey); papers.SameProof(a, invites().Proof) {
		t.Error("another main key fits")
	}
	check(t, laptop.Joins(code, invites()))
	// The server puts another key in its place, with everything else as before.
	honest, evil := m.c.access, appside.NewComputer()
	c, err := evil.Access("PC-LAB")
	check(t, err)
	w := honest.Waiting[len(honest.Waiting)-1]
	v, err := text.Read[text.ApprovalRegisterKey](w.Register)
	check(t, err)
	signed, err := evil.Sign(c, v)
	check(t, err)
	w.New, w.Secret = papers.ComputerOf(c), &signed
	m.c.access.Waiting = []waitingKey{w}
	if err := boss.Adopt(t.Context(), code); err == nil {
		t.Error("the first computer lets in a key of the server")
	}
	m.c.access = honest
	check(t, boss.Adopt(t.Context(), code))
	if len(m.c.list.Waiting) != 1 {
		t.Fatal("one signature is enough for a new hand")
	}
	check(t, boss.Answer(t.Context(), boss.List.Number, true))
	check(t, laptop.Load())
	check(t, laptop.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "From the laptop"}}
	}, nil))
	if p := m.c.list.People[0]; len(p.Computers) != 2 || len(m.c.access.Locked["u0"]) != 2 || len(m.c.access.Waiting) != 0 {
		t.Error("the laptop has something else than the first computer")
	}

	// The first computer goes, at once. What it signs doesn't count any more.
	me := laptop.List.People[0]
	me.Computers = me.Computers[1:]
	check(t, laptop.Change(t.Context(), func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{me} }, nil))
	err = boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "Too late"}} }, nil)
	refused(t, papers.CodeInvalid, err)
}

// mistyped is somebody who has just typed six wrong codes, on whichever computer.
func (m *machine) mistyped(person string) {
	x := m.c.codes[person]
	for range 6 {
		x.Wrong = append(x.Wrong, time.Now().Unix())
	}
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	check(m.t, m.c.setCodes(person, x))
}

// The only computer is stolen, and the phone, too: the recovery file lets in a new one without any code and takes the old one out. Whatever the thief
// does meanwhile, wrong codes or calls without end, the owner works at once.
func TestLostComputer(t *testing.T) {
	m := startCodes(t, true)
	boss := m.boss()
	d := m.connected("SRV-ONE")
	first := m.c.access.Steps[0]
	floods := func() {
		for range mostSteps + 10 {
			_ = boss.Call("POST", "/v1/app/access", papers.NewStep{Step: papers.Step{Text: []byte("junk")}}, nil)
			_ = boss.Call("POST", "/v1/app/access", papers.NewStep{Step: first}, nil) // the main key has signed that, once
			_ = boss.Call("POST", "/v1/app/keys/ask", nil, nil)
		}
	}
	m.mistyped("u0")
	floods()
	m.codes.set("u0", "a new phone")
	who := m.who("u0")
	who.Installation, who.SignedInOn = "i-laptop", "i-laptop"
	fresh, err := client.NewApp(t.Context(), m.c.keys.server, "u0", who.Installation, newKey(), client.Post(http.DefaultClient, m.web(who)+"/app/certificate"))
	check(t, err)
	pc := appside.NewComputer()
	fresh.On, fresh.Typed, fresh.Policy, fresh.Computer = &pc, m.codes.phone("u0"), m.maker.Policy(), "PC-SOMEBODY"
	check(t, fresh.Load())
	r, err := fresh.Register(t.Context())
	check(t, err)
	list := *fresh.List
	me := list.People[0]
	r.Into(&me)
	list.People, list.Number, list.Made, list.Previous = []text.AccessPerson{me}, list.Number+1, uint64(time.Now().Unix()), nil
	key, err := m.mainKey.Key()
	check(t, err)
	var got papers.Access
	check(t, fresh.Call("GET", "/v1/app/access", nil, &got))
	all, err := appside.AllRecovery(list, m.mainKey, got)
	check(t, err)
	// The thief may have copied the key for recordings, so there is a new one, and the one before hangs on it.
	recordings, err := lock.NewKey()
	check(t, err)
	settings := *list.Settings
	settings.Recordings = lock.Public(recordings)
	list.Settings = &settings
	whole, err := key.Sign(list.ApprovalAccess)
	check(t, err)
	n := papers.NewStep{Step: papers.Step{Whole: &whole}, Locked: []papers.Locked{r.Locked}}
	n.Older, err = appside.LockOlder(list, all)
	check(t, err)
	n.Recovery, err = appside.LockRecovery(list, recordings)
	check(t, err)
	box, err := appside.LockRecordings(list, me, recordings)
	check(t, err)
	n.Recordings = map[string]papers.Bytes{me.ID: box}
	looks := m.codes.looks()
	check(t, fresh.Call("POST", "/v1/app/access", n, nil))
	if m.codes.looks() != looks || m.c.codes["u0"].Which != "a new phone" {
		t.Error("the way back asks for a code, or the new phone doesn't count:", m.c.codes)
	}
	check(t, fresh.Load())
	if l := m.c.access.Older; len(l) == 0 || len(l[len(l)-1].Box) == 0 {
		t.Error("the key for the recordings so far is gone")
	}
	if !slices.ContainsFunc(m.c.list.Devices, func(h text.AccessDeviceHash) bool { return text.ShortCode(h.Keys) == d.Code() }) {
		t.Error("the device is gone")
	}
	floods()
	check(t, fresh.Change(t.Context(), func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "PCs"}} }, nil))
	if boss.On == nil || m.c.list.Counts("u0", text.Hash{}) {
		t.Error("something counts that nobody knows")
	}
	old, _, _ := boss.On.Of(m.c.list.People[0])
	if old != (text.AccessComputer{}) {
		t.Error("the lost computer still counts")
	}
}

// A live view and recordings of a device ask for a code, and with a critical device only a security key counts.
func TestCodesAtCritical(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	settings := func(c *text.ApprovalAccess) { s := *m.c.list.Settings; s.Codes = true; c.Settings = &s }
	check(t, boss.Change(t.Context(), settings, nil))
	m.connected("SRV-ONE")
	check(t, boss.Call("POST", "/v1/app/people/u4/invite", nil, nil))
	dora := m.coder("u4")
	r, err := dora.Register(t.Context())
	check(t, err)
	check(t, boss.LetIn(t.Context(), codeOf(r), true, func(c *text.ApprovalAccess, p *text.AccessPerson) {
		p.Manages = true
		c.Grants = []text.AccessGrant{{Who: access.PersonName(p.ID), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal, text.SessionWatch}}}
	}))
	check(t, dora.Load())
	_, err = dora.Ticket(t.Context(), m.find(dora, "SRV-ONE"), nil)
	check(t, err)
	check(t, boss.Critical(t.Context(), m.find(boss, "SRV-ONE"), 1))
	looks := m.codes.looks()
	dora.Why = "The database is full"
	check(t, dora.Load())
	_, err = dora.Ticket(t.Context(), m.find(dora, "SRV-ONE"), nil)
	refused(t, papers.CodeOnlyKey, err)
	refused(t, papers.CodeOnlyKey, dora.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Critical = []text.AccessCritical{{Device: dora.List.Critical[0].Device, Through: dora.List.Critical[0].Device}}
	}, nil))
	if m.codes.looks() != looks {
		t.Error("a code was looked at for a critical device")
	}
}

// Whoever has only a code opens no recording that shows a device which is critical, or was since then: not under another name, not after it was
// taken out of the list, and not after a new start of the server.
func TestCriticalRecordings(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionWeb, text.SessionTerminal)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { s := *m.c.list.Settings; s.Codes = true; c.Settings = &s }, nil))
	check(t, boss.Call("POST", "/v1/app/people/u4/invite", nil, nil))
	dora := m.coder("u4")
	r, err := dora.Register(t.Context())
	check(t, err)
	check(t, boss.LetIn(t.Context(), codeOf(r), true, nil))
	one := m.find(boss, "SRV-ONE")
	keys, err := text.Read[text.KeyAgent](one.Keys)
	check(t, err)
	v := aSwitch(boss.List.Groups[0].ID)
	id, _, err := boss.Reach(t.Context(), one, v, true)
	check(t, err)
	ended := func() text.ID {
		run := m.runs(boss, 1)[0]
		check(t, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
		m.complete(boss, run.Session)
		return run.Session
	}
	page, err := m.page(carla, "SWITCH-3")
	check(t, err)
	ofSwitch := ended()
	<-page.ended
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "hello")
	ofServer := ended()
	open := func(session text.ID) error {
		_, err := dora.Recording(t.Context(), keys, session, "a look")
		return err
	}
	check(t, open(ofSwitch))
	check(t, open(ofServer))

	target := func() *access.Target { return m.c.access.target(func(x access.Target) bool { return x.ID == id }) }
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Critical = []text.AccessCritical{target().Mark(1)} }, nil))
	refused(t, papers.CodeOnlyKey, open(ofSwitch))
	check(t, open(ofServer))
	v.ID, v.Name = id, "CORE-SWITCH"
	_, _, err = boss.Reach(t.Context(), one, v, true)
	check(t, err)
	refused(t, papers.CodeOnlyKey, open(ofSwitch))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Critical = []text.AccessCritical{target().Mark(0)} }, nil))
	refused(t, papers.CodeOnlyKey, open(ofSwitch))

	check(t, boss.Critical(t.Context(), m.find(boss, "SRV-ONE"), 1))
	refused(t, papers.CodeOnlyKey, open(ofServer))
	at, err := boss.Place(m.find(boss, "SRV-ONE"))
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Gone = []string{access.DeviceName(at.Keys), access.DeviceName(target().Stands.Keys)}
	}, nil))
	refused(t, papers.CodeOnlyKey, open(ofServer))
	refused(t, papers.CodeOnlyKey, open(ofSwitch))
	var all papers.Recordings
	check(t, boss.Call("GET", "/v1/app/recordings", nil, &all))
	if len(all.Recordings) != 2 || !all.Recordings[0].Critical || !all.Recordings[1].Critical {
		t.Errorf("the apps don't hear of it: %+v", all.Recordings)
	}

	m.stop()
	m.start()
	kept, _ := m.c.recordings.about(ofSwitch)
	unknown, later := kept.Recording, kept.Recording
	unknown.Shows = nil // one from before
	later.Began += int64(2 * clocks / time.Second)
	if !m.c.ofCritical(kept.Recording) || !m.c.ofCritical(unknown) || m.c.ofCritical(later) {
		t.Error("after a new start of the server, one of which nobody knows what it shows, or one from after that time")
	}
}
