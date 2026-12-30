package remote

import (
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// confirms is what the page does with a phone: it shows what the phone shows, and waits.
func (a *app) confirms(x *OnPhone, err error) error {
	if err != nil || x == nil {
		return err
	}
	return a.PhoneAnswers()
}

func (a *app) confirmPhone(shown Asks, give Rights, onPhone bool) error {
	d, err := a.ConfirmPhone(a.newest(), shown, true, give)
	if err != nil {
		return err
	}
	return a.confirms(a.Sign(d.ID, onPhone))
}

func (a *app) removePhone(person, key string, onPhone bool) error {
	d, err := a.RemovePhone(a.newest(), person, key)
	if err != nil {
		return err
	}
	return a.confirms(a.Sign(d.ID, onPhone))
}

// hasPhone gives somebody a phone that counts, without the way in the app.
func (s *standIn) hasPhone(username string) *phone {
	p := s.newPhone(username)
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		who, _ := s.list.Person("id-" + username)
		who.Phones = append(slices.Clone(who.Phones), p.listed())
		c.People = []text.AccessPerson{who}
		x := *s.list.Settings
		x.Phones, c.Settings = true, &x
	})
	return p
}

// sameOnPhone: the app shows exactly the words that the phone shows.
func sameOnPhone(t testing.TB, p *phone, x *OnPhone) {
	t.Helper()
	if last := p.shown[len(p.shown)-1]; x == nil || x.Title != last.Title || !reflect.DeepEqual(x.Fields, last.Fields) {
		t.Errorf("the app shows %+v, and the phone %+v", x, last)
	}
}

// One admin adds an own phone: nobody else confirms it, so it stands on the own page Waiting for you, and is shown twice.
func TestPhoneOfOneAdmin(t *testing.T) {
	s := newStandIn(t)
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { s.list.Choose(c, true) })
	s.second, s.AddPhone = nil, true
	a, p := s.app(t, "anna"), s.newPhone("anna")
	if err := a.confirms(a.AddPhone()); err != nil {
		t.Fatal(err)
	}
	x := a.access(t)
	if len(x.Waiting) != 1 || x.Waiting[0].Code != p.code() || x.OwnPhone == nil {
		t.Fatalf("%+v", x.Waiting)
	}
	d := must(a.ConfirmPhone(x.List, x.Waiting[0], true, Rights{}))
	if err := a.signs(d, nil); err != nil || d.Again == 0 || a.access(t).Phone {
		t.Fatal("one touch, and the phone opens connections:", err, d)
	}
	if err := a.signs(a.AnswerChange(d.Again, d.Again, true)); err != nil || a.touches != 2 || !a.access(t).Phone {
		t.Error(err, a.touches)
	}
}

// Somebody without a security key adds a phone. A colleague compares its code and lets him in with one touch, and then
// the phone opens a terminal.
func TestPhone(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a, peter := s.app(t, "anna"), s.app(t, "peter")
	if x := peter.access(t); x.Registered || x.Phone || x.AddPhone || x.OwnPhone != nil {
		t.Errorf("%+v", x)
	}
	if s.AddPhone = true; !peter.access(t).AddPhone {
		t.Error("the page doesn't offer to add a phone")
	}
	if _, err := peter.AddPhone(); code(err) != codeNoNewPhone {
		t.Error("ProIdentity knows no phone of peter:", err)
	}
	p := s.newPhone("peter")
	x, err := peter.AddPhone()
	if err != nil {
		t.Fatal(err)
	}
	if sameOnPhone(t, p, x); x.Title != "Register phone" || !slices.Contains(x.Fields, approval.Field{Label: "Username", Value: "peter"}) || !slices.Contains(x.Fields, approval.Field{Label: "Server", Value: "Example"}) {
		t.Errorf("%+v", x)
	}
	if err := peter.PhoneAnswers(); err != nil {
		t.Fatal(err)
	}
	own := peter.access(t).OwnPhone
	if own == nil || own.Code != p.code() {
		t.Fatalf("%+v, but the phone shows %s", own, p.code())
	}
	if x := peter.access(t); x.Registered || x.Phone || len(peter.devices(t)) != 0 {
		t.Errorf("a phone counts that nobody has confirmed: %+v", x)
	}

	waiting := a.access(t).Waiting
	if len(waiting) != 1 || !waiting[0].Phone || waiting[0].Code != p.code() || waiting[0].Username != "peter" || waiting[0].Computer != "PC-PETER" || waiting[0].Several {
		t.Fatalf("%+v", waiting)
	}
	group := a.access(t).Groups[0].ID
	give := Rights{Groups: []Grant{{Group: group, Terminal: true, CopyFrom: true}}}
	for what, change := range map[string]func(*Asks){"code": func(v *Asks) { v.Code = "0000" }, "name": func(v *Asks) { v.Username = "petra" }, "computer": func(v *Asks) { v.Computer = "PC-2" }} {
		shown := waiting[0]
		if change(&shown); code(a.confirmPhone(shown, give, false)) != codeRequest || a.touches != 0 {
			t.Error("confirmed with another", what)
		}
	}
	if err := a.confirmPhone(waiting[0], give, false); err != nil || a.touches != 1 {
		t.Fatal(err, a.touches)
	}
	if x := a.access(t); len(x.Waiting) != 0 || len(x.People) != 4 || len(x.People[3].Phones) != 1 || x.People[3].Phones[0].Code != p.code() || !reflect.DeepEqual(x.People[3].Groups, give.Groups) {
		t.Errorf("%+v", x)
	}
	if x := peter.access(t); !x.Registered || !x.Phone || x.OwnPhone != nil || len(x.Phones) != 1 || len(x.Keys) != 0 {
		t.Errorf("%+v", x)
	}

	// He never has a choice, and needs none.
	peter.devices(t)
	id := must(peter.Connect(peter.idOf(d), Login{User: "root"}))
	st := peter.Next(id)
	if st.Do != doApprove || st.Approve.Other != "" || !st.Approve.CopyFrom || st.Approve.CopyTo {
		t.Fatalf("%+v", st)
	}
	expect(t, peter.after(id), doPassword, "")
	sameOnPhone(t, p, st.Approve.Phone)
	for _, f := range []approval.Field{{Label: "Requested by", Value: "peter"}, {Label: "From computer", Value: "PC-PETER"}, {Label: "Code", Value: text.ShortCode(must(peter.control(t.Context())).keys)},
		{Label: "Device", Value: "SRV-WEB01"}, {Label: "Session", Value: "Terminal"}, {Label: "Files", Value: "from the device"}} {
		if !slices.Contains(st.Approve.Phone.Fields, f) {
			t.Errorf("%+v is missing in %+v", f, st.Approve.Phone)
		}
	}
	if peter.touches != 0 {
		t.Error("a security key is asked, too")
	}

	// No is no, and so is no answer.
	for says, want := range map[string]string{"denied": papers.CodeDenied, "nobody": papers.CodeNoAnswer} {
		p.says = func(approval.PhoneRequest) string { return says }
		if st := peter.last(must(peter.Connect(peter.idOf(d), Login{User: "root"}))); st.Why != want || st.Other != "" {
			t.Errorf("%s: %+v", says, st)
		}
	}

	// He gives up. The request is still on the phone, so there is no second one beside it, and a later yes opens nothing.
	p.says = func(approval.PhoneRequest) string { return "" }
	id = must(peter.Connect(peter.idOf(d), Login{User: "root"}))
	if st := peter.Next(id); st.Do != doApprove {
		t.Fatalf("%+v", st)
	}
	for n := 0; n < 5; time.Sleep(5 * time.Millisecond) { // it rings
		s.mu.Lock()
		n = len(p.shown)
		s.mu.Unlock()
	}
	_ = peter.Close(id)
	st = peter.last(must(peter.Connect(peter.idOf(d), Login{User: "root"})))
	if until, err := strconv.ParseInt(st.Detail, 10, 64); st.Why != papers.CodePhoneBusy || err != nil || time.Until(time.Unix(until, 0)) < time.Minute {
		t.Errorf("%+v", st)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p.shown) != 5 {
		t.Error("the phone was asked", len(p.shown), "times")
	}
}

// Nobody has to compare the code of a phone before it is added. It works, but everybody reads that nobody has, until somebody does.
func TestPhoneNotCompared(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a, peter := s.app(t, "anna"), s.app(t, "peter")
	s.AddPhone = true
	p := s.newPhone("peter")
	if _, err := peter.AddPhone(); err != nil {
		t.Fatal(err)
	}
	if err := peter.PhoneAnswers(); err != nil {
		t.Fatal(err)
	}
	give := Rights{Groups: []Grant{{Group: a.access(t).Groups[0].ID, Terminal: true}}}
	c := must(a.ConfirmPhone(a.newest(), a.access(t).Waiting[0], false, give))
	if i := slices.IndexFunc(c.Facts, func(f access.Fact) bool { return f.What == access.FactPhone }); i < 0 || !c.Facts[i].NotCompared {
		t.Fatalf("whoever confirms it doesn't read it: %+v", c.Facts)
	}
	if err := a.confirms(a.Sign(c.ID, false)); err != nil {
		t.Fatal(err)
	}
	peter.devices(t)
	if st := peter.Next(must(peter.Connect(peter.idOf(d), Login{User: "root"}))); st.Do != doApprove || st.Approve.Phone == nil {
		t.Errorf("the phone isn't asked: %+v", st)
	}
	of := func(who *app) Key { x := who.access(t); return x.People[len(x.People)-1].Phones[0] }
	k := of(a)
	if own := peter.access(t).Phones; !k.NotCompared || len(own) != 1 || !own[0].NotCompared || k.Code != p.code() {
		t.Errorf("no mark: %+v, %+v", k, own)
	}
	if _, err := a.ComparePhone(a.newest(), "id-peter", k.ID, "0000-0000-0000-0000"); code(err) != codeRequest {
		t.Error("compared with another code:", err)
	}
	c = must(a.ComparePhone(a.newest(), "id-peter", k.ID, k.Code))
	if len(c.Facts) != 1 || c.Facts[0].What != access.FactCompared || !c.Facts[0].More || c.Facts[0].Who != "peter" || c.Facts[0].Code != k.Code {
		t.Fatalf("%+v", c.Facts)
	}
	if err := a.confirms(a.Sign(c.ID, false)); err != nil {
		t.Fatal(err)
	}
	if of(a).NotCompared || of(peter).NotCompared {
		t.Error("the mark stays")
	}
}

// Whoever has a key and a phone chooses, for every kind of connection.
func TestPhoneOrKey(t *testing.T) {
	s, srv, a := behindSRV(t)
	pc := s.addPC("PC-RECEPTION", &fakedesk.Screen{})
	id := a.adds(t, NewTarget{Through: a.idOf(srv), Name: "SWITCH-3", Group: a.access(t).Groups[0].ID, Address: switchAddress, Web: []uint64{443}, SSH: 22}, true)
	a.windows(t)
	p := s.hasPhone("anna")
	a.devices(t)
	a.touches = 0
	watched := a.terminal(t, srv)
	if a.touches != 1 {
		t.Error("asked for the phone, but nobody wanted that")
	}
	a.running(t)
	var session string
	for name := range a.Service.running {
		session = name
	}
	page := func(phone bool) (string, error) { return a.Page(id, false, map[string]string{"old": "old"}, phone, "") }
	for what, c := range map[string]struct {
		open func(phone bool) (string, error)
		says string
	}{
		"a terminal":             {func(on bool) (string, error) { return a.Connect(a.idOf(srv), Login{User: "root", Phone: on}) }, "Terminal"},
		"a screen":               {func(on bool) (string, error) { return a.Screen(a.idOf(pc), true, on, "", "", false) }, "See and control the screen"},
		"a screen, only seen":    {func(on bool) (string, error) { return a.Screen(a.idOf(pc), false, on, "", "", false) }, "Only see the screen"},
		"a terminal of a switch": {func(on bool) (string, error) { return a.Connect(id, Login{User: "admin", Phone: on}) }, "Terminal"},
		"a page":                 {page, "Web page"},
		"a live view":            {func(on bool) (string, error) { return a.Watch(session, on, "") }, "Live view"},
	} {
		for _, on := range []bool{true, false} {
			touches, asked := a.touches, len(p.shown)
			x := must(c.open(on))
			st := a.Next(x)
			if st.Do != doApprove || (st.Approve.Phone != nil) != on || st.Approve.Other != map[bool]string{true: byKey, false: byPhone}[on] {
				t.Fatalf("%s, phone %v: %+v", what, on, st)
			}
			if st := a.Next(x); st.Do != doApproved {
				t.Fatalf("%s, phone %v: %+v", what, on, st)
			}
			if on {
				sameOnPhone(t, p, st.Approve.Phone)
				if !slices.Contains(st.Approve.Phone.Fields, approval.Field{Label: "Session", Value: c.says}) {
					t.Errorf("%s: %+v", what, st.Approve.Phone)
				}
				touches--
			} else {
				asked--
			}
			if a.touches != touches+1 || len(p.shown) != asked+1 {
				t.Errorf("%s, phone %v: %d touches and %d questions more", what, on, a.touches-touches, len(p.shown)-asked)
			}
			_ = a.Close(x)
		}
	}
	_ = a.Close(watched)

	// If one of them doesn't approve it, the page offers the other one, but never by itself.
	p.says = func(approval.PhoneRequest) string { return "denied" }
	if st := a.last(must(a.Connect(a.idOf(srv), Login{User: "root", Phone: true}))); st.Why != papers.CodeDenied || st.Other != byKey {
		t.Errorf("%+v", st)
	}
	x := a.terminal(t, srv)
	_ = a.Input(x, []byte("exit\r"))
	if st := a.last(x); st.Why != terminal.WhyExit || st.Other != "" {
		t.Errorf("it was approved already: %+v", st)
	}
	// Somebody takes away the right of all phones.
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		x := *s.list.Settings
		x.Phones, c.Settings = false, &x
	})
	if now := a.access(t); now.Phone || len(now.Phones) != 1 {
		t.Errorf("%+v", now)
	}
	if st := a.Next(must(a.Connect(a.idOf(srv), Login{User: "root", Phone: true}))); st.Do != doApprove || st.Approve.Phone != nil || st.Approve.Other != "" {
		t.Errorf("%+v", st)
	}
	s.hasPhone("anna")
	a.use(s.newKey(), nil)
	if st := a.last(must(a.Connect(a.idOf(srv), Login{User: "root"}))); st.Why != codeKeyUnknown || st.Other != byPhone {
		t.Errorf("%+v", st)
	}
}

// A phone confirms that a phone goes, and nothing else.
func TestPhoneSteps(t *testing.T) {
	s := newStandIn(t)
	s.AddPhone = true
	a, jana, peter := s.app(t, "anna"), s.app(t, "jana"), s.app(t, "peter")
	adds := func(x *app, username string) (*phone, Asks) {
		t.Helper()
		p := s.newPhone(username)
		if err := x.confirms(x.AddPhone()); err != nil {
			t.Fatal(err)
		}
		return p, a.access(t).Waiting[0]
	}
	annas := s.newPhone("anna")
	p, waits := adds(jana, "jana")
	if err := a.confirmPhone(waits, Rights{}, true); code(err) != codeNoPhone || len(annas.shown) != 0 {
		t.Error("anna has no phone here that counts:", err)
	}
	if err := a.confirmPhone(waits, Rights{Manages: true}, false); err != nil {
		t.Fatal(err)
	}
	if x := jana.access(t); x.Manage || len(x.Phones) != 1 || x.Phones[0].Code != p.code() {
		t.Errorf("jana was in the list, so she gets no rights with a phone: %+v", x)
	}

	annas = s.hasPhone("anna")
	a.access(t)
	if a.touches != 1 {
		t.Error(a.touches)
	}
	_, waits = adds(peter, "peter")
	if err := a.confirmPhone(waits, Rights{Manages: true}, true); code(err) != codeNoPhone || len(annas.shown) != 0 {
		t.Error("rights can only be given with a security key:", err)
	}
	if err := a.confirmPhone(waits, Rights{}, true); code(err) != codeNoPhone || len(annas.shown) != 0 {
		t.Error("a phone lets another phone in:", err)
	}
	if err := a.confirmPhone(waits, Rights{}, false); err != nil {
		t.Fatal(err)
	}
	if x := peter.access(t); !x.Phone || a.touches != 2 {
		t.Errorf("%+v after %d touches", x, a.touches)
	}

	// Cancelled, denied, and a colleague who was faster.
	peters := peter.access(t).Phones[0].ID
	annas.says = func(approval.PhoneRequest) string { return "" }
	if _, err := a.Sign(must(a.RemovePhone(a.newest(), "id-peter", peters)).ID, true); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, a.CancelKey)
	if err := a.PhoneAnswers(); code(err) != codePhoneCancelled {
		t.Error(err)
	}
	delete(s.rings, "id-anna")
	annas.says = func(approval.PhoneRequest) string { return "denied" }
	if err := a.removePhone("id-peter", peters, true); code(err) != papers.CodeDenied {
		t.Error(err)
	}
	annas.says = func(approval.PhoneRequest) string { return "approved" }
	old := a.newest()
	s.may("jana", text.SessionTerminal)
	if _, err := a.RemovePhone(old, "id-peter", peters); code(err) != papers.CodeOldList {
		t.Error("confirmed with a list that isn't on the page any more:", err)
	}
	s.before = func() { s.list.Number++ }
	if err := a.removePhone("id-peter", peters, true); code(err) != papers.CodeOldList {
		t.Error(err)
	}
	s.before = nil
	s.list.Number--

	// The last own phone goes only with a security key, another one's with the phone, too.
	if err := peter.removePhone("id-peter", peters, true); code(err) != codeNoPhone {
		t.Error("a phone takes itself away:", err)
	}
	if err := a.removePhone("id-peter", peters, true); err != nil {
		t.Error(err)
	}
	if x := peter.access(t); x.Phone || x.Registered {
		t.Errorf("%+v", x)
	}
	if err := a.removePhone("id-anna", a.access(t).Phones[0].ID, false); err != nil || a.access(t).Phone {
		t.Error(err)
	}
}

// What a hacked server says about a phone.
func TestFalsePhone(t *testing.T) {
	s := newStandIn(t)
	s.AddPhone = true
	d := s.add("SRV-WEB01", "web01", "", true)
	a, peter := s.app(t, "anna"), s.app(t, "peter")
	eves := s.newPhone("eve")
	eve := eves.public()
	// Everything in it is right, but it is eve's.
	of := func(id, username string) func(*papers.WaitingPhone) {
		return func(w *papers.WaitingPhone) {
			x := who{id, username, "PC-EVE"}
			v, asks := s.registers(x)
			*w = s.agreed(x, v, eves, eves.sign(asks, "approved"))
		}
	}
	for what, change := range map[string]func(*papers.WaitingPhone){
		"for another person":                  func(w *papers.WaitingPhone) { w.Person = "id-eve" },
		"of somebody else":                    of("id-eve", "eve"),
		"with the name of somebody else":      of("id-peter", "jana"),
		"with another key than it has signed": func(w *papers.WaitingPhone) { w.Key = eve[:] },
		"that has agreed to nothing":          func(w *papers.WaitingPhone) { w.Answer = papers.PhoneApproval{} },
	} {
		s.newPhone("peter")
		s.Registered = change
		if err := peter.confirms(peter.AddPhone()); code(err) != codeAsks {
			t.Errorf("a phone %s: %v", what, err)
		}
		if x, y := a.access(t), peter.access(t); len(x.Waiting) != 0 && x.Waiting[0].Username != "eve" || y.OwnPhone != nil {
			t.Errorf("a phone %s is shown: %+v %+v", what, x.Waiting, y.OwnPhone)
		}
	}
	// Two that wait for one person: one of them may be a stranger's.
	s.Registered, s.waits = nil, nil
	var two []papers.WaitingPhone
	for range 2 {
		s.newPhone("peter")
		if err := peter.confirms(peter.AddPhone()); err != nil {
			t.Fatal(err)
		}
		two = append(two, s.waits...)
	}
	two[1].Reset = true // ProIdentity says so of this one, and the colleague is warned
	s.waits = two
	x := a.access(t).Waiting
	if len(x) != 2 || !x[0].Several || !x[1].Several || x[0].Reset || !x[1].Reset {
		t.Fatalf("%+v", x)
	}
	x[1].Reset = false
	if err := a.confirmPhone(x[1], Rights{}, false); code(err) != codeRequest {
		t.Error("confirmed without the warning:", err)
	}

	// The server wants something else approved: the app stops before the phone rings.
	p := s.hasPhone("anna")
	s.Ask = func(v *text.ApprovalConnection) { v.Computer = "PC-EVE" }
	a.devices(t)
	if st := a.last(must(a.Connect(a.idOf(d), Login{User: "root", Phone: true}))); st.Why != codeAsks || len(p.shown) != 0 {
		t.Errorf("%+v", st)
	}
}

// Why a phone isn't asked, in words that mean something else for connections.
func TestPhoneProblems(t *testing.T) {
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", &fakedesk.Screen{})
	s.hasPhone("anna")
	a := s.app(t, "anna")
	for given, want := range map[string]string{papers.CodeOff: codePhoneOff, papers.CodeLimit: codePhoneLimit, papers.CodePhoneBusy: papers.CodePhoneBusy, papers.CodePhonePause: papers.CodePhonePause,
		papers.CodePhoneAway: papers.CodePhoneAway, papers.CodeNoPhone: codeNoPhone} {
		s.PhoneFails = papers.Error{Code: given, Error: "no", Until: 1798300000}
		if st := a.last(must(a.Screen(a.idOf(d), true, true, "", "", false))); st.Why != want || st.Detail != "1798300000" || st.Other != byKey {
			t.Errorf("%s: %+v", given, st)
		}
	}
	// Nobody knows whether a request was made: it isn't sent again.
	s.PhoneFails, s.rang = papers.Error{Code: codeRelay}, 0
	if st := a.last(must(a.Screen(a.idOf(d), true, true, "", "", false))); st.Why != codeRelay || s.rang != 1 {
		t.Errorf("%+v after %d questions", st, s.rang)
	}
	// The security key works all the same.
	if st := a.after(must(a.Screen(a.idOf(d), true, false, "", "", false))); st.Do != doState {
		t.Errorf("%+v", st)
	}
	if err := a.removePhone("id-anna", a.access(t).Phones[0].ID, false); err != nil {
		t.Error(err)
	}
}
