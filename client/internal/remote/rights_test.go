package remote

import (
	"context"
	"crypto/hpke"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

func (a *app) access(t testing.TB) Access {
	t.Helper()
	x, err := a.Access()
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// The first admin sets up a server, somebody types the code there, and everything works. Later all
// security keys are lost, and the recovery file with its code is the way back.
func TestSetUp(t *testing.T) {
	s := emptyStandIn(t)
	maker := softkey.Shared()
	s.policy, s.newKey = maker.Policy(), func() securitykey.Token { return softkey.Token{Key: softkey.New(maker)} }
	a := s.newApp(t, "anna")
	a.use(s.newKey(), nil)
	show := func(want string) State {
		t.Helper()
		st, err := a.State()
		if err != nil || st.Show != want {
			t.Fatalf("%+v %v, expected %q", st, err, want)
		}
		return st
	}
	show("setup")
	if st, err := s.newApp(t, "peter").State(); err != nil || st.Show != "" { // no administrator
		t.Errorf("%+v %v", st, err)
	}
	if err := a.Finish(); code(err) != codeNothing {
		t.Error("finished before it has begun:", err)
	}
	s.AskKey = func(v *text.ApprovalRegisterKey) { v.Person = "id-eve" }
	if err := a.SetUp("Servers", false, false); code(err) != codeAsks || a.touches != 0 {
		t.Error("the security key is registered for somebody else:", err)
	}
	s.AskKey = nil
	if err := a.SetUp("Servers", false, false); err != nil {
		t.Fatal(err)
	}
	if a.touches != 2 {
		t.Error("the set-up needs", a.touches, "touches")
	}
	if err := a.Finish(); code(err) != codeNotSaved {
		t.Error("finished without the recovery file:", err)
	}
	a.save = filepath.Join(t.TempDir(), "recovery.json")
	recovery, err := a.SaveRecoveryFile()
	if err != nil || len(recovery) != 39 {
		t.Fatal(recovery, err)
	}
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	st := show("confirm")
	if want := must(access.Code(s.steps[0])); st.Code != want {
		t.Errorf("the app shows %q, but the server waits for %q", st.Code, want)
	}
	// Nobody finds the main key in the app's folder.
	b := must(os.ReadFile(a.memory.path()))
	if strings.Contains(string(b), "own_main_key") {
		t.Error("the app keeps the main key")
	}

	// Somebody has typed the code on the server.
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse}, Server: &s.Server.Server}
	show("ready") // nobody compares a code again
	x := a.access(t)
	if !x.Registered || !x.Manage || !x.Recordings || x.Colleague || len(x.Keys) != 1 || len(x.Groups) != 1 || x.Groups[0].Name != "Servers" || x.Own != "" || len(x.Waiting) != 0 ||
		x.Keys[0].Model != "Software key" {
		t.Errorf("%+v", x)
	}

	// The way back, on another computer.
	b2 := s.app(t, "anna")
	b2.use(s.newKey(), nil)
	b2.choose = a.save
	if name, err := b2.ChooseRecoveryFile(); err != nil || name != "recovery.json" {
		t.Fatal(name, err)
	}
	if _, err := b2.Recover(text.ListCode(text.Hash{1}), nil, true, false, false, false); code(err) != codeFile || b2.touches != 0 {
		t.Error("another code opens the file:", err)
	}
	s.newer = 9 // a device knows more than the server, which was put back to an older state
	x2 := b2.access(t)
	if i := slices.IndexFunc(x2.News.Alerts, func(y Alert) bool { return y.Kind == papers.AlertOlder }); !x2.Older || i < 0 || !slices.Equal(x2.News.Alerts[i].Who, []string{"jana"}) || x2.News.Alerts[i].Device != "SRV-DB01" || x2.OlderOn != "SRV-DB01" || !slices.Equal(x2.OlderBy, []string{"jana"}) {
		t.Errorf("%+v", x2)
	}
	if err := b2.SetGroup("", "Office"); code(err) != codeOlder {
		t.Error("somebody could sign what nobody would take:", err)
	}
	if older, err := b2.Recover(" "+strings.ToLower(recovery[:20])+"\n"+recovery[20:], nil, true, false, false, false); err != nil || !older {
		t.Fatal(err)
	}
	if s.list.Number != 10 {
		t.Error("the new list has the number", s.list.Number)
	}
	s.newer = 0
	now := b2.access(t)
	if !now.Registered || !now.Manage || !now.Recordings || len(now.Keys) != 1 || now.Keys[0].ID == x.Keys[0].ID || len(now.Groups) != 1 {
		t.Errorf("%+v", now)
	}
	if err := b2.SetGroup("", "Office"); code(err) != papers.CodeTooFew {
		t.Error("one person alone gives something:", err)
	}
	own := Rights{Manages: true, Recordings: true}
	if err := a.SetPerson("id-anna", own); code(err) != codeKeyUnknown {
		t.Error("the lost key still counts:", err)
	}
	if err := b2.SetPerson("id-anna", own); err != nil {
		t.Error("the new key can't confirm anything:", err)
	}
	// The recovery file of another server doesn't fit here.
	other := newStandIn(t)
	c := other.app(t, "anna")
	c.choose = a.save
	must(c.ChooseRecoveryFile())
	if _, err := c.Recover(recovery, nil, true, false, false, false); code(err) != codeFileOf {
		t.Error("the recovery file of another server:", err)
	}
}

// A colleague registers a security key, and both compare the code before it counts.
func TestLetSomebodyIn(t *testing.T) {
	s := newStandIn(t)
	s.add("SRV-WEB01", "web01", "", true)
	a, peter := s.app(t, "anna"), s.app(t, "peter")
	if x := peter.access(t); x.Registered || x.Manage || x.Own != "" || !x.Colleague {
		t.Errorf("%+v", x)
	}
	if got := must(a.Known()); len(got.People) != 1 || got.People[0].Username != "peter" || len(got.Roles) != 1 {
		t.Errorf("%+v", got)
	}
	if err := a.Invite("id-peter"); err != nil {
		t.Error(err)
	}

	// A key without a maker's proof that counts isn't registered at all.
	peter.use(softkey.Token{Key: softkey.New(softkey.NewMaker("Somebody else"))}, nil)
	if err := peter.RegisterKey(); code(err) != codeKeyModel {
		t.Error("a key without the maker's proof:", err)
	}
	peter.use(s.newKey(), nil)
	if err := peter.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	own := peter.access(t).Own
	waiting := a.access(t).Waiting
	if len(waiting) != 1 || waiting[0].Code != own || len(own) != 19 || waiting[0].Username != "peter" || waiting[0].Computer != "PC-PETER" || waiting[0].Before {
		t.Fatalf("%q %+v", own, waiting)
	}
	if err := peter.ConfirmKey(waiting[0], Rights{Manages: true}); code(err) != codeRequest {
		t.Error("peter lets himself in:", err)
	}
	group := a.access(t).Groups[0].ID
	give := Rights{Recordings: true, Groups: []Grant{{Group: group, Terminal: true}}}
	for what, change := range map[string]func(*Asks){"code": func(v *Asks) { v.Code = "0000" }, "name": func(v *Asks) { v.Username = "petra" }, "computer": func(v *Asks) { v.Computer = "PC-2" }} {
		shown := waiting[0]
		change(&shown)
		if err := a.ConfirmKey(shown, give); code(err) != codeRequest || a.touches != 0 {
			t.Errorf("confirmed, but the person has seen another %s: %v", what, err)
		}
	}
	// A hacked server puts another key for what is locked in its place: another code.
	real := s.asks[0].HPKE
	public := lock.Public(must(lock.NewKey()))
	s.asks[0].HPKE = public[:]
	if x := a.access(t).Waiting; len(x) != 1 || x[0].Code == own {
		t.Errorf("%+v", x)
	}
	if err := a.ConfirmKey(waiting[0], give); code(err) != codeRequest {
		t.Error("confirmed with another key than the compared one:", err)
	}
	s.asks[0].HPKE = real
	a.access(t)

	if err := a.ConfirmKey(waiting[0], give); err != nil {
		t.Fatal(err)
	}
	if a.touches != 1 {
		t.Error("letting somebody in needs", a.touches, "touches")
	}
	x := peter.access(t)
	if !x.Registered || x.Manage || !x.Recordings || x.Own != "" {
		t.Errorf("%+v", x)
	}
	if list := peter.devices(t); len(list) != 1 || !list[0].Terminal || list[0].Watch {
		t.Errorf("%+v", list)
	}
	// The same touch has locked the recordings key for him.
	r := must(peter.rights(t.Context()))
	if _, own, err := peter.approve(t.Context(), r, text.ApprovalOpenRecording{MainKey: r.list.MainKey, Session: text.ID{1}, Person: "id-peter", Username: "peter", App: r.keys, Reason: "a test",
		OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}, true); err != nil || lock.Public(own) != *r.me.HPKE {
		t.Error(err)
	}

	// He has lost his key: a new one takes its place, by the hand of a colleague.
	lost, fresh := s.people["peter"].Token, s.newKey()
	peter.use(fresh, nil)
	if err := peter.AskColleague(); code(err) != codeNothing {
		t.Error(err)
	}
	if err := errors.Join(peter.RegisterKey(), peter.AskColleague()); err != nil {
		t.Fatal(err)
	}
	x, waiting = peter.access(t), a.access(t).Waiting
	if x.Next || !x.Registered || len(waiting) != 1 || waiting[0].Code != x.Own || !waiting[0].Before {
		t.Fatalf("%+v %+v", x, waiting)
	}
	if err := a.ConfirmKey(waiting[0], give); err != nil {
		t.Fatal(err)
	}
	r = must(peter.rights(t.Context()))
	if _, _, err := peter.approve(t.Context(), r, r.change(), true); err != nil {
		t.Error("the new key:", err)
	}
	peter.use(lost, nil)
	if _, _, err := peter.approve(t.Context(), r, r.change(), false); code(err) != codeKeyUnknown {
		t.Error("the lost key still counts:", err)
	}
	peter.use(fresh, nil)

	// Rights taken away again, and somebody without the right to confirm.
	if err := peter.SetPerson("id-peter", Rights{Manages: true, Recordings: true}); code(err) != papers.CodeNotAllowed {
		t.Error("peter gives himself rights:", err)
	}
	if err := a.SetPerson("id-peter", Rights{}); err != nil {
		t.Fatal(err)
	}
	// He still sees which devices there are, to ask for access.
	if list := peter.devices(t); len(list) != 1 || list[0].Terminal || !slices.Equal(list[0].Ask, []string{text.SessionTerminal, text.AbilityCopyTo, text.AbilityCopyFrom}) || peter.access(t).Recordings {
		t.Errorf("%+v", list)
	}
	// Through a role, whose members the person has seen.
	role := must(a.Known()).Roles[0]
	if !slices.Equal(role.People, []string{"jana", "peter"}) {
		t.Fatalf("%+v", role)
	}
	wrong := role
	wrong.People = []string{"jana"}
	if err := a.SetRole(wrong, []Grant{{Group: group, Watch: true}}); code(err) != codeRequest {
		t.Error("confirmed other members than the person has seen:", err)
	}
	if err := a.SetRole(role, []Grant{{Group: group, Watch: true}}); err != nil {
		t.Fatal(err)
	}
	if list := peter.devices(t); len(list) != 1 || list[0].Terminal || !list[0].Watch {
		t.Errorf("%+v", list)
	}
	if err := a.RemovePerson("id-peter"); err != nil {
		t.Fatal(err)
	}
	if x := peter.access(t); x.Registered || len(peter.devices(t)) != 0 {
		t.Errorf("%+v", x)
	}
	if err := a.RemovePerson("id-anna"); code(err) != codeViewer {
		t.Error("nobody could see recordings any more:", err)
	}
}

// A second key of one's own: two touches with the new one, one with the present one. Then either
// opens everything, and the lost one goes.
func TestSecondKey(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	var first, second securitykey.Token = s.people["anna"].Token, s.newKey()
	if err := a.RegisterKey(); code(err) != codeKeyTwice {
		t.Error("the same key twice:", err)
	}
	a.touches = 0
	a.use(second, nil)
	if err := a.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	if x := a.access(t); !x.Next || len(x.Keys) != 1 {
		t.Errorf("%+v", x)
	}
	if err := a.ConfirmOwn(); code(err) != codeKeyUnknown {
		t.Error("the new key confirms itself:", err)
	}
	a.use(first, nil)
	s.before = func() { // somebody else is faster at the same moment
		s.before = nil
		s.mu.Unlock()
		s.may("jana", text.SessionWatch)
		s.mu.Lock()
	}
	if err := a.ConfirmOwn(); code(err) != papers.CodeOldList {
		t.Error(err)
	}
	a.touches--
	if err := a.ConfirmOwn(); err != nil {
		t.Fatal(err)
	}
	x := a.access(t)
	if x.Next || len(x.Keys) != 2 || a.touches != 4 {
		t.Errorf("%+v after %d touches", x, a.touches)
	}
	for _, key := range []securitykey.Token{first, second} { // one touch each, whichever key it is
		a.use(key, nil)
		r := must(a.rights(t.Context()))
		if _, own, err := a.approve(t.Context(), r, r.change(), true); err != nil || lock.Public(own) != *r.me.HPKE {
			t.Error(err)
		}
	}
	if err := a.RemoveKey("id-anna", x.Keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if now := a.access(t); len(now.Keys) != 1 || now.Keys[0] != x.Keys[1] {
		t.Errorf("%+v", now)
	}
	if err := a.RemoveKey("id-anna", x.Keys[1].ID); code(err) != codeRequest {
		t.Error("the last key is gone:", err)
	}
}

// From the line to a terminal, with one touch for the device.
func TestAddDevice(t *testing.T) {
	s := newStandIn(t)
	s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	line, err := a.NewLine()
	if err != nil || !strings.Contains(line.Line, " "+address+"/api/v1/remote/agent/install") {
		t.Fatal(line, err)
	}
	if _, err := newStandIn(t).asksToJoin(line.Line, "db01"); err == nil {
		t.Error("the line leads to another server, too")
	}
	shown, err := s.asksToJoin(line.Line, "db01.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.asksToJoin(line.Line, "db02"); err == nil {
		t.Error("one line for two devices")
	}
	list := must(a.Devices())
	if len(list.Waiting) != 1 || list.Waiting[0].Code != shown || list.Waiting[0].Computer != "db01.example.com" || len(list.Devices) != 1 {
		t.Fatalf("%q %+v", shown, list)
	}
	group := list.Devices[0].GroupID
	for _, x := range []struct{ code, name, want string }{{"0000-0000-0000-0000", "SRV-DB01", codeRequest}, {shown, "", codeName}, {shown, "a\u202eb", codeName}, {shown, "srv-web01", codeNameTaken}} {
		if err := a.AddDevice(x.code, x.name, group, ""); code(err) != x.want || a.touches != 0 {
			t.Errorf("%+v: %v", x, err)
		}
	}
	if err := a.AddDevice(shown, "SRV-DB01", "", "Databases"); err != nil {
		t.Fatal(err)
	}
	if a.touches != 1 {
		t.Error("adding a device needs", a.touches, "touches")
	}
	list = must(a.Devices())
	i := slices.IndexFunc(list.Devices, func(d Device) bool { return d.Name == "SRV-DB01" })
	if i < 0 || len(list.Waiting) != 0 || !list.Devices[i].OK || list.Devices[i].Group != "Databases" || !list.Devices[i].Terminal {
		t.Fatalf("%+v", list)
	}
	db := s.devices[1]
	_ = a.Close(a.terminal(t, db))

	// Another name and group, and out.
	id := a.idOf(db)
	if err := a.SetDevice(id, "SRV-DB02", group, ""); err != nil {
		t.Fatal(err)
	}
	if now := a.devices(t); !slices.ContainsFunc(now, func(d Device) bool { return d.Name == "SRV-DB02" && d.Group == "Servers" && d.ID == id }) {
		t.Errorf("%+v", now)
	}
	// A hacked server exchanges the keys of a device, so that a new name would confirm its own.
	entry := db.Entry
	s.otherKeys(db)
	a.devices(t)
	touches := a.touches
	if err := a.SetDevice(id, "SRV-DB03", group, ""); code(err) != papers.CodeNotFound || a.touches != touches {
		t.Error("keys that nobody has confirmed get a name:", err)
	}
	db.Entry = entry
	a.devices(t)
	if err := a.RemoveDevice(id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.list.Device(entry); err == nil {
		t.Error("the device still counts")
	}
}

// Somebody with peter's password registers a genuine key of his own in peter's name. Peter's app
// never shows him that one's code to read out.
func TestForeignKey(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-DB", "db", "", true)
	anna, peter, thief := s.app(t, "anna"), s.app(t, "peter"), s.app(t, "peter")
	if x := peter.access(t); x.Own != "" || x.Foreign {
		t.Errorf("%+v", x)
	}
	peter.use(s.newKey(), nil)
	if err := peter.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	x := peter.access(t)
	mine, waiting := x.Own, anna.access(t).Waiting
	if mine == "" || x.Foreign || len(waiting) != 1 || waiting[0].Several {
		t.Fatalf("%+v %+v", x, waiting)
	}

	thief.use(s.newKey(), nil)
	if err := thief.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	if x := peter.access(t); x.Own != mine || !x.Foreign {
		t.Errorf("peter reads out %q, but his own key has the code %q: %+v", x.Own, mine, x)
	}
	waiting = anna.access(t).Waiting
	if len(waiting) != 2 || !waiting[0].Several || !waiting[1].Several {
		t.Fatalf("anna isn't warned: %+v", waiting)
	}
	// Peter's own key doesn't wait any more, or a hacked server hides it: there is nothing to read out.
	all := s.asks
	s.asks = s.asks[1:]
	if x := peter.access(t); x.Own != "" || !x.Foreign {
		t.Errorf("%+v", x)
	}
	s.asks = all

	i := slices.IndexFunc(waiting, func(w Asks) bool { return w.Code == mine })
	if err := anna.ConfirmKey(waiting[i], Rights{Groups: []Grant{{Group: anna.access(t).Groups[0].ID, Terminal: true}}}); err != nil {
		t.Fatal(err)
	}
	if x := peter.access(t); !x.Registered || x.Own != "" || !x.Foreign {
		t.Errorf("%+v", x)
	}
	peter.devices(t)
	_ = peter.Close(peter.terminal(t, d))
	thief.devices(t)
	id := must(thief.Connect(thief.idOf(d), Login{User: "root"}))
	expect(t, thief.after(id), doEnd, codeKeyUnknown)

	// Another key instead of the first one: both are his own, and he reads out the newer one.
	other := s.app(t, "peter")
	s.asks = nil
	for range 2 {
		other.use(s.newKey(), nil)
		if err := errors.Join(other.RegisterKey(), other.AskColleague()); err != nil {
			t.Fatal(err)
		}
	}
	x, waiting = other.access(t), anna.access(t).Waiting
	if len(waiting) != 2 || x.Own != waiting[1].Code || x.Foreign {
		t.Errorf("%+v %+v", x, waiting)
	}
}

// Who gets the rights of a role: people of the signed list, by the name that they have there.
func TestRoleNames(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	give := []Grant{{Group: a.access(t).Groups[0].ID, Terminal: true}}
	role := must(a.Known()).Roles[0]
	if !slices.Equal(role.People, []string{"jana"}) || !slices.Equal(role.Without, []string{"peter"}) {
		t.Fatalf("%+v", role)
	}
	if err := a.SetRole(role, give); err != nil {
		t.Fatal(err)
	}
	if got := s.list.Roles[0].People; !slices.Equal(got, []string{"id-jana"}) {
		t.Error("signed for somebody who isn't in the list:", got)
	}

	// A hacked server calls jana otherwise.
	const people = `{"people":[{"id":"id-anna","username":"anna"},{"id":"id-jana","username":"peter"}],"roles":[{"id":"r1","name":"Technicians","people":["id-anna","id-jana"]}]}`
	s.whom = people
	if got, err := a.Known(); code(err) != codeRequest {
		t.Errorf("%+v %v", got, err)
	}
	touches := a.touches
	for _, shown := range [][]string{{"anna", "peter"}, {"anna", "jana"}} {
		if err := a.SetRole(Role{ID: "r1", Name: "Technicians", People: shown}, give); code(err) != codeRequest || a.touches != touches {
			t.Errorf("the page has shown %v: %v", shown, err)
		}
	}
	s.whom = strings.Replace(people, `,{"id":"id-jana","username":"peter"}`, "", 1) // it names her not at all
	if got := must(a.Known()).Roles[0].People; !slices.Equal(got, []string{"anna", "jana"}) {
		t.Error(got)
	}
}

// A hacked server puts another device behind the line that the person changes or removes.
func TestDeviceSwap(t *testing.T) {
	s := newStandIn(t)
	db, old := s.add("SRV-DB", "db", "", true), s.add("SRV-OLD", "old", "", true)
	a := s.app(t, "anna")
	if err := a.SetGroup("", "Practice"); err != nil {
		t.Fatal(err)
	}
	groups := a.access(t).Groups
	practice := groups[slices.IndexFunc(groups, func(g Group) bool { return g.Name == "Practice" })].ID
	id, before, touches := a.idOf(old), s.list.Number, a.touches
	s.lie = func(l []papers.Device) []papers.Device {
		x := l[slices.IndexFunc(l, func(d papers.Device) bool { return d.ID == db.ID })]
		x.ID = old.ID
		return []papers.Device{x}
	}
	for _, x := range []struct { // in this order: the first one asks the server anew
		what   string
		change func() error
	}{
		{"another group", func() error { return a.SetDevice(id, "SRV-OLD", practice, "") }},
		{"removed", func() error { return a.RemoveDevice(id) }},
	} {
		what, change := x.what, x.change
		if err := change(); code(err) != papers.CodeNotFound {
			t.Errorf("%s: %v", what, err)
		}
		a.devices(t) // the page asks again while the dialog is open
		if err := change(); code(err) != papers.CodeNotFound || s.list.Number != before || a.touches != touches {
			t.Errorf("%s after the next question: %v, list %d, %d touches", what, err, s.list.Number, a.touches)
		}
	}
	if _, err := s.list.Device(db.Entry); err != nil {
		t.Error("the other device was changed:", err)
	}
	s.lie = nil
	a.devices(t)
	if err := a.RemoveDevice(id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.list.Device(old.Entry); err == nil {
		t.Error("SRV-OLD still counts")
	}
}

// A hacked server lets peter's key wait under the ID of somebody else, or under his name with
// another ID. Then peter would take this one's place.
func TestKeyUnderAnotherID(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	asks := func(person, username string) {
		v := text.ApprovalRegisterKey{Server: s.Private.Server, Person: person, Username: username, OneTimeValue: text.OneTimeValue{Random: text.Random{7}}}
		k := must(appside.Register(t.Context(), s.newKey(), s.policy, v, nil))
		s.proven = map[string]papers.Locked{string(k.Access.Credential): k.Locked}
		s.asks = []papers.WaitingKey{{Person: person, Username: username, Computer: "PC-PETER", Register: k.Register, Object: k.Object, HPKE: k.HPKE}}
	}
	for _, x := range [][2]string{{"id-jana", "peter"}, {"id-eve", "jana"}} {
		if asks(x[0], x[1]); len(a.access(t).Waiting) != 0 {
			t.Errorf("%s as %s: %+v", x[0], x[1], a.access(t).Waiting)
		}
	}
	// It was right when the page has shown it, but not any more.
	asks("id-eve", "peter")
	shown := a.access(t).Waiting
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{s.people["peter"].AccessPerson} })
	if err := a.ConfirmKey(shown[0], Rights{}); code(err) != codeRequest || a.touches != 0 {
		t.Errorf("confirmed after %d touches: %v", a.touches, err)
	}
	if p, _ := s.list.Person("id-jana"); p.Username != "jana" {
		t.Errorf("%+v", p)
	}
}

// While a dialog is open, a colleague takes a right away. Whoever confirms the dialog then would give
// it back unseen. So nothing is signed but on the list that the page has shown.
func TestDialogFromBefore(t *testing.T) {
	s := newStandIn(t)
	db := s.add("SRV-DB", "db", "", true)
	a := s.app(t, "anna")
	peter := s.app(t, "peter")
	peter.use(s.newKey(), nil)
	if err := peter.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	shownDevices, shown := must(a.Devices()), a.access(t)
	if shown.List != s.list.Number || shownDevices.List != shown.List || !slices.Equal(shownDevices.Groups, shown.Groups) {
		t.Fatalf("list %d, but the pages say %d and %d", s.list.Number, shown.List, shownDevices.List)
	}
	jana := shown.People[slices.IndexFunc(shown.People, func(p Person) bool { return p.Username == "jana" })]
	role, id, group := must(a.Known()).Roles[0], a.idOf(db), shown.Groups[0].ID
	line := must(a.NewLine())
	waiting := must(s.asksToJoin(line.Line, "new"))
	must(a.Devices())
	s.may("jana") // nothing any more
	before, touches := s.list.Number, a.touches
	for what, change := range map[string]func(uint64) (Draft, error){
		"SetPerson":    func(n uint64) (Draft, error) { return a.Service.SetPerson(n, jana.ID, jana.Rights) },
		"RemovePerson": func(n uint64) (Draft, error) { return a.Service.RemovePerson(n, jana.ID) },
		"RemoveKey":    func(n uint64) (Draft, error) { return a.Service.RemoveKey(n, jana.ID, jana.Keys[0].ID) },
		"ConfirmKey":   func(n uint64) (Draft, error) { return a.Service.ConfirmKey(n, shown.Waiting[0], Rights{}) },
		"SetRole": func(n uint64) (Draft, error) {
			return a.Service.SetRole(n, role, []Grant{{Group: group, Terminal: true}})
		},
		"SetGroup":     func(n uint64) (Draft, error) { return a.Service.SetGroup(n, group, "Other", false) },
		"AddDevice":    func(n uint64) (Draft, error) { return a.Service.AddDevice(n, waiting, "SRV-NEW", group, "") },
		"SetDevice":    func(n uint64) (Draft, error) { return a.Service.SetDevice(n, id, "SRV-DB02", group, "") },
		"RemoveDevice": func(n uint64) (Draft, error) { return a.Service.RemoveDevice(n, id) },
	} {
		for _, n := range []uint64{shown.List, 0} {
			if _, err := change(n); code(err) != papers.CodeOldList || a.touches != touches || s.list.Number != before {
				t.Errorf("%s on list %d: %v after %d touches, now it is list %d", what, n, err, a.touches-touches, s.list.Number)
				before, touches = s.list.Number, a.touches
			}
		}
	}
	a.use(s.newKey(), nil)
	if err := a.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	a.use(s.people["anna"].Token, nil)
	touches = a.touches
	if _, err := a.Service.ConfirmOwn(shown.List); code(err) != papers.CodeOldList || a.touches != touches {
		t.Error("ConfirmOwn:", err)
	}
	if err := a.signs(a.Service.SetPerson(a.access(t).List, jana.ID, jana.Rights)); err != nil {
		t.Error("the list of now:", err)
	}
}

// thisOne is a key that signs whatever it is asked for, also when others are asked.
type thisOne struct{ softkey.Token }

func (k thisOne) Sign(ctx context.Context, v text.Approval, _ []approval.Key, salt *text.Hash) (approval.Signature, []byte, error) {
	return k.Token.Sign(ctx, v, []approval.Key{k.Key.Record("id-anna")}, salt)
}

// One of two keys of the same model is lost, and the person takes the wrong line: the key at hand
// can't remove itself.
func TestRemoveKeyAtHand(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	lost, hand := s.people["anna"].Token, s.newKey().(softkey.Token)
	a.use(hand, nil)
	if err := a.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	a.use(lost, nil)
	if err := a.ConfirmOwn(); err != nil {
		t.Fatal(err)
	}
	keys := a.access(t).Keys // the lost one first
	for _, k := range []securitykey.Token{hand, thisOne{hand}} {
		a.use(k, nil)
		if err := a.RemoveKey("id-anna", keys[1].ID); code(err) != codeKeyGoes {
			t.Error("the key at hand has removed itself:", err)
		}
	}
	a.use(hand, nil)
	if err := a.RemoveKey("id-anna", keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if now := a.access(t).Keys; len(now) != 1 || now[0] != keys[1] {
		t.Errorf("%+v", now)
	}
}

// Recordings always stay open for somebody.
func TestLastViewer(t *testing.T) {
	s := newStandIn(t)
	a, jana := s.app(t, "anna"), s.app(t, "jana")
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		p, _ := s.list.Person("id-jana")
		p.Manages = true
		c.People = []text.AccessPerson{p}
	})
	if err := a.SetPerson("id-anna", Rights{Manages: true}); code(err) != codeViewer || a.touches != 0 {
		t.Errorf("the only tick goes after %d touches: %v", a.touches, err)
	}
	if err := jana.RemovePerson("id-anna"); code(err) != codeViewer || jana.touches != 0 {
		t.Errorf("the only viewer goes after %d touches: %v", jana.touches, err)
	}
	if err := a.SetPerson("id-jana", Rights{Manages: true, Recordings: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPerson("id-anna", Rights{Manages: true}); err != nil {
		t.Error("jana sees them now, too:", err)
	}
}

// Both people who see recordings have lost their keys. Whoever comes back with the recovery file
// sees the new ones, and so does the other one, once this one's key is there again.
func TestRecoverBesideViewer(t *testing.T) {
	s := newStandIn(t)
	jana := s.people["jana"]
	a := s.app(t, "anna")
	if err := a.SetPerson("id-jana", Rights{Manages: true, Recordings: true}); err != nil {
		t.Fatal(err)
	}
	r, fresh := must(a.rights(t.Context())), s.people["peter"] // any other key will do
	secret := appside.NewMainKey()
	mainKey := must(must(secret.Key()).Public())
	r.known.MainKey, r.list.MainKey = mainKey, must(text.FingerprintOf(mainKey))
	n, older, err := recovered(r, &fresh.Registered, []string{"id-jana"}, false, secret)
	if err != nil {
		t.Fatal(err)
	}
	l, _, err := access.Next(mainKey, &r.list, n.Step)
	if err != nil {
		t.Fatal(err)
	}
	// This file is of another main key, so the present key for recordings can't be opened: there is a new one.
	if older || l.Settings.Recordings == r.list.Settings.Recordings {
		t.Error("the lost keys still open new recordings")
	}
	for id, private := range map[string]hpke.PrivateKey{"id-anna": fresh.Private, "id-jana": jana.Private} {
		p, _ := l.Person(id)
		if key, err := appside.OpenRecordings(l, p, private, n.Recordings[id]); err != nil || !p.Recordings || lock.Public(key) != l.Settings.Recordings {
			t.Errorf("%s doesn't see recordings: %v", p.Username, err)
		}
	}
}

// A hacked server claims that a device knows the highest number there is. A whole list with that one
// would be the last one ever.
func TestFarAhead(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	for claimed, want := range map[uint64]uint64{1<<64 - 1: s.list.Number + 1, 1<<64 - 2: s.list.Number + 1, s.list.Number + farAhead + 1: s.list.Number + 1, s.list.Number + 7: s.list.Number + 8} {
		s.newer = claimed
		older := a.access(t).Older
		r, secret, peters := must(a.rights(t.Context())), appside.NewMainKey(), s.people["peter"].Registered
		r.known.MainKey = must(must(secret.Key()).Public())
		r.list.MainKey = must(text.FingerprintOf(r.known.MainKey))
		n, _, err := recovered(r, &peters, nil, false, secret)
		if err != nil {
			t.Errorf("claimed %d: %v", claimed, err)
			continue
		}
		l, _, err := access.Next(r.known.MainKey, &r.list, n.Step)
		if err != nil || l.Number != want || older != (want != s.list.Number+1) {
			t.Errorf("claimed %d, now the list has the number %d, older %v, %v", claimed, l.Number, older, err)
		}
		// In the steps that nobody can show here somebody may have been taken out. So only whoever has the recovery file keeps rights.
		if alone := len(l.People) == 1 && l.People[0].ID == "id-anna" && len(l.Limited) == 0 && !slices.ContainsFunc(l.Grants, func(g text.AccessGrant) bool { return g.Who != access.PersonName("id-anna") }); alone != older || a.access(t).OlderHere != older {
			t.Errorf("claimed %d, older %v: %d people, grants %+v", claimed, older, len(l.People), l.Grants)
		}
	}
}

// The server was put back, and this app doesn't know the newer steps either: in them somebody may have been taken out, and a stolen key or phone
// of the person who recovers, too. None of it comes back, and new recordings have a new key that nobody from before has.
func TestRecoverBehind(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	if err := a.SetPerson("id-jana", Rights{Manages: true, Recordings: true}); err != nil {
		t.Fatal(err)
	}
	a.access(t)
	fresh := s.people["peter"].Registered
	for _, behind := range []bool{false, true} {
		s.newer = s.list.Number
		if behind {
			s.newer++
		}
		r := must(a.rights(t.Context()))
		before := r.me
		r.me.Phones = []text.AccessPhone{{User: "stolen", Organisation: "org", Key: must(must(sign.NewKey()).Public()).Classic}}
		n, older, err := recovered(r, &fresh, []string{"id-jana"}, false, s.Secret())
		if err != nil || !older {
			t.Fatal(older, err)
		}
		whole := must(text.Read[text.ApprovalAccess](n.Whole.Text))
		me := whole.People[slices.IndexFunc(whole.People, func(p text.AccessPerson) bool { return p.ID == "id-anna" })]
		if len(me.Keys) != 1 || reflect.DeepEqual(me.Keys, before.Keys) {
			t.Error("the key from before still counts")
		}
		if (whole.Settings.Recordings != r.list.Settings.Recordings) != behind || (len(whole.People) == 1) != behind || (len(me.Phones) == 0) != behind || (n.Recordings["id-jana"] == nil) != behind || len(n.Older) == 0 && behind {
			t.Errorf("behind %v: %d people, %d phones, older keys %d", behind, len(whole.People), len(me.Phones), len(n.Older))
		}
	}
	file, code32, err := s.Secret().File("test")
	if err != nil {
		t.Fatal(err)
	}
	a.choose = filepath.Join(t.TempDir(), "recovery.json")
	writeFile(t, a.choose, string(file))
	must(a.ChooseRecoveryFile())
	if _, err := a.Recover(code32, nil, false, false, false, false); code(err) != papers.CodeNoKey {
		t.Error("it goes on with a key from before:", err)
	}
}

// What a hacked server could show instead of the access list.
func TestFalseSteps(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	steps, list := s.steps, *s.list
	fresh := func(what string) {
		t.Helper()
		b := s.newApp(t, "anna")
		if err := b.ServerCompared(must(b.State()).Code); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Access(); code(err) != codeAccess {
			t.Errorf("%s: %v", what, err)
		}
	}
	whole := list.ApprovalAccess
	whole.Number, whole.People = whole.Number+1, append(slices.Clone(whole.People), s.people["peter"].AccessPerson)
	for what, seeds := range map[string]sign.Seeds{"the key for tickets": s.Private.Tickets, "the key for rights": s.Private.Rights} {
		signed := must(must(seeds.Key()).Sign(whole))
		s.steps = append(slices.Clone(steps), papers.Step{Whole: &signed})
		if _, err := a.Access(); code(err) != codeAccess {
			t.Errorf("a list signed with %s: %v", what, err)
		}
		s.steps = []papers.Step{{Whole: &signed}}
		fresh("a list signed with " + what)
	}
	s.steps = steps[1:]
	fresh("a list without its beginning")
	s.steps = nil
	fresh("no list")
	s.steps = steps
	if x := a.access(t); !x.Registered || len(x.People) != 3 {
		t.Errorf("%+v", x)
	}

	// Somebody else was faster: nothing is sent twice, and the person sees the new list.
	r := must(a.rights(t.Context()))
	c := r.change()
	c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "Late"}}
	s.may("jana", text.SessionTerminal)
	if err := a.confirm(t.Context(), asShown{r}, change{ApprovalAccess: c}); code(err) != papers.CodeOldList {
		t.Error(err)
	}
}

// What the page gets for every way in which a key can fail.
func TestKeyProblems(t *testing.T) {
	for _, k := range keyCodes {
		if got := code(keyProblem(k.err)); got != k.code {
			t.Errorf("%v: %s", k.err, got)
		}
	}
	if !reflect.DeepEqual(code(keyProblem(os.ErrClosed)), codeKey) {
		t.Error("an unknown error has no code")
	}
}
