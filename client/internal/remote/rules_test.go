package remote

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// ruled is a server on which peter and jana have no right for the only group. Peter has a security key and a phone. Jana has no key: she confirms with
// the code from the phone, or on it.
func ruled(t *testing.T) (s *standIn, a, peter, jana *app, d *device) {
	s = newStandIn(t)
	d = s.add("SRV-DB01", "db", "Debian GNU/Linux 12", true)
	s.add("SRV-WEB", "web", "Debian GNU/Linux 12", true)
	pc, name, err := newComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	of := func(username string) text.AccessPhone {
		p := s.newPhone(username).listed()
		p.Compared = true
		return p
	}
	hers, his := of("jana"), of("peter")
	s.whole(t, func(l *text.ApprovalAccess) {
		l.Settings.Codes, l.Settings.Phones = true, true
		i := slices.IndexFunc(l.People, func(p text.AccessPerson) bool { return p.ID == "id-jana" })
		l.People[i].Keys, l.People[i].Computers, l.People[i].Phones = nil, []text.AccessComputer{must(pc.Access("PC-JANA"))}, []text.AccessPhone{hers}
		p, full := s.people["peter"].AccessPerson, "Peter Novák"
		p.Name, p.Phones = &full, []text.AccessPhone{his}
		l.People = append(l.People, p)
	})
	before, every := othersAsk, phoneAsk
	othersAsk, phoneAsk = 5*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { othersAsk, phoneAsk = before, every })
	jana = s.newApp(t, "jana")
	a, peter = s.app(t, "anna"), s.app(t, "peter")
	st := must(jana.State())
	if err := jana.ServerCompared(st.Code); err != nil {
		t.Fatal(err)
	}
	if err := jana.memory.computer(address, "id-jana", name); err != nil {
		t.Fatal(err)
	}
	return s, a, peter, jana, d
}

func (a *app) rule(t *testing.T, d *device, old string, n NewRule) Draft {
	t.Helper()
	a.devices(t)
	x, err := a.SetRule(a.newest(), a.idOf(d), old, n)
	if err = a.signs(x, err); err != nil {
		t.Fatal(err)
	}
	return x
}

const onlyJana, onlyPeter = "person:id-jana", "person:id-peter"

// Anna gives peter one machine, and each of his connections needs jana's yes. He sees this machine and no other one, and jana only the question.
func TestRule(t *testing.T) {
	s, a, peter, jana, d := ruled(t)
	if len(peter.devices(t)) != 0 || len(jana.devices(t)) != 0 {
		t.Fatal("they see something already")
	}
	x := a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}, Ask: true, Yes: []string{onlyJana}})
	if says(x) != "+rule peter SRV-DB01 terminal,copy-to" || x.Others != 1 || len(x.Warnings) != 0 || !x.Facts[0].Ask || !slices.Equal(x.Facts[0].Yes, []access.Named{{Who: "jana"}}) {
		t.Errorf("%s %+v", says(x), x)
	}
	one := a.one(t, "SRV-DB01")
	if len(one.Rules) != 1 || one.Rules[0].Who != (Party{ID: onlyPeter, Name: "peter"}) || !slices.Equal(one.Rules[0].Yes, []Party{{ID: onlyJana, Name: "jana"}}) || one.Rules[0].Nobody || len(one.Rules[0].Already) != 0 || one.RulesWait ||
		!slices.Contains(one.RuleKinds, text.SessionWatch) || slices.Contains(one.RuleKinds, text.RightDirect) {
		t.Errorf("%+v", one)
	}
	if g := a.access(t).Groups; len(g) != 1 {
		t.Errorf("a rule shows as a group: %+v", g)
	}
	list := peter.devices(t)
	if len(list) != 1 || list[0].Name != "SRV-DB01" || !list[0].Terminal || len(list[0].Rules) != 0 || !slices.Equal(list[0].Approval[text.SessionTerminal], []string{"jana"}) || !slices.Equal(list[0].Approval[text.AbilityCopyTo], []string{"jana"}) {
		t.Fatalf("%+v", list)
	}
	if len(jana.devices(t)) != 0 || !jana.access(t).Agrees || peter.access(t).Agrees {
		t.Error("jana sees the machine, or the page doesn't know who says yes")
	}
	for _, why := range []string{"", "ab", strings.Repeat("y", 81)} {
		if st := peter.last(must(peter.Connect(list[0].ID, Login{User: "root", Why: why}))); st.Why != codeWhy || peter.touches != 0 {
			t.Errorf("%q: %+v", why, st)
		}
	}

	const why = "The nightly backup has failed"
	open := func(phone bool) string {
		t.Helper()
		id := must(peter.Connect(list[0].ID, Login{User: "root", Why: why, Phone: phone}))
		if st := peter.Next(id); st.Do != doApprove || st.Approve.Why != why || st.Approve.Others != 1 || (st.Approve.Phone != nil) != phone || !st.Approve.CopyTo {
			t.Fatalf("%+v", st)
		}
		if st := peter.Next(id); st.Do != doApprove || st.Approve.Waits == nil || st.Approve.Phone != nil || !slices.Equal(st.Approve.Waits.Who, []string{"jana"}) {
			t.Fatalf("%+v", st)
		}
		return id
	}
	id := open(false)
	s.mu.Lock()
	s.tellsAll = true
	s.mu.Unlock()
	if n := a.access(t).News.Connections; len(n) != 0 {
		t.Errorf("anna is shown what doesn't need her yes: %+v", n)
	}
	s.mu.Lock()
	s.tellsAll = false
	s.mu.Unlock()
	asks := jana.access(t).News.Connections
	if len(asks) != 1 || asks[0].Device != "SRV-DB01" || asks[0].Username != "peter" || asks[0].Name != "Peter Novák" || asks[0].Why != why || asks[0].Critical || asks[0].Direct || !slices.Equal(asks[0].By, []string{byCode, byPhone}) {
		t.Fatalf("%+v", asks)
	}
	typed := jana.typed
	if err := jana.Agree(asks[0].ID); err != nil || jana.typed != typed+1 {
		t.Fatal("without a code:", err)
	}
	if n := jana.access(t).News.Connections; len(n) != 0 {
		t.Errorf("asked twice: %+v", n)
	}
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)

	// Both on the phone. Jana's shows who connects, to what, and why.
	id = open(true)
	shown, err := jana.AgreeOnPhone(jana.access(t).News.Connections[0].ID)
	if err != nil || shown.Title != "Let somebody else connect" || shown.Fields[0].Value != "Peter Novák (peter)" || shown.Fields[len(shown.Fields)-1].Value != why {
		t.Fatalf("%+v, %v", shown, err)
	}
	if err := jana.PhoneAnswers(); err != nil {
		t.Fatal(err)
	}
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)

	id = open(false)
	if err := jana.RefuseConnection(jana.access(t).News.Connections[0].ID); err != nil {
		t.Fatal(err)
	}
	if st := peter.last(id); st.Why != codeOthersNo || st.Detail != "jana" {
		t.Errorf("%+v", st)
	}
	// Somebody else gives the yes now. What jana was asked is hers no longer.
	id = open(false)
	asks = jana.access(t).News.Connections
	a.rule(t, d, one.Rules[0].ID, NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}, Ask: true, Yes: []string{"person:id-anna"}})
	if err := jana.Agree(asks[0].ID); code(err) != codeFallen {
		t.Error(err)
	}
	if n := a.access(t).News.Connections; len(n) != 1 || !slices.Equal(n[0].By, []string{byKey}) || n[0].Critical {
		t.Fatalf("%+v", n)
	} else if err := a.Agree(n[0].ID); err != nil {
		t.Fatal(err)
	}
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)

	// Without approval it opens at once. Then the rule goes, and with it the machine.
	now := a.one(t, "SRV-DB01").Rules
	if len(now) != 1 {
		t.Fatalf("%+v", now)
	}
	x = a.rule(t, d, now[0].ID, NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal}})
	if says(x) != "+rule peter SRV-DB01 terminal; -rule peter SRV-DB01 terminal,copy-to" {
		t.Error(says(x))
	}
	if l := peter.devices(t); len(l) != 1 || len(l[0].Approval) != 0 {
		t.Errorf("%+v", l)
	}
	id = must(peter.Connect(list[0].ID, Login{User: "root"}))
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)
	x, err = a.RemoveRule(a.newest(), a.one(t, "SRV-DB01").Rules[0].ID)
	if err = a.signs(x, err); err != nil || x.Others != 0 {
		t.Fatal(err, x)
	}
	if len(peter.devices(t)) != 0 {
		t.Error("peter still sees it")
	}
}

// The app says what a rule doesn't do: somebody has the right anyway, nobody could say yes, or the program there is too old for it.
func TestRuleSays(t *testing.T) {
	s, a, peter, _, d := ruled(t)
	s.may("anna", text.SessionTerminal)
	a.devices(t)
	x := must(a.SetRule(a.newest(), a.idOf(d), "", NewRule{Who: "person:id-anna", Kinds: []string{text.SessionTerminal, text.SessionWatch}, Ask: true, Yes: []string{onlyJana}}))
	if len(x.Warnings) != 1 || x.Warnings[0].What != warnAlready || x.Warnings[0].Who != "anna" || x.Warnings[0].Name != "SRV-DB01" || x.Warnings[0].Group != "Servers" || !slices.Equal(x.Warnings[0].Kinds, []string{text.SessionTerminal}) {
		t.Errorf("%+v", x.Warnings)
	}
	x = must(a.SetRule(a.newest(), a.idOf(d), "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal}, Ask: true, Yes: []string{onlyPeter}}))
	if len(x.Warnings) != 1 || x.Warnings[0].What != warnNobody || x.Warnings[0].Who != "peter" {
		t.Errorf("%+v", x.Warnings)
	}
	// The role isn't in the list yet. It comes with its members, and each stands there before the touch.
	x = must(a.SetRule(a.newest(), a.idOf(d), "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal}, Ask: true, Yes: []string{"role:r1"}}))
	if got := says(x); got != "+role Technicians; +member jana Technicians; +member peter Technicians; +rule peter SRV-DB01 terminal" || len(x.Warnings) != 0 {
		t.Errorf("%s %+v", got, x.Warnings)
	}
	if err := a.signs(x, nil); err != nil {
		t.Fatal(err)
	}
	if y := a.one(t, "SRV-DB01").Rules[0].Yes; len(y) != 1 || !y[0].Role || y[0].Name != "Technicians" {
		t.Errorf("%+v", y)
	}
	for name, n := range map[string]NewRule{"nobody": {Kinds: []string{text.SessionTerminal}}, "a stranger": {Who: "person:id-eve", Kinds: []string{text.SessionTerminal}}, "no right": {Who: onlyPeter},
		"approval by nobody": {Who: onlyPeter, Kinds: []string{text.SessionTerminal}, Ask: true}} {
		if _, err := a.SetRule(a.newest(), a.idOf(d), "", n); code(err) != codeRequest {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Other rights of peter change, and the rule stays. The machine gets new keys, and the rule goes on with them. Then peter goes, and the rule with him.
	if err := a.signs(a.Service.SetPerson(a.newest(), "id-peter", Rights{})); err != nil && code(err) != codeNothing {
		t.Fatal(err)
	}
	if n := len(a.one(t, "SRV-DB01").Rules); n != 1 {
		t.Error("so many rules are left:", n)
	}
	r := must(a.rights(t.Context()))
	c, to := r.change(), text.Hash{7}
	if err := r.moveRules(&c, r.list.Rules()[0].Device, to); err != nil || len(c.Gone) != 1 || len(c.Grants) != 1 || c.Grants[0].Who != onlyPeter {
		t.Errorf("%+v, %v", c, err)
	}

	s.mu.Lock()
	s.oldAgents = true
	s.mu.Unlock()
	if l := peter.devices(t); len(l) != 1 || l[0].Terminal || !l[0].RulesWait {
		t.Errorf("%+v", l)
	}
	if st := peter.last(must(peter.Connect(peter.idOf(d), Login{User: "root", Why: "The disk is full"}))); st.Why != papers.CodeOldAgent || peter.touches != 0 {
		t.Errorf("%+v", st)
	}
	if !a.one(t, "SRV-DB01").RulesWait || a.one(t, "SRV-WEB").RulesWait {
		t.Error("the page doesn't say that a rule waits")
	}
	s.mu.Lock()
	s.noRules = true
	s.mu.Unlock()
	if _, err := a.SetRule(a.newest(), a.idOf(d), "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal}}); code(err) != codeOldServer {
		t.Error(err)
	}
	if x := must(a.Service.RemovePerson(a.newest(), "id-peter")); says(x) != "-person peter Peter Novák" {
		t.Error(says(x))
	} else if err := a.signs(x, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(a.one(t, "SRV-DB01").Rules); n != 0 {
		t.Error("so many rules are left:", n)
	}
}

// A rule asks for jana's yes. Whatever makes that yes superfluous later is said in that moment, to whoever signs it and to the second person.
func TestRuleLosesItsYes(t *testing.T) {
	s, a, _, _, d := ruled(t)
	terminal := []string{text.SessionTerminal}
	a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}, Ask: true, Yes: []string{onlyJana}})
	a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionWatch}})
	group := s.list.Groups[0].ID.String()
	role := Role{ID: "r1", Name: "Technicians", People: []string{"jana", "peter"}}
	other := papers.NewID()
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{{ID: other, Name: "Office"}}
		c.Grants = []text.AccessGrant{{Who: onlyPeter, Group: other, Kinds: terminal}}
	})
	a.devices(t)
	warns := func(name string, x Draft, err error, want ...Warning) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(x.Warnings, append([]Warning{}, want...)) {
			t.Errorf("%s: %+v, %v", name, x.Warnings, err)
		}
	}
	by := func(group string) Warning {
		return Warning{What: warnAlready, Name: "SRV-DB01", Who: "peter", Kinds: terminal, Group: group}
	}
	n, at := a.newest(), a.idOf(d)
	x, err := a.Service.SetPerson(n, "id-peter", Rights{Groups: []Grant{{Group: group, Terminal: true, Watch: true}, {Group: other.String(), Terminal: true}}})
	warns("the right for the group", x, err, by("Servers"))
	x, err = a.Service.SetRole(n, role, []Grant{{Group: group, Terminal: true}})
	warns("the same for his role", x, err, by("Servers"))
	x, err = a.SetRule(n, at, "", NewRule{Who: "role:r1", Kinds: terminal})
	warns("a second rule, for his role", x, err, by(""))
	x, err = a.Service.SetDevice(n, at, "SRV-DB01", other.String(), "")
	warns("another group for the machine", x, err, by("Office"))
	x, err = a.Service.SetPerson(n, "id-peter", Rights{Groups: []Grant{{Group: group, Watch: true}, {Group: other.String(), Terminal: true}}})
	warns("a right that the rule doesn't ask for", x, err)

	// A server that doesn't show the machine can't hide that: nobody here knows its group then.
	s.lie = func(list []papers.Device) []papers.Device {
		return slices.DeleteFunc(list, func(o papers.Device) bool { return o.Name == "SRV-DB01" })
	}
	hidden := Warning{What: warnUnseen, Name: text.ShortCode(must(text.Sum(d.keys)))}
	x, err = a.Service.SetPerson(n, "id-peter", Rights{Groups: []Grant{{Group: group, Terminal: true, Watch: true}, {Group: other.String(), Terminal: true}}})
	warns("a machine that the server doesn't show", x, err, hidden)
	x, err = a.Service.SetGroup(n, group, "Machines", false)
	warns("only a name", x, err)
	s.lie = nil

	until := func(x Draft, kinds ...string) Warning {
		return Warning{What: warnUntil, Name: "SRV-DB01", Who: "peter", Kinds: kinds, Yes: []Party{{ID: onlyJana, Name: "jana"}}, Until: x.Facts[0].Until}
	}
	x, err = a.GiveFor(n, "id-peter", at, terminal, 7*24)
	warns("access for 7 days", x, err, until(x, text.SessionTerminal))
	if err := a.signs(x, nil); err != nil {
		t.Fatal(err)
	}
	a.devices(t)
	x, err = a.Service.SetPerson(a.newest(), "id-jana", Rights{Groups: []Grant{{Group: group, Watch: true}}})
	warns("something else, while that goes on", x, err)
	x, err = a.GiveFor(a.newest(), "id-peter", at, []string{text.AbilityCopyTo}, 2)
	warns("more for the same time", x, err, Warning{What: warnTogether, Name: "SRV-DB01"}, until(x, text.AbilityCopyTo))

	// Whoever comes into a role that says yes can do so from now on. That stands in no other line.
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"id-peter"}}} })
	a.rule(t, d, "", NewRule{Who: "person:id-anna", Kinds: []string{text.SessionWatch}, Ask: true, Yes: []string{"role:r1"}})
	a.devices(t)
	x, err = a.Service.SetRole(a.newest(), role, nil)
	warns("somebody comes into the role", x, err, Warning{What: warnAgrees, Name: "SRV-DB01", Who: "jana"})

	// The second person reads it, too.
	s.second = nil
	x, err = a.Service.SetPerson(a.newest(), "id-peter", Rights{Groups: []Grant{{Group: group, Terminal: true}, {Group: other.String(), Terminal: true}}})
	if err = a.signs(x, err); err != nil || x.Others != 1 {
		t.Fatal(err, x)
	}
	second := s.app(t, "second")
	w := second.access(t)
	x, err = second.AnswerChange(w.List, w.News.Changes[0].Number, true)
	warns("the second person", x, err, by("Servers"))
}

// The group lets peter see the screen without asking. A rule with approval to control it without asking is another thing, so it stands there without a
// warning. And when a machine gets new keys, its rules leave out whoever isn't there any more, otherwise nobody could show and sign the change.
func TestRuleGoesOn(t *testing.T) {
	s, a, _, _, d := ruled(t)
	s.may("peter", text.SessionScreenView, text.RightDirect)
	x := a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionScreen, text.RightDirect}, Ask: true, Yes: []string{onlyJana, "person:id-anna"}})
	if len(x.Warnings) != 0 {
		t.Errorf("%+v", x.Warnings)
	}
	a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionTerminal}, Ask: true, Yes: []string{onlyJana}})
	r := must(a.rights(t.Context()))
	c, to := r.change(), text.Hash{7}
	r.list.People = slices.DeleteFunc(slices.Clone(r.list.People), func(p text.AccessPerson) bool { return p.ID == "id-jana" })
	if err := r.moveRules(&c, r.list.Rules()[0].Device, to); err != nil {
		t.Fatal(err)
	}
	c.Devices = []text.AccessDeviceHash{{Keys: to, Entry: to}}
	if left := r.list.With(c).Rules(); len(left) != 1 || left[0].Device != to || !slices.Equal(left[0].Yes, []string{"person:id-anna"}) {
		t.Errorf("%+v", left)
	}
}

// What the group gives needs nobody. Files by a rule come along only if the person wants them, and then somebody has to say yes.
func TestRuleForFiles(t *testing.T) {
	s, a, peter, jana, d := ruled(t)
	s.may("peter", text.SessionTerminal)
	a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.AbilityCopyTo}, Ask: true, Yes: []string{onlyJana}})
	x := peter.one(t, "SRV-DB01")
	if len(x.Approval[text.SessionTerminal]) != 0 || !slices.Equal(x.Approval[text.AbilityCopyTo], []string{"jana"}) {
		t.Errorf("%+v", x)
	}
	id := must(peter.Connect(x.ID, Login{User: "root"}))
	if st := peter.Next(id); st.Approve == nil || st.Approve.CopyTo || st.Approve.Others != 0 {
		t.Fatalf("%+v", st)
	}
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)
	id = must(peter.Connect(x.ID, Login{User: "root", Files: true, Why: "A new version"}))
	if st := peter.Next(id); st.Approve == nil || !st.Approve.CopyTo || st.Approve.Others != 1 {
		t.Fatalf("%+v", st)
	}
	for len(jana.access(t).News.Connections) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if err := jana.Agree(jana.access(t).News.Connections[0].ID); err != nil {
		t.Fatal(err)
	}
	expect(t, peter.after(id), doPassword, "")
	_ = peter.Close(id)
}

// Somebody watches by a rule only with a yes, and the list says whose. The page asks for the line before that.
func TestRuleToWatch(t *testing.T) {
	s, a, peter, jana, d := ruled(t)
	s.may("anna", text.SessionTerminal)
	a.rule(t, d, "", NewRule{Who: onlyPeter, Kinds: []string{text.SessionWatch}, Ask: true, Yes: []string{onlyJana}})
	a.terminal(t, d)
	list := peter.running(t)
	if len(list) != 1 || !list[0].Watch || list[0].Asks == nil || !slices.Equal(*list[0].Asks, []string{"jana"}) || a.running(t)[0].Asks != nil {
		t.Fatalf("%+v", list)
	}
	if st := peter.last(must(peter.Watch(list[0].ID, false, ""))); st.Why != codeWhy || peter.touches != 0 {
		t.Errorf("without a line: %+v", st)
	}
	w := must(peter.Watch(list[0].ID, false, "Training"))
	for len(jana.access(t).News.Connections) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if err := jana.Agree(jana.access(t).News.Connections[0].ID); err != nil {
		t.Fatal(err)
	}
	expect(t, peter.after(w), doReady, "")
	_ = peter.Close(w)
}
