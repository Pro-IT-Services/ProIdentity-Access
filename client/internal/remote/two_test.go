package remote

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

// twoAdmins is a server on which anna and jana may confirm changes, and nobody agrees by itself any more.
func twoAdmins(t *testing.T) (s *standIn, anna, jana *app) {
	s = newStandIn(t)
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		p, _ := s.list.Person("id-jana")
		p.Manages = true
		c.People = []text.AccessPerson{p}
	})
	s.second = nil
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("id-second")} })
	return s, s.app(t, "anna"), s.app(t, "jana")
}

// yes is somebody who agrees to the only change that waits, after having seen it.
func (a *app) yes(t testing.TB) string {
	t.Helper()
	x := a.access(t)
	if len(x.News.Changes) != 1 {
		t.Fatalf("%+v", x.News)
	}
	d, err := a.AnswerChange(x.List, x.News.Changes[0].Number, true)
	if err = a.signs(d, err); err != nil {
		t.Fatal(err)
	}
	return says(d)
}

// As long as nobody else may confirm, only the second person can come, and only after root has typed the code.
func TestSecondPerson(t *testing.T) {
	s := emptyStandIn(t)
	maker := softkey.Shared()
	s.policy, s.newKey = maker.Policy(), func() securitykey.Token { return softkey.Token{Key: softkey.New(maker)} }
	a := s.newApp(t, "anna")
	a.use(s.newKey(), nil)
	a.save = filepath.Join(t.TempDir(), "recovery.json")
	if err := a.SetUp("Servers", false, false); err != nil {
		t.Fatal(err)
	}
	must(a.SaveRecoveryFile())
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse}, Server: &s.Server.Server}
	must(a.State())
	a.touches = 0
	if x := a.access(t); x.Two || x.Colleague || x.Confirm != 1 {
		t.Errorf("%+v", x)
	}
	if err := a.SetGroup("", "Office"); code(err) != papers.CodeTooFew || a.touches != 0 {
		t.Error("one person alone gives something:", err)
	}
	jana := s.app(t, "jana")
	jana.use(s.newKey(), nil)
	if err := jana.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	k := a.access(t).Waiting[0]
	if err := a.ConfirmKey(k, Rights{}); code(err) != papers.CodeTooFew || a.touches != 0 {
		t.Error("somebody who may not confirm comes first:", err)
	}
	give := Rights{Manages: true, Recordings: true, Groups: a.access(t).People[0].Groups}
	if err := a.ConfirmKey(k, give); k.Root || code(err) != papers.CodeNotAllowed {
		t.Error("nobody has typed the code on the server:", err)
	}
	s.asks[0].Root = true
	if k = a.access(t).Waiting[0]; !k.Root {
		t.Error("the page doesn't hear of it")
	}
	d := must(a.Service.ConfirmKey(a.newest(), k, give))
	if d.Others != 0 || !strings.HasPrefix(says(d), "+person jana") || !strings.Contains(says(d), "+manages jana") {
		t.Errorf("%s %+v", says(d), d)
	}
	if err := a.signs(d, nil); err != nil {
		t.Fatal(err)
	}
	if x := jana.access(t); !x.Manage || !x.Two || !x.Colleague || !x.Recordings || x.Confirm != 2 {
		t.Errorf("%+v", x)
	}
	// The first one leaves. That goes alone, but the app says what it means, and then nobody else comes without the
	// recovery file.
	d = must(jana.Service.RemovePerson(jana.newest(), "id-anna"))
	if len(d.Warnings) != 1 || d.Warnings[0].What != access.WarnOne || d.Others != 0 {
		t.Errorf("%+v", d)
	}
	if err := jana.signs(d, nil); err != nil {
		t.Fatal(err)
	}
	if err := jana.SetGroup("", "Office"); code(err) != papers.CodeTooFew {
		t.Error(err)
	}
}

// A company with one admin: everything with one touch. Only a new key, or somebody new who may confirm, is shown once more, as it
// stands in the signed list, and needs a second touch of the same person. Then a colleague is there, and the two choose two people.
func TestOneAdmin(t *testing.T) {
	s := emptyStandIn(t)
	maker := softkey.Shared()
	s.policy, s.newKey = maker.Policy(), func() securitykey.Token { return softkey.Token{Key: softkey.New(maker)} }
	a := s.newApp(t, "anna")
	a.use(s.newKey(), nil)
	a.save = filepath.Join(t.TempDir(), "recovery.json")
	if err := a.SetUp("Servers", true, false); err != nil {
		t.Fatal(err)
	}
	recovery := must(a.SaveRecoveryFile())
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse}, Server: &s.Server.Server}
	must(a.State())
	a.touches = 0
	if x := a.access(t); !x.OneAdmin || x.Two || x.News.Advice {
		t.Errorf("%+v", x)
	}
	if err := a.SetGroup("", "Office"); err != nil || a.touches != 1 || len(a.access(t).Groups) != 2 {
		t.Fatal("one touch isn't enough:", err, a.touches)
	}

	lets := func(name string, give Rights) *app {
		t.Helper()
		c := s.app(t, name)
		c.use(s.newKey(), nil)
		if err := c.RegisterKey(); err != nil {
			t.Fatal(err)
		}
		a.touches = 0
		d := must(a.Service.ConfirmKey(a.newest(), a.access(t).Waiting[0], give))
		if err := a.signs(d, nil); err != nil || d.Again == 0 || a.access(t).List != d.Again {
			t.Fatal(err, d)
		}
		x := a.access(t)
		if w := x.News.Changes; len(w) != 1 || !w[0].Can || !w[0].Mine || w[0].Number != d.Again || c.access(t).Registered {
			t.Fatalf("it counts after one touch, or nobody can go on: %+v", w)
		}
		again, err := a.AnswerChange(d.Again, d.Again, true)
		if says(again) != says(d) || again.Again != 0 || again.Others != 0 {
			t.Errorf("shown at first: %+v, and then: %+v, %v", d, again, err)
		}
		if err := a.signs(again, err); err != nil || a.touches != 2 || !c.access(t).Registered {
			t.Fatal(err, a.touches)
		}
		return c
	}
	peter := lets("peter", Rights{})
	if a.access(t).News.Advice {
		t.Error("peter may confirm nothing")
	}
	if _, err := a.Service.SetPerson(a.newest(), "id-peter", Rights{Alone: true}); code(err) != codeOneAdmin {
		t.Error("somebody opens critical devices alone:", err)
	}
	// A further key of somebody who only works waits for the admin, and one touch of that one is enough.
	present := peter.key.(counted).Token
	peter.use(s.newKey(), nil)
	if err := peter.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	peter.use(present, nil)
	d := must(peter.Service.ConfirmOwn(peter.newest()))
	if err := peter.signs(d, nil); err != nil || d.Again != 0 || d.Others != 1 || !slices.Equal(d.Who, []string{"anna"}) || len(peter.access(t).Keys) != 1 {
		t.Fatal(err, d)
	}
	a.touches = 0
	if a.yes(t); a.touches != 1 || len(peter.access(t).Keys) != 2 {
		t.Error("peter's further key doesn't count")
	}
	jana := lets("jana", Rights{Manages: true, Recordings: true})
	if x := a.access(t); !x.News.Advice || x.Two || x.Confirm != 2 || !jana.access(t).News.Advice {
		t.Errorf("%+v", x)
	}
	if err := a.KeepOneAdmin(); err != nil || a.access(t).News.Advice || !jana.access(t).News.Advice {
		t.Error("the advice comes again, or to nobody:", err)
	}

	// To two people one touch is enough. Back needs both.
	a.touches = 0
	d = must(a.SetOneAdmin(a.newest(), false))
	if err := a.signs(d, nil); err != nil || d.Others != 0 || d.Again != 0 || says(d) != "-one-admin" || a.touches != 1 {
		t.Fatal(err, d)
	}
	if x := a.access(t); x.OneAdmin || !x.Two {
		t.Errorf("%+v", x)
	}
	d = must(a.SetOneAdmin(a.newest(), true))
	if err := a.signs(d, nil); err != nil || d.Others != 1 || d.Again != 0 || !slices.Equal(d.Who, []string{"jana"}) {
		t.Fatal(err, d)
	}
	if x := a.access(t); x.OneAdmin || x.News.Changes[0].Can {
		t.Errorf("%+v", x)
	}
	if lines := jana.yes(t); lines != "+one-admin" || !a.access(t).OneAdmin {
		t.Error(lines)
	}

	// Two people again, and jana is lost. The recovery file chooses one admin.
	if err := a.signs(a.SetOneAdmin(a.newest(), false)); err != nil {
		t.Fatal(err)
	}
	if err := a.RemovePerson("id-jana"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetOneAdmin(a.newest(), true); code(err) != papers.CodeTooFew {
		t.Error("whoever is left chooses alone:", err)
	}
	a.choose = a.save
	must(a.ChooseRecoveryFile())
	if older, err := a.Recover(recovery, nil, false, false, false, true); err != nil || !older {
		t.Fatal(older, err)
	}
	if x := a.access(t); !x.OneAdmin || x.Two {
		t.Errorf("%+v", x)
	}
	if err := a.SetGroup("", "Branch"); err != nil {
		t.Error(err)
	}
}

// A change to one admin waits, and meanwhile a device becomes critical. Then it can't count any more, and the colleague hears that before any touch.
func TestOneAdminTooLate(t *testing.T) {
	s, a, jana := twoAdmins(t)
	d := s.add2(t, a, jana, "SRV-DB01")
	if err := a.signs(a.SetOneAdmin(a.newest(), true)); err != nil {
		t.Fatal(err)
	}
	if err := a.signs(a.SetCritical(a.newest(), a.idOf(d), 1)); err != nil {
		t.Fatal(err)
	}
	w := jana.access(t).News.Changes
	if err := jana.signs(jana.AnswerChange(jana.newest(), w[len(w)-1].Number, true)); err != nil { // the mark
		t.Fatal(err)
	}
	jana.touches = 0
	w = jana.access(t).News.Changes
	if len(w) != 1 || says(Draft{Facts: w[0].Facts}) != "+one-admin" {
		t.Fatalf("%+v", w)
	}
	if _, err := jana.AnswerChange(jana.newest(), w[0].Number, true); code(err) != codeOneAdmin || jana.touches != 0 {
		t.Error("a yes that can't count:", err)
	}
	if err := jana.signs(jana.AnswerChange(jana.newest(), w[0].Number, false)); err != nil {
		t.Error("nobody can take it away:", err)
	}
}

// A change waits until a colleague has seen the same lines and touched a key. No single person gives anything.
func TestTwoPeople(t *testing.T) {
	s, a, jana := twoAdmins(t)
	srv := s.add2(t, a, jana, "SRV-DB01")
	group := a.access(t).Groups[0].ID
	give := Rights{Manages: true, Groups: []Grant{{Group: group, Terminal: true}}}
	touches := a.touches
	d := must(a.Service.SetPerson(a.newest(), "id-jana", give))
	const lines = "+right jana  terminal"
	if says(d) != lines || d.Others != 1 || !slices.Equal(d.Who, []string{"jana"}) || a.touches != touches {
		t.Fatalf("%s %+v", says(d), d)
	}
	if _, err := a.Sign("another", false); code(err) != codeNothing {
		t.Error("signed something that the page hasn't shown:", err)
	}
	if err := a.signs(d, nil); err != nil || a.touches != touches+1 {
		t.Fatal(err)
	}
	x, y := a.access(t).News, jana.access(t).News
	if len(x.Changes) != 1 || x.Changes[0].Can || !x.Changes[0].Mine || x.Changes[0].Others != 1 || len(y.Changes) != 1 || !y.Changes[0].Can || y.Changes[0].Mine || y.Changes[0].Part || !slices.Equal(y.Changes[0].By, []string{"anna"}) {
		t.Fatalf("%+v %+v", x, y)
	}
	if list := jana.devices(t); list[0].Terminal {
		t.Error("it counts already")
	}
	if _, err := a.AnswerChange(a.newest(), y.Changes[0].Number, true); code(err) != papers.CodeNotAllowed {
		t.Error("anna agrees with herself:", err)
	}
	// The list has changed since the page has shown it, but not what waits.
	old := jana.newest()
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("id-anna"), Group: s.list.Groups[0].ID, Kinds: []string{text.SessionTerminal, text.SessionWatch}}}
	})
	if _, err := jana.AnswerChange(old, y.Changes[0].Number, true); code(err) != papers.CodeOldList {
		t.Error(err)
	}
	if got := jana.yes(t); got != lines {
		t.Errorf("jana agrees to %q", got)
	}
	if list := jana.devices(t); !list[0].Terminal {
		t.Errorf("%+v", list)
	}
	if _, err := jana.AnswerChange(jana.newest(), y.Changes[0].Number, true); code(err) != codeFallen {
		t.Error("the same yes twice:", err)
	}

	// Everybody has to know what has counted. Whoever has just done it there needs no word.
	if n := jana.access(t).News; len(n.Alerts) == 0 || !n.Alerts[0].Seen {
		t.Errorf("%+v", n.Alerts)
	}
	n := a.access(t).News.Alerts
	if n[0].Seen || n[0].Kind != papers.AlertChanged || !slices.Equal(n[0].Who, []string{"anna", "jana"}) || len(n[0].Facts) != 1 || n[0].Facts[0].Kinds[0] != text.SessionTerminal {
		t.Errorf("%+v", n)
	}
	if err := a.SeenAlerts([]string{n[0].ID}); err != nil || !a.access(t).News.Alerts[0].Seen {
		t.Error(err)
	}

	// One no is enough, and whoever has proposed it may take it back.
	for _, who := range []*app{jana, a} {
		if err := a.SetGroup("", "Office"); err != nil {
			t.Fatal(err)
		}
		w := who.access(t)
		d := must(who.AnswerChange(w.List, w.News.Changes[0].Number, false))
		if err := who.signs(d, nil); err != nil || len(a.access(t).News.Changes) != 0 || len(a.access(t).Groups) != 1 {
			t.Error(err)
		}
	}
	n = jana.access(t).News.Alerts
	if n[0].Kind != papers.AlertRefused || n[0].Of != "anna" || n[0].Seen || !n[1].Seen {
		t.Errorf("%+v", n[:2])
	}

	// Jana proposes something. Then anna takes her right away: that counts at once, and what waits falls.
	if err := jana.SetGroup("", "Office"); err != nil {
		t.Fatal(err)
	}
	in, _ := jana.signedIn()
	about := func(n Alert) bool {
		return n.Of != "jana" && (n.Device != "" || slices.ContainsFunc(n.Facts, ofDevice))
	}
	if !slices.ContainsFunc(must(jana.memory.alerts(in.Address, "id-jana")), about) {
		t.Error("jana has heard of no device")
	}
	if err := a.SetPerson("id-jana", Rights{Groups: give.Groups}); err != nil {
		t.Fatal(err)
	}
	n = jana.access(t).News.Alerts
	if len(jana.access(t).News.Changes) != 0 || n[0].Seen || n[1].Kind != alertFallen || n[0].Facts[0].What != access.FactManages || n[0].Facts[0].More {
		t.Errorf("jana isn't told: %+v", n[:2])
	}
	// What she heard of devices while she could confirm changes, her app doesn't show any more and has forgotten, apart from her own proposals.
	if left := must(jana.memory.alerts(in.Address, "id-jana")); slices.ContainsFunc(n, about) || slices.ContainsFunc(left, about) || len(left) != len(n) {
		t.Errorf("jana still reads of devices: %+v, and in the file: %+v", n, left)
	}
	_ = srv
}

// Whoever may confirm changes gives access for a limited time also without a question: one touch, and everybody hears of it.
func TestGiveUnasked(t *testing.T) {
	s, a, jana := twoAdmins(t)
	s.whole(t, func(l *text.ApprovalAccess) { l.People = append(l.People, s.people["peter"].AccessPerson) })
	s.locked["id-peter"] = []papers.Locked{s.people["peter"].Locked}
	peter := s.app(t, "peter")
	s.add2(t, a, jana, "SRV-DB01")
	x := a.one(t, "SRV-DB01")
	if !slices.Equal(x.Kinds, []string{text.SessionTerminal, text.AbilityCopyTo, text.AbilityCopyFrom}) || len(peter.devices(t)) != 0 {
		t.Fatalf("%v, peter sees %+v", x.Kinds, peter.devices(t))
	}
	give := func(person string, hours int, kinds ...string) (Draft, error) {
		return a.GiveFor(a.newest(), person, x.ID, kinds, hours)
	}
	for name, try := range map[string]func() (Draft, error){
		"to herself":     func() (Draft, error) { return give("id-anna", 4, text.AbilityCopyTo) },
		"for no time":    func() (Draft, error) { return give("id-peter", 0, text.SessionTerminal) },
		"for eight days": func() (Draft, error) { return give("id-peter", 8*24, text.SessionTerminal) },
		"to watch":       func() (Draft, error) { return give("id-peter", 4, text.SessionWatch) },
		"to nobody":      func() (Draft, error) { return give("id-nobody", 4, text.SessionTerminal) },
		"by peter": func() (Draft, error) {
			return peter.GiveFor(peter.newest(), "id-peter", x.ID, []string{text.SessionTerminal}, 4)
		},
	} {
		if g, err := try(); err == nil {
			t.Errorf("anna gives access %s: %+v", name, g)
		}
	}
	touches := a.touches
	g := must(give("id-peter", 4, text.SessionTerminal))
	if until := int64(g.Facts[0].Until) - time.Now().Unix(); g.Others != 0 || says(g) != "+limited peter SRV-DB01 terminal" || until < 4*3600-5 || until > 4*3600 {
		t.Fatalf("%+v", g)
	}
	if err := a.signs(g, nil); err != nil || a.touches != touches+1 {
		t.Fatal(err)
	}
	if p := peter.one(t, "SRV-DB01"); !p.Terminal || p.Until != int64(g.Facts[0].Until) || len(p.Kinds) != 0 {
		t.Errorf("%+v", p)
	}
	if n := jana.access(t).News.Alerts; n[0].Facts[0].What != access.FactLimited || !slices.Equal(n[0].Who, []string{"anna"}) || n[0].Seen {
		t.Errorf("jana isn't told: %+v", n[0])
	}
	if err := a.signs(a.EndLimited(a.newest(), "id-peter", x.ID)); err != nil {
		t.Fatal(err)
	}
	if len(peter.devices(t)) != 0 {
		t.Error("he still sees it after the end")
	}
	s.whole(t, func(l *text.ApprovalAccess) {
		l.Grants = append(slices.Clone(l.Grants), text.AccessGrant{Who: access.PersonName("id-peter"), Group: l.Groups[0].ID, Kinds: []string{text.SessionTerminal}})
	})
	if _, err := give("id-peter", 4, text.SessionTerminal); code(err) != codeHasIt {
		t.Error("he has it for good:", err)
	}
}

// Without any right there is nothing, and the page can close at once. A server that is just starting says something else.
func TestNoRight(t *testing.T) {
	s := newStandIn(t)
	jana := s.app(t, "jana")
	if st := must(jana.State()); st.Show != "ready" || st.None {
		t.Errorf("%+v", st)
	}
	s.mu.Lock()
	before := s.Status
	s.Status = papers.Status{State: papers.StateOn}
	s.mu.Unlock()
	if st := must(jana.State()); st != (State{None: true}) {
		t.Errorf("%+v", st)
	}
	s.mu.Lock()
	s.Status = papers.Status{State: papers.StateOff}
	s.mu.Unlock()
	if st := must(jana.State()); st != (State{}) {
		t.Errorf("%+v", st)
	}
	s.mu.Lock()
	s.Status = before
	s.mu.Unlock()
	if st := must(jana.State()); st.Show != "ready" || st.None { // it comes back without a new sign-in
		t.Errorf("%+v", st)
	}
}

// add2 adds a device as it goes: anna compares the code, jana agrees.
func (s *standIn) add2(t *testing.T, a, jana *app, name string) *device {
	t.Helper()
	shown := must(s.asksToJoin(must(a.NewLine()).Line, strings.ToLower(name)))
	group := must(a.Devices()).Groups[0].ID
	if err := a.AddDevice(shown, name, group, ""); err != nil {
		t.Fatal(err)
	}
	if x := must(a.Devices()); len(x.Devices) != len(s.devices)-1 || len(x.Waiting) != 0 {
		t.Errorf("the device is there before anybody has agreed, or its code is still to be compared: %+v", x)
	}
	if got := jana.yes(t); got != "+device  "+name {
		t.Error(got)
	}
	a.devices(t)
	jana.devices(t)
	return s.devices[len(s.devices)-1]
}

// Somebody's further key and a new person's one: the second person sees the code, too.
func TestCodesTwice(t *testing.T) {
	s, a, jana := twoAdmins(t)
	first := s.people["anna"].Token
	a.use(s.newKey(), nil)
	if err := a.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	a.use(first, nil)
	if err := a.ConfirmOwn(); err != nil {
		t.Fatal(err)
	}
	x := a.access(t)
	if x.Next || len(x.Keys) != 1 || x.Further == "" {
		t.Errorf("%+v", x)
	}
	if f := jana.access(t).News.Changes[0].Facts; len(f) != 1 || f[0].What != access.FactKey || f[0].Code != x.Further || f[0].Who != "anna" {
		t.Errorf("%+v, but anna reads out %s", f, x.Further)
	}
	jana.yes(t)
	if x := a.access(t); len(x.Keys) != 2 || x.Further != "" {
		t.Errorf("%+v", x)
	}

	peter := s.app(t, "peter")
	peter.use(s.newKey(), nil)
	if err := peter.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	own := peter.access(t).Own
	if err := a.ConfirmKey(a.access(t).Waiting[0], Rights{Recordings: true}); err != nil {
		t.Fatal(err)
	}
	if x := peter.access(t); x.Registered || x.Own != own {
		t.Errorf("peter has no code to read out to the second one: %+v", x)
	}
	if x, y := a.access(t).Waiting, jana.access(t).Waiting; len(x)+len(y) != 0 {
		t.Errorf("the code is asked for although it was compared: %+v %+v", x, y)
	}
	f := jana.access(t).News.Changes[0].Facts
	if i := slices.IndexFunc(f, func(f access.Fact) bool { return f.What == access.FactKey }); i < 0 || f[i].Code != own {
		t.Errorf("%+v", f)
	}
	jana.yes(t)
	if x := peter.access(t); !x.Registered || !x.Recordings {
		t.Errorf("%+v", x)
	}
}

// A device without a program of ours: a colleague agrees only after the app was started anew. Then it still can
// look there, without a further touch.
func TestTargetWaits(t *testing.T) {
	s, a, jana := twoAdmins(t)
	s.at(printerAddress+":80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "the printer") }), false, false)
	srv, second := s.add2(t, a, jana, "SRV-01"), s.add2(t, a, jana, "SRV-02")
	n := NewTarget{Through: a.idOf(srv), Name: "PRINTER", Group: a.access(t).Groups[0].ID, Address: printerAddress, Web: []uint64{80}}
	if err := a.signs(a.Service.SetTarget(a.newest(), n)); err != nil {
		t.Fatal(err)
	}
	if got := jana.access(t).News.Changes[0].Facts; len(got) != 1 || got[0].Address != printerAddress || got[0].Through != "SRV-01" || got[0].Opens[0] != "web 80" {
		t.Errorf("%+v", got)
	}
	b := s.newApp(t, "anna") // the same computer, after a new start
	b.host.Folder, b.memory.folder = a.host.Folder, a.host.Folder
	jana.yes(t)
	touches := b.touches
	d := b.one(t, "PRINTER")
	if !d.Target.Mine || d.Target.Found || jana.one(t, "PRINTER").Target.Mine {
		t.Fatalf("%+v", d)
	}
	if _, err := jana.LookThere(d.ID); code(err) != codeNothing {
		t.Error("jana's app can make fast what is found:", err)
	}
	if seen, err := b.LookThere(d.ID); err != nil || !seen.Web || !seen.Plain {
		t.Fatal(seen, err)
	}
	if err := b.KeepTarget(d.ID, false); err != nil {
		t.Fatal(err)
	}
	if d = b.one(t, "PRINTER"); !d.Target.Found || d.Target.Mine || b.touches != touches {
		t.Errorf("%+v", d)
	}
	// The same address once more would be a way around the mark or the group of the first one.
	n.Name = "OTHER"
	x := must(a.Service.SetTarget(a.newest(), n))
	if w := x.Warnings; len(w) != 1 || w[0].What != warnAddress || w[0].Name != "PRINTER" || says(x) != "+device  OTHER" {
		t.Errorf("%s %+v", says(x), w)
	}
	// So it gets the mark with it, and a mark is for both of them.
	if err := a.signs(a.SetCritical(a.newest(), d.ID, 1)); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	if x := must(a.Service.SetTarget(a.newest(), n)); says(x) != "+device  OTHER; +critical  OTHER" {
		t.Error(says(x))
	} else if err := a.signs(x, nil); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	if a.one(t, "OTHER").Critical != 1 {
		t.Error("there is a way around the mark")
	}
	// Through another device the same address can be another one, so there the app only says it, to both who sign.
	far := n
	far.Name, far.Through = "FAR", a.idOf(second)
	if w := must(a.Service.SetTarget(a.newest(), far)).Warnings; len(w) != 2 || w[0].What != warnCritical || w[1].What != warnCritical {
		t.Errorf("%+v", w)
	}
	if x := must(a.SetCritical(a.newest(), d.ID, 0)); says(x) != "-critical  OTHER; -critical  PRINTER" && says(x) != "-critical  PRINTER; -critical  OTHER" {
		t.Error(says(x))
	}
	// By its name nobody knows it before the device in between has looked. And a server that leaves out an entry is found out.
	s.names["printer.example"] = printerAddress
	n.Name, n.Address = "BY NAME", "printer.example"
	if x := must(a.Service.SetTarget(a.newest(), n)); len(x.Warnings) != 0 {
		t.Errorf("%+v", x.Warnings)
	}
	s.lie = func(list []papers.Device) []papers.Device {
		return slices.DeleteFunc(list, func(d papers.Device) bool { return d.Name == "PRINTER" })
	}
	x = must(a.Service.SetTarget(a.newest(), n))
	if w := x.Warnings; len(w) != 1 || w[0].What != warnHidden || w[0].Left != 1 {
		t.Errorf("%+v", w)
	}
	s.lie = nil
	if err := a.signs(x, nil); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	id := a.one(t, "BY NAME").ID
	if _, err := a.LookThere(id); code(err) != codeUnmarked {
		t.Error("it is at the address of a critical one, and isn't marked:", err)
	}
	// As long as nobody has made fast where that one is, nobody can compare another one with it.
	n.Name, n.Address = "ONE MORE", "192.0.2.99"
	if w := must(a.Service.SetTarget(a.newest(), n)).Warnings; len(w) != 1 || w[0].What != warnHidden || w[0].Left != 1 {
		t.Errorf("%+v", w)
	}
}

// The second address of a critical switch. The same SSH host key says that it is this one, so nothing is made fast there
// before it has the mark. The same certificate says only that it could be, so the app says that.
func TestSecondAddress(t *testing.T) {
	s, a, jana := twoAdmins(t)
	srv := s.add2(t, a, jana, "SRV-01")
	s.at(switchAddress+":443", http.NotFoundHandler(), true, false)
	s.sshAt(switchAddress+":22", &faketarget.Server{})
	for _, port := range []string{":443", ":22"} {
		s.net["[2001:db8::7]"+port], s.net["[2001:db8::8]"+port] = s.net[switchAddress+port], s.net[switchAddress+port]
	}
	agreed := func(d Draft, err error) {
		t.Helper()
		if err := a.signs(d, err); err != nil {
			t.Fatal(err)
		}
		jana.yes(t)
	}
	adds := func(name, address string, ssh uint64) (id string, seen Seen, err error) {
		t.Helper()
		agreed(a.Service.SetTarget(a.newest(), NewTarget{Through: a.idOf(srv), Name: name, Group: a.access(t).Groups[0].ID, Address: address, Web: []uint64{443}, SSH: ssh}))
		id = a.one(t, name).ID
		if seen, err = a.LookThere(id); err == nil {
			err = a.KeepTarget(id, false)
		}
		return id, seen, err
	}
	first, seen, err := adds("SWITCH-3", switchAddress, 22)
	if err != nil || seen.Same != "" || seen.Like != "" {
		t.Fatalf("%+v, %v", seen, err)
	}
	if _, seen, err := adds("PAGE", "2001:db8::8", 0); err != nil || seen.Same != "" || seen.Like != "SWITCH-3" {
		t.Errorf("%+v, %v", seen, err)
	}
	mark := must(a.SetCritical(a.newest(), first, 1))
	if w := mark.Warnings; says(mark) != "+critical  SWITCH-3" || len(w) != 1 || w[0].What != warnLike || w[0].Name != "PAGE" {
		t.Errorf("%s %+v", says(mark), w)
	}
	agreed(mark, nil)
	for _, x := range []*app{a, jana} { // whoever hasn't added it hears of it, too
		x.alerted = time.Time{}
		list := slices.DeleteFunc(x.access(t).News.Alerts, func(y Alert) bool { return y.Kind != alertLike })
		if len(list) != 1 || list[0].Device != "PAGE" || list[0].Of != "SWITCH-3" || list[0].Seen {
			t.Errorf("%+v", list)
		}
	}
	again, _, err := adds("PRINTER-9", "2001:db8::7", 22)
	if p, ok := errors.AsType[*Problem](err); !ok || p.Code != codeUnmarked || p.Detail != "SWITCH-3" || a.one(t, "PRINTER-9").Target.Found {
		t.Error("the switch is there a second time, without its mark:", err)
	}
	agreed(a.SetCritical(a.newest(), again, 1))
	if seen, err := a.LookThere(again); err != nil || seen.Same != "SWITCH-3" || a.KeepTarget(again, false) != nil {
		t.Errorf("with the mark: %+v, %v", seen, err)
	}
	// From now on both have the mark, or none.
	a.devices(t)
	if x := must(a.SetCritical(a.newest(), first, 0)); len(x.Facts) != 2 {
		t.Error(says(x))
	}
}

// Nobody opens a critical device alone, and whoever agrees sees exactly what it is.
func TestCriticalDevice(t *testing.T) {
	s, a, jana := twoAdmins(t)
	d := s.add2(t, a, jana, "SRV-DB01")
	if err := a.signs(a.SetCritical(a.newest(), a.idOf(d), 2)); code(err) != papers.CodeTooFew {
		t.Error("more others than there are:", err)
	}
	if err := a.signs(a.SetCritical(a.newest(), a.idOf(d), 1)); err != nil {
		t.Fatal(err)
	}
	if got := jana.yes(t); got != "+critical  SRV-DB01" {
		t.Error(got)
	}
	x := a.one(t, "SRV-DB01")
	if x.Critical != 1 || !x.Terminal || slices.Contains(x.Ask, text.AbilityCopyTo) {
		t.Errorf("%+v", x)
	}
	touches := a.touches
	for _, why := range []string{"", "ab", "see https://example.com"} {
		if st := a.last(must(a.Connect(x.ID, Login{User: "root", Why: why}))); st.Why != codeWhy || a.touches != touches {
			t.Errorf("%q: %+v", why, st)
		}
	}
	if st := a.last(must(a.Desktop(x.ID, false, "", "", false))); st.Why != codeNoRight && st.Why != codeCritical {
		t.Errorf("%+v", st)
	}

	// jana could also confirm with the code from the phone here, and prefers that. For this device only her security key counts.
	pc, name, err := newComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	s.whole(t, func(l *text.ApprovalAccess) {
		l.Settings.Codes = true
		i := slices.IndexFunc(l.People, func(p text.AccessPerson) bool { return p.ID == "id-jana" })
		l.People[i].Computers = []text.AccessComputer{must(pc.Access("PC-JANA"))}
	})
	if err := jana.memory.computer(address, "id-jana", name); err != nil {
		t.Fatal(err)
	}
	if jana.UseCode(true); !jana.access(t).Code {
		t.Fatal("this computer doesn't confirm")
	}

	const why = "The nightly backup has failed"
	open := func() string {
		t.Helper()
		id := must(a.Connect(x.ID, Login{User: "root", Why: "  " + why + " "}))
		st := a.Next(id)
		if st.Do != doApprove || st.Approve.Why != why || st.Approve.Others != 1 || st.Approve.Waits != nil || st.Approve.Other != "" {
			t.Fatalf("%+v", st)
		}
		if st = a.Next(id); st.Do != doApprove || st.Approve.Waits == nil || !slices.Equal(st.Approve.Waits.Who, []string{"jana"}) || len(st.Approve.Waits.Agreed) != 0 || st.Approve.Waits.Until < time.Now().Unix() {
			t.Fatalf("%+v", st.Approve)
		}
		return id
	}
	id := open()
	if n := a.access(t).News; len(n.Connections) != 0 {
		t.Errorf("anna agrees with herself: %+v", n)
	}
	// Whatever the server changes in it, jana isn't asked: anna hasn't touched a key for that.
	s.mu.Lock()
	var c *connecting
	for _, c = range s.connects {
	}
	real := c.asked.Text
	v := must(text.Read[text.ApprovalConnection](real))
	v.Kind = text.SessionScreen
	c.asked.Text = must(text.Bytes(v))
	s.mu.Unlock()
	if n := jana.access(t).News; len(n.Connections) != 0 {
		t.Errorf("a hacked server shows %+v", n.Connections)
	}
	s.mu.Lock()
	c.asked.Text = real
	s.mu.Unlock()
	asks := jana.access(t).News.Connections
	if len(asks) != 1 || asks[0].Why != why || asks[0].Username != "anna" || asks[0].Computer != "PC-1" || asks[0].Device != "SRV-DB01" || asks[0].Kind != text.SessionTerminal || asks[0].Late < time.Now().Unix() {
		t.Fatalf("%+v", asks)
	}
	touches = jana.touches
	if err := jana.Agree("another"); code(err) != codeFallen {
		t.Error(err)
	}
	if err := jana.Agree(asks[0].ID); err != nil || jana.touches != touches+1 {
		t.Fatal("she agrees without her security key:", err)
	}
	if n := jana.access(t).News; len(n.Connections) != 0 {
		t.Errorf("asked twice: %+v", n)
	}
	expect(t, a.after(id), doPassword, "")
	_ = a.Close(id)

	id = open()
	if err := jana.RefuseConnection(jana.access(t).News.Connections[0].ID); err != nil {
		t.Fatal(err)
	}
	if st := a.last(id); st.Why != codeOthersNo || st.Detail != "jana" {
		t.Errorf("%+v", st)
	}
	// Whoever gives up isn't asked for any longer.
	id = open()
	_ = a.Close(id)
	for n := 1; n > 0; time.Sleep(10 * time.Millisecond) {
		n = len(jana.access(t).News.Connections)
	}

	// Nobody gives himself the right to go alone. Somebody who has it is asked for a line, too, and waits for nobody.
	mine := a.access(t).People[0].Rights
	mine.Alone = true
	if err := a.SetPerson("id-anna", mine); code(err) != papers.CodeNotAllowed {
		t.Error("anna gives herself the right:", err)
	}
	if err := jana.SetPerson("id-anna", mine); code(err) != papers.CodeTooFew {
		t.Error("with two people there is nobody left who could agree:", err)
	}
	s.whole(t, func(l *text.ApprovalAccess) { l.People[0].Alone = true })
	id = must(a.Connect(x.ID, Login{User: "root", Why: why}))
	if st := a.Next(id); st.Approve == nil || st.Approve.Others != 0 || st.Approve.Why != why {
		t.Fatalf("%+v", st)
	}
	expect(t, a.after(id), doPassword, "")
	_ = a.Close(id)

	// The mark goes only with one person more than a connection needs.
	if d := must(jana.SetCritical(jana.newest(), jana.idOf(d), 0)); d.Others != 1 || says(d) != "-critical  SRV-DB01" {
		t.Errorf("%+v", d)
	}
}

// whole is a list that the main key signs, for what two people can't do.
func (s *standIn) whole(t *testing.T, change func(*text.ApprovalAccess)) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.list.ApprovalAccess
	l.People = slices.Clone(l.People)
	change(&l)
	if err := s.next(s.Whole(t, l)); err != nil {
		t.Fatal(err)
	}
}

// Somebody who may only watch asks for more, and gets it for some hours with one yes.
func TestAskAccess(t *testing.T) {
	s, a, _ := twoAdmins(t)
	s.whole(t, func(l *text.ApprovalAccess) {
		l.People = append(l.People, s.people["peter"].AccessPerson)
		l.Grants = append(slices.Clone(l.Grants), text.AccessGrant{Who: access.PersonName("id-peter"), Group: l.Groups[0].ID, Kinds: []string{text.SessionWatch}})
	})
	s.locked["id-peter"] = []papers.Locked{s.people["peter"].Locked}
	jana, peter := s.app(t, "jana"), s.app(t, "peter")
	d := s.add2(t, a, jana, "SRV-DB01")
	x := peter.one(t, "SRV-DB01")
	if x.Terminal || !slices.Contains(x.Ask, text.SessionTerminal) {
		t.Fatalf("%+v", x)
	}
	if st := peter.last(must(peter.Connect(x.ID, Login{User: "root"}))); st.Why != codeNoRight || peter.touches != 0 {
		t.Errorf("%+v", st)
	}
	if err := peter.AskAccess(x.ID, []string{text.SessionTerminal}, 4, " "); code(err) != codeWhy {
		t.Error(err)
	}
	if err := peter.AskAccess(x.ID, []string{text.SessionTerminal}, 4, "Update of the database"); err != nil {
		t.Fatal(err)
	}
	for until, want := range map[int64]string{0: codeManyAsked, 1798300000: codeNotAgain} { // too many wait, or somebody has just said no
		s.NoAsks = &papers.Error{Code: papers.CodeLimit, Until: until}
		if err := peter.AskAccess(x.ID, []string{text.SessionTerminal}, 4, "Update of the database"); code(err) != want {
			t.Error(err)
		}
	}
	s.NoAsks = nil
	if n := peter.access(t).News.Limited; len(n) != 1 || !n[0].Mine || n[0].Device != x.ID {
		t.Errorf("%+v", n)
	}
	asks := a.access(t).News.Limited
	if len(asks) != 1 || asks[0].Mine || asks[0].On != "SRV-DB01" || asks[0].Username != "peter" || asks[0].Hours != 4 || asks[0].Why != "Update of the database" {
		t.Fatalf("%+v", asks)
	}
	// The question is only a question. A server that changes it meanwhile gets no yes for the other one.
	s.wanted[0].Hours = 168
	a.access(t)
	if _, err := a.GiveAccess(a.newest(), asks[0].ID); code(err) != codeFallen {
		t.Error("given for another time than the page has shown:", err)
	}
	s.wanted[0].Hours = 4
	a.access(t)
	touches := a.touches
	g := must(a.GiveAccess(a.newest(), asks[0].ID))
	if until := int64(g.Facts[0].Until) - time.Now().Unix(); g.Others != 0 || says(g) != "+limited peter SRV-DB01 terminal" || until < 4*3600-5 || until > 4*3600 {
		t.Fatalf("%+v", g)
	}
	if err := a.signs(g, nil); err != nil || a.touches != touches+1 {
		t.Fatal(err)
	}
	if n := a.access(t).News; len(n.Limited) != 0 {
		t.Errorf("it still waits: %+v", n.Limited)
	}
	if x = peter.one(t, "SRV-DB01"); !x.Terminal || x.Until != int64(g.Facts[0].Until) {
		t.Errorf("%+v", x)
	}
	expect(t, peter.after(must(peter.Connect(x.ID, Login{User: "root"}))), doPassword, "")
	i := slices.IndexFunc(a.access(t).People, func(p Person) bool { return p.Username == "peter" })
	if l := a.access(t).People[i].Limited; len(l) != 1 || l[0].Name != "SRV-DB01" || l[0].Device != x.ID {
		t.Errorf("%+v", l)
	}
	// Something else for an hour. There is one end for all that he has there, and the page says so.
	peter.devices(t)
	if len(g.Warnings) != 0 || peter.AskAccess(x.ID, []string{text.AbilityCopyTo}, 1, "A new version") != nil {
		t.Errorf("%+v", g.Warnings)
	}
	more := must(a.GiveAccess(a.newest(), a.access(t).News.Limited[0].ID))
	if w := more.Warnings; len(w) != 1 || w[0].What != warnTogether || w[0].Name != "SRV-DB01" || more.Facts[0].Until != g.Facts[0].Until {
		t.Errorf("%+v", more)
	}
	s.wanted = nil
	if n := jana.access(t).News.Alerts; n[0].Facts[0].What != access.FactLimited || !slices.Equal(n[0].Who, []string{"anna"}) || n[0].Seen {
		t.Errorf("jana isn't told: %+v", n[0])
	}
	if err := jana.signs(jana.EndLimited(jana.newest(), "id-peter", x.ID)); err != nil {
		t.Fatal(err)
	}
	if x = peter.one(t, "SRV-DB01"); x.Terminal {
		t.Errorf("%+v", x)
	}
	_ = d
}

// What everybody has to know comes from what devices and people have signed. The server can't silence it.
func TestAlerts(t *testing.T) {
	s, a, jana := twoAdmins(t)
	d := s.add2(t, a, jana, "SRV-DB01")
	now := uint64(time.Now().Unix())
	janas := "id-jana"
	alone, failed, long := papers.NewID(), papers.NewID(), papers.NewID()
	signed := func(made uint64, list ...text.RecordedSession) text.Signed {
		return must(d.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: d.ID, Made: made, Number: s.number(), Version: "0.1.0", Access: s.list.Number, Step: s.list.Hash, Sessions: list}))
	}
	news := func() []Alert { a.alerted = time.Time{}; return a.access(t).News.Alerts }
	of := func(kind string) (list []Alert) {
		for _, x := range news() {
			if x.Kind == kind {
				list = append(list, x)
			}
		}
		return list
	}
	s.sessions[d.ID] = signed(now, text.RecordedSession{Session: long, Began: now - 30*86400, Ended: now - 30*86400 + 60, Failed: true}, text.RecordedSession{Session: papers.NewID(), Began: now - 100, Ended: now - 50})
	if x := of(papers.AlertRecording); len(x) != 1 || !x[0].Seen {
		t.Errorf("a new app is told of what is a month old: %+v", x)
	}
	s.sessions[d.ID] = signed(now+1, text.RecordedSession{Session: alone, Began: now - 100, Alone: &janas}, text.RecordedSession{Session: failed, Began: now - 90, Failed: true})
	if x := of(papers.AlertAlone); len(x) != 1 || x[0].Seen || x[0].Device != "SRV-DB01" || !slices.Equal(x[0].Who, []string{"jana"}) {
		t.Errorf("%+v", x)
	}
	if x := of(papers.AlertRecording); len(x) != 2 || x[0].Seen {
		t.Errorf("%+v", x)
	}
	if err := a.SeenAlerts([]string{of(papers.AlertAlone)[0].ID}); err != nil || !of(papers.AlertAlone)[0].Seen {
		t.Error(err)
	}

	// The server hides the list, or shows only an old one. Whatever it says about the device, that is noticed after a day.
	defer func(m func() time.Time) { clockNow = m }(clockNow)
	for what, spoil := range map[string]func(){"hidden": func() { delete(s.sessions, d.ID) }, "old": func() { s.sessions[d.ID] = signed(now + 1) }} {
		clockNow = time.Now
		if spoil(); len(of(alertSilent)) != 0 {
			t.Error(what, "too early")
		}
		clockNow = func() time.Time { return time.Now().Add(25 * time.Hour) }
		if x := of(alertSilent); len(x) != 1 || x[0].Device != "SRV-DB01" || x[0].Seen || x[0].At != int64(now+1) {
			t.Errorf("%s: %+v", what, x)
		}
		_ = s.memoryOf(a, func(k *knownServer) { k.Told["id-anna"].Alerts = nil })
	}
	clockNow = time.Now
	s.sessions[d.ID] = signed(now + 1)

	// The device's clock is far ahead: nobody would see how old its list is. Once it is right again, so is the next list. The one
	// before doesn't come back, although its time is later.
	ahead := signed(now + 40*86400)
	s.sessions[d.ID] = ahead
	for range 2 {
		if x := of(alertAhead); len(x) != 1 || x[0].Device != "SRV-DB01" || x[0].Seen || len(of(alertSilent)) != 0 {
			t.Errorf("%+v", x)
		}
	}
	if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{"SRV-DB01"}) {
		t.Errorf("the page of recordings says nothing: %+v", got)
	}
	_ = s.memoryOf(a, func(k *knownServer) { k.Told["id-anna"].Alerts = nil })
	s.sessions[d.ID] = signed(now + 2)
	if x := of(alertAhead); len(x) != 0 {
		t.Errorf("the clock is right again: %+v", x)
	}
	if got := a.recordings(t); len(got.Doubtful) != 0 || got.Lists[0].Made != int64(now+2) {
		t.Errorf("%+v", got)
	}
	s.sessions[d.ID] = ahead
	if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{"SRV-DB01"}) {
		t.Errorf("an older list with a later time counts: %+v", got)
	}
	s.sessions[d.ID] = signed(now + 2)

	// Only the server knows what happens to phones, but it can't push out anything else.
	news()
	before := len(a.access(t).News.Alerts)
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Gone = []string{access.GroupName(s.list.Groups[0].ID)} })
	s.alerts = []papers.Alert{{ID: 10001, At: int64(now), Kind: papers.AlertChanged, Username: "jana"}}
	for i := range 10000 {
		s.alerts = append(s.alerts, papers.Alert{ID: int64(10000 - i), At: int64(now), Kind: papers.AlertPhone, Username: "jana", Computer: fmt.Sprint("PC-", 10000-i)})
	}
	if x := of(papers.AlertPhone); len(x) != mostOfOne || !slices.Equal(x[0].Who, []string{"jana"}) || x[0].Seen || x[0].Device != "PC-10000" {
		t.Errorf("%d %+v", len(x), x[0])
	}
	if x := news(); len(x) != before+1+mostOfOne || !slices.ContainsFunc(x, func(x Alert) bool { return x.Kind == papers.AlertChanged && x.Facts[0].What == access.FactGroup }) {
		t.Errorf("%d instead of %d", len(x), before+1+mostOfOne)
	}
	// It says that there is nothing, or nothing at all: the page says that something may be missing.
	s.NoNews = codeServer
	a.alerted = time.Time{}
	for range 2 {
		if n := a.access(t).News; n.Problem == "" || len(n.Alerts) == 0 {
			t.Errorf("%+v", n)
		}
	}
	_ = s.memoryOf(a, func(k *knownServer) { k.Told["id-anna"].Alerts = nil })
	if len(of(alertSilent)) != 0 {
		t.Error("too early")
	}
	clockNow = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if x := of(alertSilent); len(x) != 1 || x[0].Seen {
		t.Errorf("a server that never says anything isn't noticed: %+v", x)
	}
	clockNow, s.NoNews = time.Now, ""
	// A change that this app has no words for is still an alert.
	other := *s.list
	p := s.people["peter"].AccessPerson
	other.People = append(slices.Clone(other.People), p)
	changed := other
	changed.People = slices.Clone(other.People)
	changed.People[len(changed.People)-1].HPKE = s.people["anna"].HPKE
	if x := a.told("id-anna", other, changed, "id-jana", papers.Step{}, func(text.AccessDeviceHash) (access.Entry, bool) { return access.Entry{}, false }); len(x) != 1 || !x[0].Part || x[0].Seen {
		t.Errorf("%+v", x)
	}
}

// The server shows the new steps to the devices, but not to a colleague, or other ones, or a device never gets one. The devices
// sign which step is the newest that they know, so all of it is an alert, whatever the server says.
func TestHiddenSteps(t *testing.T) {
	start := time.Now()
	defer func(m func() time.Time) { clockNow = m }(clockNow)
	var s *standIn
	var a, jana *app
	var d *device
	back := time.Duration(0) // so much the device's clock was put back meanwhile
	signs := func(after time.Duration, knows access.List) {
		clockNow = func() time.Time { return start.Add(after) }
		s.sessions[d.ID] = must(d.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: d.ID, Made: uint64(start.Add(after - back).Unix()), Number: s.number(), Version: "0.1.0", Access: knows.Number, Step: knows.Hash}))
	}
	of := func(x *app, kind string) (n int) {
		x.alerted = time.Time{}
		for _, y := range x.access(t).News.Alerts {
			if y.Kind == kind {
				if n++; y.Seen || y.Device != "SRV-DB01" {
					t.Errorf("%+v", y)
				}
			}
		}
		return n
	}
	begin := func() {
		s, a, jana = twoAdmins(t)
		d = s.add2(t, a, jana, "SRV-DB01")
		signs(0, *s.list)
		for _, x := range []*app{a, jana} {
			if of(x, alertApart)+of(x, alertBehind) != 0 {
				t.Error("everybody knows the same list")
			}
		}
	}
	nothing := func(c *text.ApprovalAccess) { c.Gone = []string{access.GroupName(papers.NewID())} } // no alert comes of it
	step := func() { s.step(s.people["anna"], nothing) }

	t.Run("the app gets nothing new", func(t *testing.T) {
		begin()
		s.shows = map[string][]papers.Step{"id-jana": slices.Clone(s.steps)}
		for n := range 3 {
			step()
			signs(time.Duration(n)*time.Hour, *s.list)
			if n == 0 && of(jana, alertApart) != 0 {
				t.Error("the step may only be on its way")
			}
			if got := of(jana, alertApart); got != n+1 {
				t.Errorf("step %d: %d alerts", n+1, got)
			}
			if of(a, alertApart)+of(a, alertBehind) != 0 {
				t.Error("anna's app knows everything")
			}
		}
		s.shows = nil
		if of(jana, alertApart); of(jana, alertApart) != 3 {
			t.Error("she has the steps now")
		}
	})
	// anna signs two steps with the same number. The one that jana's app gets says nothing.
	for name, late := range map[string]int{"the app gets another step": 0, "another one, always a little later": 1} {
		t.Run(name, func(t *testing.T) {
			begin()
			hers, list := slices.Clone(s.steps), *s.list
			for n := range 3 {
				step()
				c := list.Change(uint64(time.Now().Unix()))
				nothing(&c)
				yes := s.people["anna"].Sign(t, c)
				x := papers.Step{Text: must(text.Bytes(c)), By: &yes}
				l, _, err := access.Next(must(jana.memory.server(address)).MainKey, &list, x)
				if err != nil {
					t.Fatal(err)
				}
				list, hers = l, append(hers, x)
				s.shows = map[string][]papers.Step{"id-jana": hers[:len(hers)-late]}
				signs(time.Duration(n)*time.Hour, *s.list)
				if got := of(jana, alertApart); got != max(n+1-late, 0) {
					t.Errorf("step %d: %d alerts", n+1, got)
				}
			}
		})
	}

	// However many more steps there are. A device that is switched off isn't meant, and one that comes a little later neither.
	for name, wrong := range map[string]time.Duration{"the device gets nothing new": 0, "and its clock goes back by a year": 365 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			back = 0
			begin()
			old := *s.list
			var next access.List
			for hours := 0; hours <= 24; hours += 8 {
				if step(); hours == 0 {
					next = *s.list
				} else {
					back = wrong
				}
				signs(time.Duration(4+hours)*time.Hour, old)
				if of(jana, alertBehind) != 0 {
					t.Error("too early:", hours)
				}
			}
			clockNow = func() time.Time { return start.Add(60 * time.Hour) }
			if of(jana, alertBehind) != 0 {
				t.Error("it is switched off")
			}
			signs(61*time.Hour, old)
			for range 2 {
				if n := of(jana, alertBehind); n != 1 {
					t.Error("alerts about a device that a step is kept from:", n)
				}
			}
			signs(62*time.Hour, next) // it gets one of them: from now on it has another day for the others
			if n, x := of(jana, alertBehind), must(jana.memory.server(address)).Apart; n != 1 || len(x) != 1 || x[keysName(must(text.Sum(d.keys)))].List != s.list.Number {
				t.Errorf("it has come further: %d, %+v", n, x)
			}
			if of(jana, alertApart) != 0 {
				t.Error("it knows nothing else than the app")
			}
		})
	}

}

func (s *standIn) memoryOf(a *app, f func(*knownServer)) error {
	return a.memory.change(func(m *memoryFile) error { f(m.Servers[address]); return nil })
}

// One key for two people would be one person who signs twice. Only a build for a test server can take it.
func TestKeyOfSomebodyElse(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "peter")
	a.use(s.people["anna"].Token, nil)
	if err := a.RegisterKey(); code(err) != codeKeyTwice {
		t.Error(err)
	}
	a.host.OneKey = true
	if err := a.RegisterKey(); err != nil {
		t.Error(err)
	}
}

// The second of two has lost the only key. Only this person could agree to the new one, with the lost one, so the app says
// at once that it needs the recovery file.
func TestSecondLosesKey(t *testing.T) {
	s, a, jana := twoAdmins(t)
	jana.use(s.newKey(), nil)
	if err := errors.Join(jana.RegisterKey(), jana.AskColleague()); err != nil {
		t.Fatal(err)
	}
	if err := a.ConfirmKey(a.access(t).Waiting[0], Rights{Manages: true}); code(err) != papers.CodeTooFew {
		t.Error(err)
	}
}

// Two people use the same computer, one after the other. Each hears of everything, and nobody has seen it for the other.
func TestAlertsOfEach(t *testing.T) {
	s, a, jana := twoAdmins(t)
	s.add2(t, a, jana, "SRV-DB01")
	b := s.newApp(t, "jana")
	b.memory.folder = a.memory.folder
	n, m := a.access(t).News.Alerts, b.access(t).News.Alerts
	if len(m) == 0 || len(n) <= len(m) || m[0].Seen { // jana hears of what has happened since she may confirm
		t.Fatalf("anna hears of %+v, jana of %+v", n, m)
	}
	if err := a.SeenAlerts([]string{n[0].ID}); err != nil || !a.access(t).News.Alerts[0].Seen || b.access(t).News.Alerts[0].Seen {
		t.Error("seen for somebody else", err)
	}
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		c.Gone = []string{access.GroupName(s.list.Groups[0].ID)}
	})
	a.access(t) // now this computer knows the step
	if x := b.access(t).News.Alerts; len(x) != len(m)+1 || x[0].Seen || x[0].Facts[0].What != access.FactGroup {
		t.Errorf("%+v", x)
	}
	// The old steps are only for reading. A server that shows others to somebody new here, fewer or another way with even
	// more of them, changes nothing in the list that is known.
	all, list, known := s.steps, *s.list, must(a.memory.server(address)).Access
	show := func(steps []papers.Step, l access.List) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.steps, *s.list = steps, l
	}
	before := list
	for n, step := range all[:len(all)-1] {
		if l, _, err := access.Next(must(a.memory.server(address)).MainKey, nil, step); n == 0 && err == nil {
			before = l
		} else if l, _, err = access.Next(must(a.memory.server(address)).MainKey, &before, step); err == nil {
			before = l
		}
	}
	show(slices.Clone(all[:len(all)-1]), before)
	for range 3 {
		s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("id-peter")} })
		s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "Other"}} })
	}
	other, longer := s.steps, *s.list
	if longer.Number <= known.Number {
		t.Fatal(longer.Number, known.Number)
	}
	for what, x := range map[string]struct {
		steps []papers.Step
		list  access.List
	}{"fewer": {all[:len(all)-1], before}, "another way": {other, longer}} {
		show(x.steps, x.list)
		if err := s.memoryOf(a, func(k *knownServer) { delete(k.Told, "id-jana") }); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Access(); code(err) != codeAccess {
			t.Error(what, err)
		}
		if k := must(a.memory.server(address)).Access; k.Hash != known.Hash {
			t.Error(what, "has become the list that is known here")
		}
	}
	show(all, list)
	if x := b.access(t).News.Alerts; len(x) != len(m)+1 {
		t.Errorf("%+v", x)
	}
}

// Somebody loses the right to see recordings. There is a new key at once, and those who still see them open older ones, too.
func TestNewRecordingsKey(t *testing.T) {
	s, a, jana := twoAdmins(t)
	d := s.add2(t, a, jana, "SRV-DB01")
	record := func() string {
		t.Helper()
		id, _, w := s.records(d)
		_ = w.End("exit")
		return id.String()
	}
	plays := func(x *app, id string) string {
		x.recordings(t)
		_, err := x.Open(id, "a test")
		return code(err)
	}
	first := record()
	give := Rights{Manages: true, Recordings: true, Groups: a.access(t).People[1].Groups}
	if err := a.SetPerson("id-jana", give); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	if got := plays(jana, first); got != "<nil>" {
		t.Error("jana sees no older ones:", got)
	}
	before := s.list.Settings.Recordings
	give.Recordings = false
	touches := a.touches
	x := must(a.Service.SetPerson(a.newest(), "id-jana", give))
	if x.Others != 0 || says(x) != "-recordings jana; +recordings-key" {
		t.Error(says(x))
	}
	if err := a.signs(x, nil); err != nil || a.touches != touches+1 {
		t.Fatal(err)
	}
	if s.list.Settings.Recordings == before || len(s.older) != 2 { // as it was locked until then, and for the new one
		t.Error("jana still knows the key")
	}
	second := record()
	for _, id := range []string{first, second} {
		if got := plays(a, id); got != "<nil>" {
			t.Error("anna can't open her recordings:", got)
		}
	}

	// Somebody who sees no recordings takes the right away. The next one who does is asked for a new key.
	s.whole(t, func(l *text.ApprovalAccess) {
		p := s.people["peter"].AccessPerson
		p.Recordings = true
		l.People = append(l.People, p)
	})
	if err := jana.RemovePerson("id-peter"); err != nil {
		t.Fatal(err)
	}
	if !a.access(t).News.NewKey || jana.access(t).News.NewKey {
		t.Error("nobody is asked for a new key")
	}
	if _, err := jana.NewRecordingsKey(jana.newest()); code(err) != papers.CodeNotAllowed {
		t.Error(err)
	}
	if err := a.signs(a.NewRecordingsKey(a.newest())); err != nil {
		t.Fatal(err)
	}
	if a.access(t).News.NewKey || len(s.older) != 4 {
		t.Error("there is no new key")
	}
	for _, id := range []string{first, second, record()} {
		if got := plays(a, id); got != "<nil>" {
			t.Error(got)
		}
	}
	// The server leaves out the older keys: the recording is locked, and nothing is damaged.
	s.older = s.older[2:]
	if got := plays(a, first); got != codeLocked {
		t.Error(got)
	}
}

// One admin who sees recordings makes a new key for them, and locks rubbish beside it for everybody. A colleague still opens
// what was recorded before, can take him out at once, and so does the recovery file.
func TestRubbishBesideANewKey(t *testing.T) {
	s, a, jana := twoAdmins(t)
	d := s.add2(t, a, jana, "SRV-DB01")
	if err := a.SetPerson("id-jana", Rights{Manages: true, Recordings: true, Groups: a.access(t).People[1].Groups}); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	id, _, w := s.records(d) // what anna has done
	_ = w.End("exit")
	plays := func(x *app) string {
		x.recordings(t)
		_, err := x.Open(id.String(), "a test")
		return code(err)
	}
	if got := plays(jana); got != "<nil>" {
		t.Fatal(got)
	}
	first := s.list.Settings.Recordings
	c := s.list.Change(uint64(time.Now().Unix()))
	must(appside.NewRecordingsKey(*s.list, &c))
	yes, rubbish := s.people["anna"].Sign(t, c), papers.Bytes("rubbish")
	n := papers.NewStep{Step: papers.Step{Text: must(text.Bytes(c)), By: &yes}, Older: []papers.OlderKey{{Key: first[:], Box: rubbish}}, Recovery: rubbish,
		Recordings: map[string]papers.Bytes{"id-anna": rubbish, "id-jana": rubbish}}
	if _, err := a.ask(t.Context(), "POST", "/v1/app/access", n, nil); err != nil {
		t.Fatal(err)
	}
	if got := plays(jana); got != "<nil>" {
		t.Error("jana can't open what was recorded before:", got)
	}

	// With the recovery file: there is a new key, and for it everything that the file still opens.
	r := must(jana.rights(t.Context()))
	step, older, err := recovered(r, nil, nil, false, s.Secret())
	if err != nil || older || len(step.Older) != 1 || !bytes.Equal(step.Older[0].Key, first[:]) {
		t.Errorf("%v, %v, %d older keys", err, older, len(step.Older))
	}
	l, _, err := access.Next(r.known.MainKey, &r.list, step.Step)
	if err != nil {
		t.Fatal(err)
	}
	if opens := appside.AllRecordings(l, s.people["jana"].AccessPerson, s.people["jana"].Private, papers.Access{Recordings: step.Recordings["id-jana"], Older: step.Older}); len(opens) != 2 || opens[1].Viewers.Key != first {
		t.Error("whoever comes back with the recovery file opens", len(opens))
	}

	if err := jana.RemovePerson("id-anna"); err != nil {
		t.Fatal("anna can't be taken out:", err)
	}
	if got := plays(jana); got != "<nil>" || s.list.Settings.Recordings == c.Settings.Recordings {
		t.Error("after anna is out:", got)
	}
}

// Two were there, and one is left. The recovery file makes a new beginning: the present key goes on, recordings too.
func TestRecoverWithKey(t *testing.T) {
	s := newStandIn(t)
	file, code32, err := s.Secret().File("test")
	if err != nil {
		t.Fatal(err)
	}
	a := s.app(t, "anna")
	a.choose = filepath.Join(t.TempDir(), "recovery.json")
	writeFile(t, a.choose, string(file))
	must(a.ChooseRecoveryFile())
	d := s.add("SRV-DB01", "db", "", true)
	id, _, w := s.records(d)
	_ = w.End("exit")
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		p, _ := s.list.Person("id-jana")
		p.Manages = true
		c.People = []text.AccessPerson{p}
	})
	key := s.list.Settings.Recordings
	// jana still has her key, and second doesn't.
	if older, err := a.Recover(code32, []string{"id-jana"}, false, false, false, false); err != nil || !older || a.touches != 0 {
		t.Fatal(older, err)
	}
	x := a.access(t)
	if x.Confirm != 2 || !x.Two || len(x.Keys) != 1 || s.list.Settings.Recordings != key {
		t.Errorf("%+v", x)
	}
	if older, err := a.Recover(code32, nil, false, false, false, false); err != nil || !older {
		t.Fatal(older, err)
	}
	if x = a.access(t); x.Confirm != 1 || x.Two { // so a second one can come again, with the line on the server
		t.Errorf("%+v", x)
	}
	if n := s.app(t, "jana").access(t); n.Manage || !n.Registered {
		t.Errorf("%+v", n)
	}
	a.recordings(t)
	if _, err := a.Open(id.String(), "a test"); err != nil {
		t.Error("older recordings are closed:", err)
	}
	peter := s.app(t, "peter")
	peter.choose = a.choose
	must(peter.ChooseRecoveryFile())
	if _, err := peter.Recover(code32, nil, false, false, false, false); code(err) != papers.CodeNoKey {
		t.Error("peter has no key:", err)
	}

	// He stands in the list, but has no right in it. If the server doesn't show what is locked for the file, all that was recorded
	// would be closed, so the app asks before anybody touches a key.
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { // the only one: she may add a second one
		p := s.people["jana"].AccessPerson
		p.Manages = true
		c.People = []text.AccessPerson{p}
	})
	agrees := s.people["jana"]
	s.second = &agrees
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{s.people["peter"].AccessPerson} })
	peter.use(s.newKey(), nil)
	s.noBox = true
	list := s.list.Number
	if _, err := peter.Recover(code32, nil, true, false, false, false); code(err) != codeLost || peter.touches != 0 || s.list.Number != list {
		t.Error("nobody asks him:", err, peter.touches)
	}
	s.noBox = false
	if older, err := peter.Recover(code32, nil, true, false, false, false); err != nil || !older || s.list.Settings.Recordings != key {
		t.Error("with the box:", older, err)
	}
	s.noBox = true
	if older, err := peter.Recover(code32, nil, false, false, true, false); err != nil || older || s.list.Settings.Recordings == key {
		t.Error("he wants it all the same:", older, err)
	}
}

// A hacked server lets a security key wait, or stand in a change, that no maker has proven. The second person's app looks itself.
func TestKeyWithoutProof(t *testing.T) {
	s, _, jana := twoAdmins(t)
	eve := s.people["peter"].AccessPerson
	for what, spoil := range map[string]func(k *text.AccessKey){
		"none": func(k *text.AccessKey) { k.Object = []byte{1} },
		"that of another key": func(k *text.AccessKey) {
			o := s.people["jana"].Keys[0]
			k.Registration, k.Object = o.Registration, o.Object
		},
		"another key with a proof": func(k *text.AccessKey) { k.Credential = append(slices.Clone(k.Credential), 1) },
		"":                         func(*text.AccessKey) {},
	} {
		p := eve
		p.ID, p.Username = "id-peter", "peter"
		p.Keys = []text.AccessKey{eve.Keys[0]}
		spoil(&p.Keys[0])
		s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{p} })
		waits := jana.access(t)
		n := len(waits.News.Changes)
		if n == 0 {
			t.Fatal(what, "nothing waits")
		}
		number := waits.News.Changes[n-1].Number
		if _, err := jana.AnswerChange(waits.List, number, true); what != "" && code(err) != codeKeyProof || what == "" && err != nil {
			t.Errorf("%q: %v", what, err)
		}
		if err := jana.signs(jana.AnswerChange(jana.newest(), number, false)); err != nil {
			t.Error(what, err)
		}
	}
}

// The company switches off that people are told who watches them.
func TestQuiet(t *testing.T) {
	_, a, jana := twoAdmins(t)
	d := must(a.SetQuiet(a.newest(), true))
	if d.Others != 1 || says(d) != "+quiet" {
		t.Errorf("%+v", d)
	}
	if err := a.signs(d, nil); err != nil || a.access(t).Quiet {
		t.Error("one person has switched it off:", err)
	}
	jana.yes(t)
	if !a.access(t).Quiet {
		t.Error("it is still on")
	}
	if d = must(jana.SetQuiet(jana.newest(), false)); d.Others != 0 {
		t.Errorf("%+v", d)
	}
}
