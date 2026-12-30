//go:build linux && lab

package remote

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// told are the messages that this server has sent beside the panel.
type told struct {
	mu   sync.Mutex
	list []string // title, to whom, lines
}

func (m *machine) tells() *told {
	x := &told{}
	m.c.tell = func(title string, lines, people []string) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.list = append(x.list, title+"|"+strings.Join(people, ",")+"|"+strings.Join(lines, "|"))
		return nil
	}
	return x
}

// one is the only message with this title so far, and forgets all.
func (x *told) one(t *testing.T, title string) (found string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); found == ""; time.Sleep(20 * time.Millisecond) {
		x.mu.Lock()
		if i := slices.IndexFunc(x.list, func(s string) bool { return strings.HasPrefix(s, title) }); i >= 0 {
			found = x.list[i]
			x.list = nil
		}
		x.mu.Unlock()
		if time.Now().After(end) {
			t.Fatalf("nobody was told %q", title)
		}
	}
	return found
}

// The first admin alone can add the second one and nothing else, and only once root has typed the code. After that
// root can do nothing for anybody any more.
func TestFirstAlone(t *testing.T) {
	m := startAll(t)
	m.alone = true
	boss := m.boss()
	d := m.joined("computer")
	if err := m.add(d.Code(), "SRV-ONE"); !errors.Is(err, access.ErrTooFew) {
		t.Error("he adds a device alone:", err)
	}
	send := func(waits bool, change func(*text.ApprovalAccess)) error { // what a hacked app would do
		c := boss.List.Change(uint64(time.Now().Unix()))
		change(&c)
		c.Waits = waits
		s, _, err := boss.Token.Sign(t.Context(), c, access.Keys(boss.List.People[0]), nil)
		check(t, err)
		step, err := access.StepOf(c, s)
		check(t, err)
		return boss.Call("POST", "/v1/app/access", papers.NewStep{Step: step}, nil)
	}
	group := func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{7}, Name: "Office"}} }
	refused(t, papers.CodeNotAllowed, send(false, group))
	refused(t, papers.CodeTooFew, send(true, group))

	carla := m.newcomer("u3")
	r, err := carla.Register(t.Context())
	check(t, err)
	refused(t, papers.CodeNotAllowed, m.manager(r))
	if said, no := m.c.run([]string{"confirm", codeOf(r)}); no != 0 {
		t.Fatal(said)
	}
	if l := m.logs(rootTyped); l != "carla|PC-CARLA||security key "+codeOf(r) {
		t.Error(l)
	}
	check(t, m.manager(r))
	dora := m.newcomer("u4")
	r, err = dora.Register(t.Context())
	check(t, err)
	if said, no := m.c.run([]string{"confirm", codeOf(r)}); no == 0 {
		t.Error("root goes on:", said)
	}

	// carla goes, and he is alone again. Now not even that helps.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u3")} }, nil))
	if err := m.manager(r); !errors.Is(err, access.ErrTooFew) {
		t.Error(err)
	}
	if said, no := m.c.run([]string{"confirm", codeOf(r)}); no == 0 {
		t.Error("root lets the next one in:", said)
	}
}

// A change waits in the list until a second person says yes, with everything beside it. Before that nobody has anything
// of it, whatever happens to the server meanwhile.
func TestChangeWaits(t *testing.T) {
	m := startAll(t)
	told := m.tells()
	boss, carla := m.boss(), m.newcomer("u3")
	second := boss.Second
	m.alone, boss.Second = true, nil // from now on nothing is agreed to by itself
	number := func() uint64 { return boss.List.Number }

	d := m.joined("computer")
	check(t, m.add(d.Code(), "SRV-ONE"))
	add := number()
	if l := m.lastLog(papers.AlertWaits); l != `the device "SRV-ONE" in the group "Servers" is new` {
		t.Error(l)
	}
	if l := told.one(t, "A change waits"); !strings.HasPrefix(l, `A change waits to be confirmed|u0,u5|What: the device "SRV-ONE"`) || !strings.Contains(l, "|Who: somebody|") {
		t.Error(l)
	}
	if said, err := d.Status(); err != nil || said != "waiting" {
		t.Error("it counts already:", said, err)
	}
	m.c.mu.Lock() // two days later
	m.c.device(func(*device) bool { return true }).Asked -= 48 * 3600
	m.c.forget()
	m.c.mu.Unlock()

	r, err := carla.Register(t.Context())
	check(t, err)
	check(t, boss.LetIn(t.Context(), codeOf(r), true, func(c *text.ApprovalAccess, _ *text.AccessPerson) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal}}}
	}))
	let := number()
	var got papers.Access
	check(t, carla.Call("GET", "/v1/app/access", nil, &got))
	if len(got.Recordings)+len(got.Locked)+len(got.Entries)+len(got.Recovery) > 0 || len(got.Steps) == 0 {
		t.Errorf("she gets something before it counts: %+v", got)
	}
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/recordings", nil, nil))

	m.stop()
	m.start()
	m.tells()
	m.bothReady()
	m.first.Second = second
	boss = m.boss()
	second, boss.Second = boss.Second, nil
	carla = m.enters("u3", carla.Token.(softkey.Token), newKey())
	check(t, second.Load())
	if _, facts, err := second.Waits(let); err != nil || len(facts) != 4 {
		t.Errorf("he can't see all of it: %+v, %v", facts, err)
	}
	if _, _, err := second.Waits(add); err != nil {
		t.Error("the device in it isn't shown:", err)
	}
	mine := boss.List.Answer(let, true, uint64(time.Now().Unix()))
	s, _, err := boss.Token.Sign(t.Context(), mine, access.Keys(boss.List.People[0]), nil)
	check(t, err)
	step, err := access.StepOf(mine, s)
	check(t, err)
	refused(t, papers.CodeNotAllowed, boss.Call("POST", "/v1/app/access", papers.NewStep{Step: step}, nil)) // his own yes twice

	check(t, second.Answer(t.Context(), let, true))
	check(t, second.Answer(t.Context(), add, true))
	if l := m.lastLog(papers.AlertChanged); l != `proposed by "somebody", confirmed by "second": the device "SRV-ONE" in the group "Servers" is new` {
		t.Error(l)
	}
	if m.c.device(func(d *device) bool { return d.Name == "SRV-ONE" && d.State == accepted }) == nil {
		t.Error("the device isn't accepted")
	}
	carla.List = nil
	check(t, carla.Load())
	check(t, carla.Call("GET", "/v1/app/recordings", nil, nil))
	if n := len(m.c.access.Beside); n != 0 || len(m.c.access.Recordings["u3"]) == 0 {
		t.Error("beside changes that don't wait any more:", n)
	}

	// A no, a change that has lost its ground, and an answer to something that is gone.
	office := func(name string) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{7}, Name: name}} }
	}
	check(t, boss.Change(t.Context(), office("Office"), nil))
	told = m.tells()
	no := number()
	check(t, second.Answer(t.Context(), no, false))
	if l := told.one(t, "A change was refused"); !strings.Contains(l, `What: the change of "somebody": the group "Office" is new|Who: second`) {
		t.Error(l)
	}
	mine = second.List.Answer(no, true, uint64(time.Now().Unix()))
	s, _, err = second.Token.Sign(t.Context(), mine, access.Keys(second.List.People[1]), nil)
	check(t, err)
	step, err = access.StepOf(mine, s)
	check(t, err)
	refused(t, papers.CodeGone, second.Call("POST", "/v1/app/access", papers.NewStep{Step: step}, nil))

	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionWeb}}}
	}, nil))
	check(t, second.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u3")} }, nil))
	if l := m.lastLog(papers.AlertRefused); !strings.Contains(l, "something in it is different now") {
		t.Error(l)
	}
	if n := len(m.c.list.Waiting) + len(m.c.access.Beside); n != 0 {
		t.Error("still waiting:", n)
	}
}

// A critical device opens only when others agree to exactly this connection. One no ends it, and whoever may open it
// alone does so before everybody's eyes.
func TestCritical(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false, text.SessionTerminal, text.SessionDesktop, text.AbilityCopyTo)
	m.lets(dora, false, text.SessionTerminal)
	d := m.find(boss, "SRV-ONE")
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	check(t, boss.Critical(t.Context(), d, 1))
	reads(t, x, terminal.WhyWithdrawn, "critical")
	told := m.tells()

	_, err := carla.Ticket(t.Context(), d, nil)
	if err == nil {
		t.Error("without a line that says why")
	}
	check(t, carla.Load())
	carla.Why = "the disk is full"
	open := make(chan error, 1)
	begin := func() (q papers.AskedConnection) {
		t.Helper()
		go func() {
			var err error
			x, _, err = m.tries(carla, "SRV-ONE")
			open <- err
		}()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			all, err := boss.AllAsks()
			check(t, err)
			if len(all.Connections) == 1 {
				return all.Connections[0]
			}
			if time.Now().After(end) {
				t.Fatal("nobody is asked:", all)
			}
		}
	}
	q := begin()
	if l := told.one(t, "Somebody asks you"); !strings.HasPrefix(l, "Somebody asks you to agree to a connection: carla, SRV-ONE|u0,u5|What: the terminal. Others who have to agree: 1|Who: carla|") || strings.Contains(l, "disk") {
		t.Error(l)
	}
	if v, by, err := boss.Connection(q); err != nil || v.Why == nil || *v.Why != carla.Why || by.Username != "carla" || len(v.Abilities) != 0 {
		t.Errorf("%+v, %v", v, err)
	}
	if all, err := carla.AllAsks(); err != nil || len(all.Connections) != 0 {
		t.Error("she is asked herself:", all, err)
	}
	path := "/v1/app/sessions/" + q.Session.String()
	refused(t, papers.CodeGone, carla.Call("POST", path+"/agree", q.Approval, nil))
	refused(t, papers.CodeNotAllowed, boss.Call("POST", path+"/agree", q.Approval, nil)) // her own yes as his
	other, _, err := boss.Connection(q)
	check(t, err)
	other.Until++
	s, _, err := boss.Token.Sign(t.Context(), other, access.Keys(boss.List.People[0]), nil)
	check(t, err)
	refused(t, papers.CodeNotAllowed, boss.Call("POST", path+"/agree", papers.ByKey(s), nil))
	check(t, boss.Agree(t.Context(), q))
	check(t, <-open)
	says(t, x, "two")
	if l := m.lastLog(sessionApproved); !strings.HasSuffix(l, `, agreed by "somebody"`) {
		t.Error(l)
	}
	m.logs(criticalAgreed)
	// A no that comes a moment later ends it.
	check(t, boss.Second.Call("POST", path+"/refuse", nil, nil))
	reads(t, x, terminal.WhyEnded, "second")
	m.until("it is over", func() bool { return len(m.c.sessions) == 0 })
	m.logs(criticalRefused)
	noPause := func() { // it is as much of a no as one before
		t.Helper()
		_, _, err := m.tries(carla, "SRV-ONE")
		if refused(t, papers.CodeLimit, err); !again(err, afterNo) {
			t.Error("when may she ask again?", err)
		}
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		clear(m.c.noes)
	}
	noPause()

	// Asking anew takes the place of the question before.
	first := begin().Session
	go func() { _, _, err := m.tries(carla, "SRV-ONE"); open <- err }()
	if err := <-open; err == nil {
		t.Error("the first question goes on")
	}
	m.until("one question waits", func() bool { return len(m.c.sessions) == 1 && m.c.sessions[first] == nil })
	all, err := boss.AllAsks()
	if check(t, err); len(all.Connections) != 1 {
		t.Error(all)
	}
	check(t, boss.Second.Call("POST", "/v1/app/sessions/"+all.Connections[0].Session.String()+"/refuse", nil, nil))
	<-open
	noPause()

	// And one that comes while the last yes is on its way opens nothing.
	q = begin()
	m.c.mu.Lock()
	s0 := m.c.sessions[q.Session]
	s0.others.no = "second"
	m.c.mu.Unlock()
	v, _, err := boss.Connection(q)
	check(t, err)
	s, _, err = boss.Token.Sign(t.Context(), v, access.Keys(boss.List.People[0]), nil)
	check(t, err)
	_, err = m.c.grant(q.Session, s0, person{Username: "carla"}, q.Approval, nil, papers.ByKey(s))
	if r, ok := errors.AsType[*refusal](err); !ok || r.code != papers.CodeRefused || s0.granted {
		t.Error("it opens in spite of the no:", err)
	}
	refused(t, papers.CodeRefused, <-open)

	q = begin()
	check(t, boss.Second.Call("POST", "/v1/app/sessions/"+q.Session.String()+"/refuse", nil, nil))
	err = <-open
	if refused(t, papers.CodeRefused, err); err != nil && !strings.Contains(err.Error(), "second") {
		t.Error("she doesn't hear who:", err)
	}
	refused(t, papers.CodeGone, boss.Call("POST", "/v1/app/sessions/"+q.Session.String()+"/agree", q.Approval, nil))
	noPause()
	for m.c.limits.ok("critical u3", 20, time.Hour) {
	}
	_, _, err = m.tries(carla, "SRV-ONE") // each question is a message to all others
	refused(t, papers.CodeLimit, err)
	m.c.mu.Lock()
	m.c.deviceOf(d.ID).can.Desktop = true
	m.c.mu.Unlock()
	refused(t, papers.CodeNotAllowed, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: d.ID, Kind: text.SessionDesktop, Why: "why not"}, nil))

	// dora may do it alone. Two others have given her that, and everybody hears of each time.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		p, _ := boss.List.Person("u4")
		p.Alone = true
		c.People = []text.AccessPerson{p}
	}, nil))
	dora.Why = "an emergency"
	told = m.tells()
	y, _, _ := m.work(dora, "SRV-ONE")
	says(t, y, "three")
	if l := told.one(t, "A critical device was opened without others"); !strings.Contains(l, "|u0,u5|What: the terminal|Who: dora|") || strings.Contains(l, "emergency") {
		t.Error(l)
	}
	m.until("the device has signed it, too", func() bool {
		s, err := m.c.recordings.sessionsOf(d.ID)
		l, _ := text.Read[text.RecordingSessions](s.Text)
		return err == nil && len(l.Sessions) == 3 && l.Sessions[2].Alone != nil && *l.Sessions[2].Alone == "u4"
	})
	if p := m.c.panelDevices().Devices[0]; p.Critical != 1 {
		t.Error("the panel doesn't show the mark:", p)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { // now she would need others
		p, _ := boss.List.Person("u4")
		p.Alone = false
		c.People = []text.AccessPerson{p}
	}, nil))
	reads(t, y, terminal.WhyWithdrawn, "critical")
}

func again(err error, within time.Duration) bool {
	r, ok := errors.AsType[*client.Refused](err)
	in := time.Until(time.Unix(r.Said.Until, 0))
	return ok && in > 0 && in <= within
}

// Somebody who only may watch asks for more, for a limited time. One yes is enough, and the device ends it.
func TestLimited(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	d := m.find(boss, "SRV-ONE")
	ask := papers.AskLimited{Device: d.ID, Kinds: []string{text.SessionTerminal}, Hours: 2, Why: "to look at the logs"}
	refused(t, papers.CodeNoKey, carla.Call("POST", "/v1/app/asks", ask, nil))
	m.lets(carla, false, text.SessionWatch)
	m.lets(dora, false, text.SessionWatch)
	told := m.tells()
	for what, change := range map[string]func(*papers.AskLimited){
		"no time":         func(q *papers.AskLimited) { q.Hours = 0 },
		"eight days":      func(q *papers.AskLimited) { q.Hours = 8 * 24 },
		"no reason":       func(q *papers.AskLimited) { q.Why = "" },
		"nothing":         func(q *papers.AskLimited) { q.Kinds = nil },
		"to watch others": func(q *papers.AskLimited) { q.Kinds = []string{text.SessionWatch} },
	} {
		q := ask
		change(&q)
		if err := carla.Call("POST", "/v1/app/asks", q, nil); err == nil {
			t.Error("asked for", what)
		}
	}
	check(t, carla.Call("POST", "/v1/app/asks", ask, nil))
	check(t, carla.Call("POST", "/v1/app/asks", ask, nil)) // once more takes the place of the first one
	if l := told.one(t, "Somebody asks for access"); !strings.HasPrefix(l, "Somebody asks for access for a limited time: carla, SRV-ONE|u0,u5|What: for 2 hours: terminal|") || strings.Contains(l, "logs") {
		t.Error(l)
	}
	if all, err := dora.AllAsks(); err != nil || len(all.Limited) != 0 {
		t.Error("dora sees", all, err)
	}
	mine, err := carla.AllAsks()
	if err != nil || len(mine.Limited) != 1 {
		t.Fatal(mine, err)
	}
	all, err := boss.AllAsks()
	if err != nil || len(all.Limited) != 1 || all.Limited[0].Why != ask.Why || all.Limited[0].Username != "carla" {
		t.Fatal(all, err)
	}
	path := "/v1/app/asks/" + mine.Limited[0].ID.String() + "/refuse"
	refused(t, papers.CodeGone, dora.Call("POST", path, nil, nil))
	check(t, boss.Give(t.Context(), all.Limited[0]))
	if l := m.lastLog(accessChanged); !strings.HasPrefix(l, `"carla" may on "SRV-ONE" until `) || !strings.HasSuffix(l, "UTC: terminal") {
		t.Error(l)
	}
	if all, err := boss.AllAsks(); err != nil || len(all.Limited) != 0 {
		t.Error("it still waits:", all, err)
	}
	if l := m.c.panelRights().Limited; len(l) != 1 || l[0].Username != "carla" || l[0].Device != "SRV-ONE" || l[0].Rights != "terminal" {
		t.Errorf("the panel shows %+v", l)
	}
	check(t, carla.Load())
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	// The end hangs on the time in the step, so that one has to be right.
	for what, off := range map[string]time.Duration{"in the year 2100": time.Until(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)), "two hours ahead": 2 * time.Hour, "two hours ago": -2 * time.Hour} {
		before := len(m.c.access.Steps)
		if refused(t, papers.CodeClock, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			c.Made = uint64(time.Now().Add(off).Unix())
			l := boss.List.Limited[0]
			l.Until = c.Made + 7*24*3600
			c.Limited = []text.AccessLimited{l}
		}, nil)); len(m.c.access.Steps) != before {
			t.Error("a step is taken that was signed", what)
		}
	}
	limited := func(until func(made uint64) uint64) {
		t.Helper()
		check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			l := boss.List.Limited[0]
			l.Until = until(c.Made)
			c.Limited = []text.AccessLimited{l}
		}, nil))
	}
	limited(func(made uint64) uint64 { return made + 3 })
	check(t, carla.Load())
	y, _, _ := m.work(carla, "SRV-ONE")
	says(t, y, "two")
	reads(t, y, terminal.WhyTime, "limited time") // the device ends it by itself
	m.runs(boss, 1)
	x.Close()
	_, _, err = m.tries(carla, "SRV-ONE")
	refused(t, papers.CodeNotAllowed, err)

	// A no holds for five minutes. She can take back her own question.
	check(t, carla.Call("POST", "/v1/app/asks", ask, nil))
	mine, err = carla.AllAsks()
	check(t, err)
	check(t, carla.Call("POST", "/v1/app/asks/"+mine.Limited[0].ID.String()+"/refuse", nil, nil))
	check(t, carla.Call("POST", "/v1/app/asks", ask, nil))
	mine, err = carla.AllAsks()
	check(t, err)
	check(t, boss.Call("POST", "/v1/app/asks/"+mine.Limited[0].ID.String()+"/refuse", nil, nil))
	if err := carla.Call("POST", "/v1/app/asks", ask, nil); err == nil || !again(err, afterNo) {
		t.Error(err)
	}
}

// Everybody who may confirm hears of it, and so does each full admin in the panel until that one has seen it.
func TestAlerts(t *testing.T) {
	m := startAll(t)
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false)
	var got papers.Alerts
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/alerts", nil, &got))
	check(t, boss.Call("GET", "/v1/app/alerts?after=0", nil, &got))
	if len(got.Alerts) < 2 || got.Alerts[0].Kind != papers.AlertChanged || !strings.Contains(got.Alerts[0].Detail, `"carla" is a new person`) {
		t.Fatalf("%+v", got)
	}
	newest := got.Alerts[0].ID
	panel := func(id string) (list []papers.Alert) {
		t.Helper()
		check(t, client.Call(http.DefaultClient, "GET", m.web(m.who(id))+"/alerts", nil, &list))
		return list
	}
	if n := len(panel("u0")); n != len(got.Alerts) {
		t.Error("the panel shows", n, "of", len(got.Alerts))
	}
	check(t, client.Call(http.DefaultClient, "POST", m.web(m.who("u0"))+"/alerts/seen", newest, nil))
	if a, b := len(panel("u0")), len(panel("u1")); a != 0 || b != len(got.Alerts) {
		t.Error("seen by one is seen by all:", a, b)
	}

	// A device says that something wasn't recorded: once, however often it says it.
	k, err := sign.NewKey()
	check(t, err)
	keys, err := k.Public()
	check(t, err)
	d := &device{ID: papers.NewID(), State: accepted, Name: "SRV-ONE"}
	d.Keys, err = text.Bytes(text.KeyAgent{MainKey: m.c.keys.MainKey, Keys: keys, HPKE: text.HPKEKey{1}, WireGuard: text.WireGuardKey{1}})
	check(t, err)
	check(t, d.read())
	m.c.setup.Agents = append(m.c.setup.Agents, d)
	m.c.recordings.all[text.ID{1}] = &stored{about: about{Recording: papers.Recording{Session: text.ID{1}, Agent: papers.NewID(), Username: "carla", Device: "SRV-TWO"}}} // of another device
	told := m.tells()
	for range 2 {
		s, err := k.Sign(text.RecordingSessions{MainKey: m.c.keys.MainKey, Agent: d.ID, Version: "0.1.0", Made: 1, Access: 1, Step: text.Hash{1}, Sessions: []text.RecordedSession{{Session: text.ID{1}, Began: 1, Failed: true}, {Session: text.ID{2}, Began: 1}}})
		check(t, err)
		b, err := json.Marshal(s)
		check(t, err)
		if code := m.says(d, "POST", "/v1/agent/sessions", b); code != http.StatusNoContent {
			t.Error(code)
		}
	}
	if l := told.one(t, "Something of a connection wasn't recorded"); !strings.Contains(l, "|Device: SRV-ONE|") || strings.Contains(l, "carla") {
		t.Error(l)
	}
	time.Sleep(100 * time.Millisecond)
	check(t, boss.Call("GET", "/v1/app/alerts?after="+strconv.FormatInt(newest, 10), nil, &got))
	if len(got.Alerts) != 1 || got.Alerts[0].Kind != papers.AlertRecording || len(got.Sessions) != 1 {
		t.Errorf("%+v", got)
	}
}

// Whoever loses the right to recordings knows only the old key. The others open everything, also with the recovery file.
func TestNewRecordingsKey(t *testing.T) {
	m := startAll(t)
	stop := m.agent("SRV-ONE", faketarget.NewKey())
	boss, dora := m.boss(), m.newcomer("u4")
	m.lets(dora, true)
	d := m.find(boss, "SRV-ONE")
	keys, err := boss.KeysOf(d)
	check(t, err)
	record := func() text.ID {
		t.Helper()
		x, _, _ := m.work(boss, "SRV-ONE")
		says(t, x, "hello")
		id := m.runs(boss, 1)[0].Session
		check(t, x.Input([]byte("exit\n")))
		reads(t, x, terminal.WhyExit, "")
		m.complete(boss, id)
		return id
	}
	first := record()
	before := m.c.list.Settings.Recordings
	out := func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u4")} }

	// Without what belongs to it, it isn't taken.
	c := boss.List.Change(uint64(time.Now().Unix()))
	out(&c)
	_, err = appside.NewRecordingsKey(*boss.List, &c)
	check(t, err)
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(x *text.ApprovalAccess) { x.Gone, x.Settings = c.Gone, c.Settings }, func(n *papers.NewStep) error {
		n.Recordings = map[string]papers.Bytes{"u0": {1}}
		return nil
	}))
	check(t, boss.ChangeRecordings(t.Context(), out))
	if m.c.list.Settings.Recordings == before || m.c.list.OldKey {
		t.Error("still the old key")
	}
	time.Sleep(500 * time.Millisecond) // the device loads it
	second := record()
	for _, id := range []text.ID{first, second} {
		if r, err := boss.Play(t.Context(), keys, id, "a test", func(recording.Event) error { return nil }); err != nil || !r.Complete {
			t.Error(r, err)
		}
	}
	stop()
	var got papers.Access
	check(t, boss.Call("GET", "/v1/app/access", nil, &got))
	opens, err := appside.AllRecovery(*boss.List, m.mainKey, got)
	check(t, err)
	if len(opens) != 2 {
		t.Error("the recovery file opens", len(opens), "keys")
	}
	got = papers.Access{}
	check(t, boss.Second.Call("GET", "/v1/app/access", nil, &got))
	for _, o := range got.Older {
		if o.Box != nil || o.Mine != nil || o.Recovery == nil {
			t.Error("whoever sees no recordings gets more than what is for the recovery file")
		}
	}
	if len(got.Older) != 1 || len(got.Recovery) == 0 {
		t.Error("nothing is there for the recovery file:", len(got.Older), len(got.Recovery))
	}
	// Whoever has the file and its code needn't be somebody who may confirm.
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionWatch)
	got = papers.Access{}
	check(t, carla.Call("GET", "/v1/app/access", nil, &got))
	if len(got.Recovery) == 0 || len(got.Older) != 1 || got.Older[0].Recovery == nil || got.Older[0].Box != nil {
		t.Errorf("with the recovery file she would open nothing: %+v", got.Older)
	}
}

// One person who sees recordings makes a new key for them, and locks rubbish beside it for everybody. Nobody can see that. What was
// recorded before still opens, for a colleague and with the recovery file, and she can take him out at once.
func TestRubbishBesideANewKey(t *testing.T) {
	m := startAll(t)
	stop := m.agent("SRV-ONE", faketarget.NewKey())
	boss, dora := m.boss(), m.newcomer("u4")
	m.lets(dora, true)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		p, _ := boss.List.Person("u4")
		p.Manages = true
		c.People = []text.AccessPerson{p}
	}, nil))
	keys, err := boss.KeysOf(m.find(boss, "SRV-ONE"))
	check(t, err)
	x, _, _ := m.work(boss, "SRV-ONE")
	says(t, x, "what boss has done")
	id := m.runs(boss, 1)[0].Session
	check(t, x.Input([]byte("exit\n")))
	reads(t, x, terminal.WhyExit, "")
	m.complete(boss, id)
	stop()
	plays := func(when string) {
		t.Helper()
		if r, err := dora.Play(t.Context(), keys, id, "a test", func(recording.Event) error { return nil }); err != nil || !r.Complete {
			t.Errorf("dora can't open it %s: %v, %v", when, r, err)
		}
	}
	plays("before")
	boss.Second = nil
	first, rubbish := m.c.list.Settings.Recordings, papers.Bytes("rubbish")
	change := func(older ...papers.OlderKey) error {
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			_, err := appside.NewRecordingsKey(*boss.List, c)
			check(t, err)
		}, func(n *papers.NewStep) error {
			n.Older, n.Recovery, n.Recordings = older, rubbish, map[string]papers.Bytes{"u0": rubbish, "u4": rubbish}
			return nil
		})
	}
	refused(t, papers.CodeInvalid, change(papers.OlderKey{Key: rubbish, Box: rubbish}))
	refused(t, papers.CodeInvalid, change(papers.OlderKey{Key: first[:], Box: rubbish}, papers.OlderKey{Key: first[:], Box: rubbish}))
	check(t, change(papers.OlderKey{Key: first[:], Box: rubbish, Mine: rubbish, Recovery: rubbish}))
	plays("after it")
	var got papers.Access
	check(t, boss.Call("GET", "/v1/app/access", nil, &got))
	if opens, err := appside.AllRecovery(*m.c.list, m.mainKey, got); err != nil || len(opens) != 1 || opens[0].Viewers.Key != first {
		t.Error("the recovery file opens", len(opens), err)
	}
	check(t, dora.ChangeRecordings(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u0")} }))
	plays("after boss is out")

	// It stays like that after a new start.
	r, _, err := readRights(m.host().State, m.c.working())
	if check(t, err); len(r.Older) != 4 || len(r.Older[0].People) != 2 || !slices.Equal(r.Older[3].Key, first[:]) { // the last one is locked for dora's new one
		t.Errorf("%d older keys", len(r.Older))
	}
}
