//go:build linux && lab

package remote

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// ruled puts one rule on a device into the place of all others.
func (m *machine) ruled(d papers.Device, who string, yes []string, kinds ...string) {
	m.t.Helper()
	boss := m.boss()
	at, err := boss.Place(d)
	check(m.t, err)
	check(m.t, boss.Change(m.t.Context(), func(c *text.ApprovalAccess) {
		boss.List.DropRules(c, func(access.Rule) bool { return true })
		check(m.t, boss.List.SetRule(c, access.Rule{Who: who, Device: at.Keys, AccessRule: text.AccessRule{Kinds: kinds, Ask: yes != nil, Yes: yes}}))
	}, nil))
}

// question is the only one that waits for the yes of this person.
func (m *machine) question(a *client.App) (q papers.AskedConnection) {
	m.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		all, err := a.AllAsks()
		check(m.t, err)
		if len(all.Connections) == 1 {
			return all.Connections[0]
		}
		if time.Now().After(end) {
			m.t.Fatal("nobody is asked:", all)
		}
	}
}

func (m *machine) use(id string) bool {
	m.t.Helper()
	var s papers.Status
	check(m.t, client.Call(http.DefaultClient, "GET", m.web(m.who(id))+"/status", nil, &s))
	return strings.Contains(strings.Join(s.Permissions, " "), papers.PermissionUse)
}

// Carla works on one machine alone, and each of her connections needs dora's yes. Dora has no right anywhere: she sees nothing but the question.
func TestRules(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	m.agent("SRV-TWO", faketarget.NewKey())
	names["u6"] = "emil"
	defer delete(names, "u6")
	boss, carla, dora, emil := m.boss(), m.newcomer("u3"), m.newcomer("u4"), m.newcomer("u6")
	for _, a := range []*client.App{carla, dora, emil} {
		m.lets(a, false)
	}
	one, two := m.find(boss, "SRV-ONE"), m.find(boss, "SRV-TWO")
	if m.use("u3") || m.use("u4") {
		t.Fatal("they have something already")
	}
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal, text.AbilityCopyTo)
	if l := m.lastLog(accessChanged); !strings.HasSuffix(l, `"carla" may on "SRV-ONE": terminal, files to the device, each connection needs the yes of "dora"`) {
		t.Error(l)
	}
	if !m.use("u3") || !m.use("u4") || m.use("u6") {
		t.Error("who has the page now")
	}
	if p := m.c.panelRights(); len(p.Groups) != 1 || len(p.Rules) != 1 || p.Rules[0].Who != "carla" || p.Rules[0].Device != "SRV-ONE" || len(p.Rules[0].Ask) != 1 || p.Rules[0].Ask[0] != "dora" {
		t.Errorf("%+v", p)
	}
	check(t, carla.Load())
	check(t, dora.Load())
	if l, err := carla.Devices(); err != nil || len(l) != 1 || l[0].Name != "SRV-ONE" || !l[0].Rules {
		t.Errorf("carla sees %+v, %v", l, err)
	}
	refused(t, papers.CodeNotFound, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: two.ID, Kind: text.SessionTerminal, Why: "why not"}, nil))
	refused(t, papers.CodeOldList, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal}, nil))
	refused(t, papers.CodeInvalid, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal, Why: strings.Repeat("y", 81)}, nil))

	told := m.tells()
	carla.Why = "the disk is full"
	var x *terminal.Session
	open := make(chan error, 1)
	begin := func() papers.AskedConnection {
		t.Helper()
		go func() {
			var err error
			x, _, err = m.tries(carla, "SRV-ONE")
			open <- err
		}()
		return m.question(dora)
	}
	q := begin()
	if l := told.one(t, "Somebody asks you"); !strings.HasPrefix(l, "Somebody asks you to agree to a connection: carla, SRV-ONE|u4|") || strings.Contains(l, "disk") {
		t.Error(l)
	}
	if hears := m.hears("u4", dora); !strings.Contains(hears, "SRV-ONE") || strings.Contains(hears, "SRV-TWO") || strings.Contains(hears, one.Computer) {
		t.Error("dora hears more than the question, or nothing")
	}
	for who, a := range map[string]*client.App{"emil": emil, "an admin whom the rule doesn't name": boss, "carla": carla} {
		if all, err := a.AllAsks(); err == nil && len(all.Connections) != 0 {
			t.Errorf("%s sees the question", who)
		}
	}
	path := "/v1/app/sessions/" + q.Session.String()
	refused(t, papers.CodeGone, boss.Call("POST", path+"/agree", q.Approval, nil))
	refused(t, papers.CodeGone, boss.Call("POST", path+"/refuse", nil, nil))
	refused(t, papers.CodeNotAllowed, dora.Call("POST", path+"/agree", q.Approval, nil)) // carla's own yes as hers
	check(t, dora.Agree(t.Context(), q))
	check(t, <-open)
	says(t, x, "one")
	if l := m.lastLog(sessionApproved); !strings.HasSuffix(l, `, agreed by "dora"`) {
		t.Error(l)
	}

	// From now on the admin says yes. What dora has agreed to ends, and a question that waits is hers no longer.
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u0")}, text.SessionTerminal, text.AbilityCopyTo)
	reads(t, x, terminal.WhyWithdrawn, "agree")
	if m.use("u4") {
		t.Error("dora still has the page")
	}
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal)
	q = begin()
	check(t, dora.Call("POST", "/v1/app/sessions/"+q.Session.String()+"/refuse", nil, nil))
	refused(t, papers.CodeRefused, <-open)
	m.c.mu.Lock()
	clear(m.c.noes)
	m.c.mu.Unlock()
	begin()
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u0")}, text.SessionTerminal)
	if all, err := dora.AllAsks(); err == nil && len(all.Connections) != 0 {
		t.Error("dora is still asked")
	}
	check(t, boss.Agree(t.Context(), m.question(boss)))
	check(t, <-open)
	says(t, x, "two")

	// Without approval nobody is asked. Then the group gives it, and the rule asks for nothing.
	m.ruled(one, access.PersonName("u3"), nil, text.SessionTerminal)
	says(t, x, "still here")
	x.Close()
	check(t, carla.Load())
	y, _, _ := m.work(carla, "SRV-ONE")
	says(t, y, "three")
	y.Close()
}

// Whoever has two accounts can't say yes to himself from the same computer. In another Windows account it has another installation of the app, but the
// same name. With a critical device that goes for the yes of the rule, too.
func TestRuleSameComputer(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false)
	m.lets(dora, false)
	one := m.find(boss, "SRV-ONE")
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal)
	carla.Why = "the disk is full"
	sit := func(where map[string]string) { m.people.change(func() { m.people.sits = where }) }
	open := make(chan error, 1)
	begin := func() papers.AskedConnection {
		t.Helper()
		check(t, carla.Load())
		check(t, dora.Load())
		go func() {
			x, _, err := m.tries(carla, "SRV-ONE")
			if err == nil {
				x.Close()
			}
			open <- err
		}()
		return m.question(dora)
	}
	notHere := func(q papers.AskedConnection) {
		t.Helper()
		sit(map[string]string{"u4": "pc-Carla", "u0": "PC-CARLA"})
		refused(t, papers.CodeSamePC, dora.Agree(t.Context(), q))
		refused(t, papers.CodeSamePC, dora.Call("POST", "/v1/app/sessions/"+q.Session.String()+"/agree/phone", nil, nil))
	}
	q := begin()
	notHere(q)
	sit(nil)
	check(t, dora.Agree(t.Context(), q))
	check(t, <-open)

	check(t, boss.Critical(t.Context(), one, 1))
	q = begin()
	notHere(q)
	check(t, boss.Agree(t.Context(), q)) // his yes is for the mark, and no rule names him
	sit(nil)
	check(t, dora.Agree(t.Context(), q))
	check(t, <-open)
}

// Nobody is left: blocked, or gone. The connection is refused, and those who confirm changes hear of it once.
func TestRuleNobodyLeft(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false)
	m.lets(dora, false)
	one := m.find(boss, "SRV-ONE")
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal)
	check(t, carla.Load())
	carla.Why = "the disk is full"
	m.people.change(func() { m.people.gone = "u4" })
	told := m.tells()
	_, err := carla.Ticket(t.Context(), one, nil)
	refused(t, papers.CodeNobody, err)
	if l := told.one(t, "Nobody is left"); !strings.Contains(l, "|u0,u5|What: the terminal of ") || !strings.Contains(l, "|Device: SRV-ONE") {
		t.Error(l)
	}
	m.people.change(func() { m.people.gone = "" })
	// A role says yes, and dora is no longer in it by today's tables, although the signed list still names her.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"u4"}}}
	}, nil))
	m.ruled(one, access.PersonName("u3"), []string{access.RoleName("r1")}, text.SessionTerminal)
	check(t, carla.Load())
	_, err = carla.Ticket(t.Context(), one, nil)
	refused(t, papers.CodeNobody, err)
	m.people.change(func() { m.people.roles = map[string][]string{"u4": {"r1"}} })
	if _, err = carla.Asks(one, nil); err != nil {
		t.Error("with dora in the role:", err)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u4")} }, nil))
	check(t, carla.Load())
	_, err = carla.Ticket(t.Context(), one, nil)
	refused(t, papers.CodeNobody, err)
	told.mu.Lock()
	defer told.mu.Unlock()
	for _, l := range told.list {
		if strings.HasPrefix(l, "Nobody is left") {
			t.Error("a second alert for the same")
		}
	}
}

// Carla's role has the right for the group, and a rule asks for dora's yes. Once the panel has taken her out of the role, nothing opens until
// somebody has confirmed that, and she reads why.
func TestRuleRoleGone(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false)
	m.lets(dora, false)
	one := m.find(boss, "SRV-ONE")
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"u3"}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal}}}
	}, nil))
	check(t, carla.Load())
	m.people.change(func() { m.people.roles = map[string][]string{"u3": {"r1"}} })
	ask := papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal}
	check(t, carla.Call("POST", "/v1/app/sessions", ask, nil))
	m.people.change(func() { m.people.roles = nil })
	refused(t, papers.CodeRoles, carla.Call("POST", "/v1/app/sessions", ask, nil))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians"}} }, nil))
	ask.Why = "the disk is full"
	check(t, carla.Call("POST", "/v1/app/sessions", ask, nil))
}

// Each rule is decided for itself, by today's tables. Dora says yes to the terminal through a role, and emil to the files.
func TestTwoRulesTwoPeople(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	names["u6"] = "emil"
	defer delete(names, "u6")
	boss, carla, dora, emil := m.boss(), m.newcomer("u3"), m.newcomer("u4"), m.newcomer("u6")
	for _, a := range []*client.App{carla, dora, emil} {
		m.lets(a, false)
	}
	one := m.find(boss, "SRV-ONE")
	at, err := boss.Place(one)
	check(t, err)
	inRole := func(is bool) {
		m.people.change(func() {
			if m.people.roles = nil; is {
				m.people.roles = map[string][]string{"u4": {"r1"}}
			}
		})
	}
	inRole(true)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"u4"}}}
		for kind, yes := range map[string]string{text.SessionTerminal: access.RoleName("r1"), text.AbilityCopyTo: access.PersonName("u6")} {
			check(t, boss.List.SetRule(c, access.Rule{Who: access.PersonName("u3"), Device: at.Keys, AccessRule: text.AccessRule{Kinds: []string{kind}, Ask: true, Yes: []string{yes}}}))
		}
	}, nil))
	check(t, carla.Load())
	carla.Why, carla.Files = "a new version", true
	m.people.change(func() { m.people.gone = "u6" }) // dora is left, but not for the files
	_, err = carla.Ticket(t.Context(), one, nil)
	refused(t, papers.CodeNobody, err)
	m.people.change(func() { m.people.gone = "" })
	check(t, dora.Load())
	check(t, emil.Load())

	open := make(chan error, 1)
	go func() { _, err := carla.Ticket(t.Context(), one, nil); open <- err }()
	check(t, dora.Agree(t.Context(), m.question(dora)))
	inRole(false) // after her yes
	check(t, emil.Agree(t.Context(), m.question(emil)))
	select {
	case err := <-open:
		t.Fatal("the yes of somebody who has left the role counts:", err)
	case <-time.After(time.Second):
	}
	inRole(true)
	check(t, dora.Agree(t.Context(), m.question(dora))) // she is asked again
	check(t, <-open)

	// What is open ends, too, at the next question of the device.
	still := func() error {
		now, err := m.c.lookUp([]string{"u4", "u6"})
		check(t, err)
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		for _, s := range m.c.sessions {
			s.agreers = now
			return s.still(m.c, s.person)
		}
		return errGone
	}
	if err := still(); err != nil {
		t.Error(err)
	}
	inRole(false)
	if err := still(); err != errAgreed {
		t.Error("it goes on without her yes:", err)
	}
}

// The agent from before 0.8.1 doesn't know rules. Everything else goes on there, and a rule says what it waits for.
func TestRuleWithAnOldAgent(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false, text.SessionTerminal)
	m.lets(dora, false)
	one := m.find(boss, "SRV-ONE")
	m.ruled(one, access.PersonName("u4"), nil, text.SessionTerminal)
	m.c.mu.Lock()
	m.c.deviceOf(one.ID).Rules = false
	m.c.mu.Unlock()
	check(t, dora.Load())
	_, err := dora.Ticket(t.Context(), one, nil)
	refused(t, papers.CodeOldAgent, err)
	if l, err := dora.Devices(); err != nil || l[0].Rules {
		t.Error("the app doesn't hear of it:", err)
	}
	check(t, carla.Load())
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "hello")
	x.Close()
}

// Whoever has no security key asks and agrees with a code, or on the phone. No code, no question.
func TestRuleWithCodesAndPhones(t *testing.T) {
	m := startCodes(t, true)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss := m.boss()
	for _, id := range []string{"u3", "u4"} {
		check(t, boss.Call("POST", "/v1/app/people/"+id+"/invite", nil, nil))
	}
	carla, dora := m.coder("u3"), m.coder("u4")
	for _, a := range []*client.App{carla, dora} {
		r, err := a.Register(t.Context())
		check(t, err)
		check(t, boss.LetIn(t.Context(), codeOf(r), false, nil))
		check(t, boss.Answer(t.Context(), boss.List.Number, true))
	}
	one := m.find(boss, "SRV-ONE")
	m.ruled(one, access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionTerminal)
	check(t, carla.Load())
	check(t, dora.Load())
	carla.Why = "the disk is full"
	refused(t, papers.CodeWrong, with1(carla, "phone of u4 1", func() error { _, err := carla.Ticket(t.Context(), one, nil); return err }))
	if all, err := dora.AllAsks(); err != nil || len(all.Connections) != 0 {
		t.Error("dora is asked although carla's code was wrong:", err)
	}
	open := make(chan error, 1)
	begin := func() papers.AskedConnection {
		t.Helper()
		go func() { _, err := carla.Ticket(t.Context(), one, nil); open <- err }()
		return m.question(dora)
	}
	q := begin()
	refused(t, papers.CodeWrong, with1(dora, "phone of u3 1", func() error { return dora.Agree(t.Context(), q) }))
	check(t, dora.Agree(t.Context(), q))
	check(t, <-open)
	if l := m.lastLog(criticalAgreed); !strings.Contains(l, "with the code from the phone") {
		t.Error(l)
	}
	m.endsAll()

	// Dora's phone in the ProIdentity app shows who connects, to what, and why. A no there is one to carla.
	pi := m.proIdentity()
	m.panelPhones()
	phone, code := phoneOf(pi, "dora"), ""
	_, err := rings(t, pi, phone, "approved", func() (err error) { code, err = dora.AddPhone(t.Context()); return err })
	check(t, err)
	check(t, boss.LetPhoneIn(t.Context(), code, nil))
	check(t, boss.Answer(t.Context(), boss.List.Number, true))
	check(t, dora.Load())
	check(t, carla.Load())
	dora.ByPhone = true
	q = begin()
	shown, err := rings(t, pi, phone, "approved", func() error { return dora.Agree(t.Context(), q) })
	check(t, err)
	if !strings.HasPrefix(shown, "Let somebody else connect|Requested by: carla|From computer: PC-CARLA|Code: "+carla.Code()+"|Device: SRV-ONE|Session: Terminal|") || !strings.HasSuffix(shown, "|Reason: the disk is full") {
		t.Error(shown)
	}
	check(t, <-open)
	if l := m.lastLog(criticalAgreed); !strings.HasSuffix(l, "with the phone "+code) {
		t.Error(l)
	}
	m.endsAll()
	q = begin()
	_, err = rings(t, pi, phone, "denied", func() error { return dora.Agree(t.Context(), q) })
	refused(t, papers.CodeDenied, err)
	refused(t, papers.CodeRefused, <-open)
}

// A switch without our program: the device in between judges. Carla sees the switch, and of the one in between only what her app needs to get there.
func TestRuleThrough(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false)
	m.lets(dora, false)
	id, _, err := boss.Reach(t.Context(), m.find(boss, "SRV-ONE"), aSwitch(boss.List.Groups[0].ID), true)
	check(t, err)
	m.ruled(m.find(boss, "SWITCH-3"), access.PersonName("u3"), []string{access.PersonName("u4")}, text.SessionWeb)
	check(t, carla.Load())
	check(t, dora.Load())
	list, err := carla.Devices()
	if check(t, err); len(list) != 2 || list[0].Name != "SRV-ONE" || list[0].Rules || list[1].ID != id || !list[1].Rules {
		t.Errorf("carla sees %+v", list)
	}
	refused(t, papers.CodeNotFound, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: list[0].ID, Kind: text.SessionTerminal, Why: "why not"}, nil))
	refused(t, papers.CodeNotAllowed, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: id, Kind: text.SessionTerminal, Why: "why not"}, nil))
	carla.Why = "the network is slow"
	var x *reachSession
	open := make(chan error, 1)
	go func() { var err error; x, err = m.page(carla, "SWITCH-3"); open <- err }()
	q := m.question(dora)
	if hears := m.hears("u4", dora); !strings.Contains(hears, "SWITCH-3") || strings.Contains(hears, switchAddress) {
		t.Error("dora hears where it is, or nothing")
	}
	check(t, dora.Agree(t.Context(), q))
	check(t, <-open)
	if l := m.runs(boss, 1)[0]; l.Device != "SWITCH-3" || l.Through != "SRV-ONE" {
		t.Errorf("%+v", l)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { boss.List.DropRules(c, func(access.Rule) bool { return true }) }, nil))
	select {
	case <-x.ended:
	case <-time.After(10 * time.Second):
		t.Error("it goes on without the rule")
	}
	m.until("nothing is open", func() bool { return len(m.c.sessions) == 0 })
}
