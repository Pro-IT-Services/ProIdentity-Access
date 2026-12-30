//go:build linux && lab

package remote

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/internal/remote/phones/standin"
	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/approval"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// proIdentity is the stand-in, and the key for it stands in the panel.
func (m *machine) proIdentity() *standin.Service {
	m.t.Helper()
	phoneEvery = 20 * time.Millisecond
	s := standin.New(m.t)
	b, err := json.Marshal(standin.File{URL: s.URL, Roots: s.Roots})
	check(m.t, err)
	check(m.t, os.WriteFile(filepath.Join(m.host().State, "proidentity-standin"), b, 0o600))
	m.people.change(func() { m.people.key = s.Key })
	return s
}

// phoneOf is a phone of somebody with an account here.
func phoneOf(s *standin.Service, username string) *standin.Phone {
	s.Person("user-"+username, username+"@example.com")
	return s.Phone("user-" + username)
}

// rings does something that makes a phone ring, and somebody answers there. shown is what the phone shows.
func rings(t *testing.T, s *standin.Service, p *standin.Phone, say string, do func() error) (shown string, err error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- do() }()
	for {
		select {
		case err := <-done:
			if shown == "" && err == nil {
				t.Error("it didn't ring")
			}
			return shown, err
		case <-time.After(20 * time.Millisecond):
		}
		if id, title, fields := s.Open(p.User); id != "" {
			shown = title
			for _, f := range fields {
				shown += "|" + f.Label + ": " + f.Value
			}
			s.Answer(id, p, say)
		}
	}
}

func (m *machine) panelPhones() string {
	m.t.Helper()
	var out papers.PanelPhones
	check(m.t, client.Call(http.DefaultClient, "GET", m.web(anna)+"/phones", nil, &out))
	return out.State
}

// Carla has no security key. She adds her phone, a colleague compares its code and lets it in, and it opens a
// terminal on a real device. When it is taken away, the terminal ends.
func TestPhones(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla := m.boss(), m.newcomer("u3")
	carla.ByPhone = true

	if s := m.panelPhones(); s != papers.PhonesNoKey {
		t.Error(s)
	}
	refused(t, papers.CodeOff, carla.Call("POST", "/v1/app/phones", nil, nil))
	pi := m.proIdentity()
	phone := phoneOf(pi, "carla")
	pi.Rights = pi.Rights[:1]
	if s := m.panelPhones(); s != papers.PhonesRights {
		t.Error(s)
	}
	m.people.change(func() { m.people.key = "pi_live_another" }) // a new key is tried at once
	if s := m.panelPhones(); s != papers.PhonesRefused {
		t.Error(s)
	}
	pi.Rights = []string{"push_login", "signed_approvals", "approval_keys"}
	m.people.change(func() { m.people.key = pi.Key })
	var a papers.Access
	check(t, carla.Call("GET", "/v1/app/access", nil, &a))
	if s := m.panelPhones(); a.AddPhone || s != papers.PhonesReady {
		t.Error(a.AddPhone, s)
	}
	check(t, carla.Call("GET", "/v1/app/access", nil, &a))
	if !a.AddPhone {
		t.Error("nobody can add a phone")
	}

	code := ""
	shown, err := rings(t, pi, phone, "approved", func() (err error) { code, err = carla.AddPhone(t.Context()); return err })
	check(t, err)
	if code != phone.Code() || shown != "Register phone|Username: carla|Server: Test server" {
		t.Error(code, shown)
	}
	if l := m.logs(phoneWaiting); l != "carla|PC-CARLA||phone "+code {
		t.Error(l)
	}
	// So far it gives her nothing, and she can't let it in herself.
	one := m.find(boss, "SRV-ONE")
	refused(t, papers.CodeNotFound, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal}, nil))
	if err := carla.LetPhoneIn(t.Context(), code, nil); err == nil {
		t.Error("carla lets herself in")
	}
	if w, err := boss.WaitingPhones(); err != nil || w[code].Username != "carla" || w[code].Computer != "PC-CARLA" || w[code].Reset {
		t.Error(w, err)
	}
	if w, err := m.human("u1").WaitingPhones(); err != nil || len(w) != 0 {
		t.Error("anna sees", w, err)
	}
	terminals := func(c *text.ApprovalAccess, p text.AccessPerson) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName(p.ID), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}}}
	}
	never := pi.Phone("user-carla") // ProIdentity lists it, but nobody has added it here
	never.Via = "admin_reset"
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		*c = boss.List.AddPhone(text.AccessPerson{ID: "u3", Username: "carla"}, never.Listed(), c.Made)
	}, nil))
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { // the right phone, and another person
		*c = boss.List.AddPhone(text.AccessPerson{ID: "u4", Username: "dora"}, phone.Listed(), c.Made)
	}, nil))
	check(t, boss.LetPhoneIn(t.Context(), code, terminals))
	if l := m.lastLog(accessChanged); !strings.Contains(l, `"carla" has a new phone`) || !strings.Contains(l, "phones count") || strings.Contains(l, code) {
		t.Error(l)
	}
	if w, err := boss.WaitingPhones(); err != nil || len(w) != 0 {
		t.Error("it still waits:", w, err)
	}

	var x *terminal.Session
	shown, err = rings(t, pi, phone, "approved", func() error { x, _, _ = m.work(carla, "SRV-ONE"); return nil })
	check(t, err)
	says(t, x, "hello")
	if !strings.HasPrefix(shown, "Remote connection|Requested by: carla|From computer: PC-CARLA|Code: "+carla.Code()+"|Device: SRV-ONE|Session: Terminal|Files: to the device|Until: ") {
		t.Error(shown)
	}
	if l := m.lastLog(sessionApproved); l != "the terminal with copying files to the device, approved with the phone "+code {
		t.Error(l)
	}

	// A new start forgets neither what counts nor what waits. A second phone is asked by itself, and the first one isn't.
	shown, err = rings(t, pi, never, "approved", func() (err error) { code, err = carla.AddPhone(t.Context()); return err })
	if err != nil || code != never.Code() || !strings.HasPrefix(shown, "Register phone") {
		t.Error(shown, code, err)
	}
	if w, err := boss.WaitingPhones(); err != nil || !w[code].Reset {
		t.Error("nobody is told that this one came after a reset:", w, err)
	}
	if l := m.logs(papers.AlertReset); !strings.HasPrefix(l, "carla|PC-CARLA||") || strings.Contains(l, code) {
		t.Error("everybody who manages access should hear of it:", l)
	}
	if ids := pi.Asked[len(pi.Asked)-1]["signed_approval"].(map[string]any)["key_ids"].([]any); len(ids) != 1 {
		t.Error("asked:", ids)
	}
	if r, _, err := readRights(m.host().State, m.c.working()); err != nil || len(r.Phones) != 1 {
		t.Error(r.Phones, err)
	}

	check(t, boss.RemovePhone(t.Context(), phone.Code()))
	reads(t, x, terminal.WhyWithdrawn, "")
	_, err = carla.Asks(one, nil)
	refused(t, papers.CodeNoKey, err)
}

// Nobody is worn down: one request at a time, a few in ten minutes, none after two denials. A denied
// connection is over, and an answer counts only while the app still asks.
func TestPhoneRings(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	pi, boss := m.proIdentity(), m.boss()
	phone := m.owns(pi, boss)
	d := m.find(boss, "SRV-ONE")
	ask := func() string {
		t.Helper()
		v, err := boss.Asks(d, nil)
		check(t, err)
		return "/v1/app/sessions/" + v.Session.String()
	}
	wait := func(path string) error { // for the answer
		for range 200 {
			var g papers.Granted
			if err := boss.Call("GET", path+"/approval", nil, &g); err != nil || len(g.Ticket.Text) > 0 {
				return err
			}
			time.Sleep(20 * time.Millisecond)
		}
		return errors.New("no answer")
	}
	answers := func(say string) {
		t.Helper()
		id, _, _ := pi.Open(phone.User)
		if id == "" {
			t.Fatal("nothing is open")
		}
		pi.Answer(id, phone, say)
	}
	until := func(code string, err error, most time.Duration) {
		t.Helper()
		refused(t, code, err)
		if r, ok := errors.AsType[*client.Refused](err); ok {
			if in := time.Until(time.Unix(r.Said.Until, 0)); in <= 0 || in > most {
				t.Errorf("%s: until %v", code, in)
			}
		}
	}
	fresh := func() { // ten minutes later
		m.c.limits.mu.Lock()
		m.c.limits.known = nil
		m.c.limits.mu.Unlock()
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		b := m.c.bells["u0"]
		b.rung, b.noes, b.quiet = nil, 0, time.Time{}
	}
	fresh()

	// One at a time, whatever it is for. Another session of the same app doesn't get the answer.
	first := ask()
	check(t, boss.Call("POST", first+"/phone", nil, nil))
	until(papers.CodePhoneBusy, boss.Call("POST", first+"/phone", nil, nil), phoneTime)
	until(papers.CodePhoneBusy, boss.Call("POST", "/v1/app/phones", nil, nil), phoneTime)
	refused(t, papers.CodeNotFound, boss.Call("GET", "/v1/app/phones", nil, nil))
	refused(t, papers.CodeNotFound, m.human("u1").Call("GET", first+"/approval", nil, nil))

	// No is no: this connection is over, also for the security key. After the second one nothing rings.
	answers("denied")
	refused(t, papers.CodeDenied, wait(first))
	refused(t, papers.CodeNotFound, boss.Call("POST", first+"/approval", papers.Approval{}, nil))
	if l := m.logs(phoneDenied); l != "somebody|PC-SOMEBODY|SRV-ONE|the terminal" {
		t.Error(l)
	}
	second := ask()
	check(t, boss.Call("POST", second+"/phone", nil, nil))
	answers("denied")
	refused(t, papers.CodeDenied, wait(second))
	until(papers.CodePhonePause, boss.Call("POST", ask()+"/phone", nil, nil), quietFor)
	until(papers.CodePhonePause, boss.Call("POST", "/v1/app/phones", nil, nil), quietFor)
	if l := m.logs(papers.AlertPhone); !strings.HasPrefix(l, "somebody|PC-SOMEBODY|SRV-ONE|requests to this phone were denied") {
		t.Error(l)
	}

	fresh()
	for range mostRings + 1 { // whoever approves is at work
		path := ask()
		check(t, boss.Call("POST", path+"/phone", nil, nil))
		answers("approved")
		check(t, wait(path))
		m.endsAll()
	}
	fresh()
	pi.Refuse = func(string, string) (int, string, time.Duration) { return 403, "capability_missing", 0 }
	for range mostRings { // nothing has rung, but one person alone mustn't use up what all others need
		refused(t, papers.CodeOff, boss.Call("POST", ask()+"/phone", nil, nil))
	}
	pi.Refuse = nil
	until(papers.CodeLimit, boss.Call("POST", ask()+"/phone", nil, nil), ringsIn)
	fresh()
	for range mostOfAll { // all other people together
		m.c.limits.ok("phones", mostOfAll, time.Minute)
	}
	until(papers.CodeLimit, boss.Call("POST", ask()+"/phone", nil, nil), time.Minute)

	// The app is gone when somebody answers. And what a phone has signed for one request counts for no other.
	fresh()
	phoneSeen = 200 * time.Millisecond
	path := ask()
	check(t, boss.Call("POST", path+"/phone", nil, nil))
	time.Sleep(300 * time.Millisecond)
	answers("approved")
	time.Sleep(200 * time.Millisecond)
	refused(t, papers.CodeNoAnswer, wait(path))
	phoneSeen = 10 * time.Second
	path = ask() // or was blocked meanwhile
	check(t, boss.Call("POST", path+"/phone", nil, nil))
	m.people.change(func() { m.people.gone = "u0" })
	answers("approved")
	time.Sleep(200 * time.Millisecond)
	m.people.change(func() { m.people.gone = "" })
	refused(t, papers.CodeNotAllowed, wait(path))
	for what, by := range map[string]*standin.Phone{"another phone": pi.Phone(phone.User), "another request": phone} {
		path = ask()
		check(t, boss.Call("POST", path+"/phone", nil, nil))
		id, _, _ := pi.Open(phone.User)
		signed := pi.Text(id, by, "approved")
		if what == "another request" {
			signed = strings.Replace(signed, id, "another", 1)
		}
		pi.AnswerWith(id, by, signed, "approved")
		if err := wait(path); err == nil {
			t.Error("the answer counts, of", what)
		} else {
			refused(t, papers.CodeNotAllowed, err)
		}
	}

	// Somebody has the API key and a stolen sign-in, asks the phone without us, and she says yes.
	c := pi.Client()
	stolen := func(q approval.PhoneRequest) papers.Approval {
		t.Helper()
		key := phone.Listed().Key
		sent, err := c.Ask(t.Context(), phone.User, q, []text.Hash{approval.PhoneKey{Public: key}.ID()})
		check(t, err)
		pi.Answer(sent.ID, phone, "approved")
		answer, _, err := c.Answer(t.Context(), sent.ID)
		check(t, err)
		return papers.ByPhone(*answer)
	}
	v, err := boss.Asks(d, nil)
	check(t, err)
	q, err := approval.ForPhone(v, approval.Extra{})
	check(t, err)
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/sessions/"+v.Session.String()+"/approval", stolen(q), nil))
	step, err := boss.List.RemovePhone("u0", approval.PhoneKey{Public: phone.Listed().Key}.ID(), 1)
	check(t, err)
	q, err = boss.List.ForPhone(step)
	check(t, err)
	b, err := text.Bytes(step)
	check(t, err)
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/access", papers.NewStep{Step: papers.Step{Text: b, By: new(stolen(q))}}, nil))

	// ProIdentity says no, or nobody knows whether it has asked. Nothing is sent again by itself.
	fresh()
	path = ask()
	for _, x := range []struct {
		status     int
		code       string
		wait       time.Duration
		said, then string
	}{
		{403, "capability_missing", 0, papers.CodeOff, papers.CodeOff}, // it rings anew, if somebody wants
		{409, "signed_approval_unsupported", 0, papers.CodeNoPhone, papers.CodeNoPhone},
		{502, "", 0, papers.CodePhoneAway, papers.CodePhoneBusy},
		{429, "paused_after_denials", 5 * time.Minute, papers.CodePhonePause, papers.CodePhonePause},
	} {
		n := 0
		pi.Refuse = func(method, _ string) (int, string, time.Duration) {
			if method != "POST" {
				return 0, "", 0
			}
			n++
			return x.status, x.code, x.wait
		}
		refused(t, x.said, boss.Call("POST", path+"/phone", nil, nil))
		if n != 1 {
			t.Errorf("%s: asked %d times", x.said, n)
		}
		if x.then != papers.CodePhoneBusy { // never a word that could be taken for a yes
			refused(t, x.said, boss.Call("GET", path+"/approval", nil, nil))
		}
		refused(t, x.then, boss.Call("POST", path+"/phone", nil, nil))
		m.c.mu.Lock()
		m.c.bells["u0"].last.over = true
		m.c.mu.Unlock()
		fresh()
	}
	pi.Refuse = nil
	pi.Revoke(phone) // there, and nobody has told us
	refused(t, papers.CodeNoPhone, boss.Call("POST", path+"/phone", nil, nil))
	fresh()
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { // phones don't count any more
		s := *boss.List.Settings
		s.Phones = false
		c.Settings = &s
	}, nil))
	n := len(pi.Asked)
	refused(t, papers.CodeNoPhone, boss.Call("POST", path+"/phone", nil, nil))
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if len(m.c.bells["u0"].rung) != 0 || len(pi.Asked) != n {
		t.Error("the phone was asked although phones don't count")
	}
}

// Somebody with a stolen password asks a whole night long, and nobody answers. No answer counts like a no, so
// the phone rings a few times and not every two minutes, and each time stands in the log. A yes sets it back.
func TestPhoneAtNight(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	pi, boss := m.proIdentity(), m.boss()
	phone := m.owns(pi, boss)
	d := m.find(boss, "SRV-ONE")
	rings := func(say string) (bool, error) {
		t.Helper()
		v, err := boss.Asks(d, nil)
		check(t, err)
		path := "/v1/app/sessions/" + v.Session.String()
		if err := boss.Call("POST", path+"/phone", nil, nil); err != nil {
			return false, err
		}
		id, _, _ := pi.Open(phone.User)
		if say == "" {
			pi.Expire(id)
		} else {
			pi.Answer(id, phone, say)
		}
		for over := false; !over; time.Sleep(5 * time.Millisecond) {
			m.c.mu.Lock()
			over = m.c.bells["u0"].last.over
			m.c.mu.Unlock()
		}
		m.endsAll()
		return true, nil
	}
	var pauses []time.Duration
	rung := 0
	for at := time.Duration(0); at < 12*time.Hour; {
		yes, err := rings("")
		m.c.mu.Lock()
		if b := m.c.bells["u0"]; yes { // two minutes are over
			rung++
			at += phoneTime
			b.rung = nil
		} else { // and here the whole pause
			refused(t, papers.CodePhonePause, err)
			pauses = append(pauses, time.Until(b.quiet).Round(time.Minute))
			at += pauses[len(pauses)-1]
			b.quiet = time.Now()
		}
		m.c.mu.Unlock()
		m.c.limits.mu.Lock()
		m.c.limits.known = nil
		m.c.limits.mu.Unlock()
	}
	if want := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 4 * time.Hour}; rung != 7 || !slices.Equal(pauses, want) {
		t.Errorf("it rang %d times, with pauses of %v", rung, pauses)
	}
	if l := m.logs(phoneNoAnswer); l != "somebody|PC-SOMEBODY|SRV-ONE|the terminal" {
		t.Error(l)
	}
	time.Sleep(100 * time.Millisecond) // the log is written beside it
	m.people.mu.Lock()
	lines := 0
	for _, e := range m.people.log {
		if e.Kind == phoneNoAnswer {
			lines++
		}
	}
	m.people.mu.Unlock()
	if lines != rung {
		t.Errorf("%d of %d stand in the log", lines, rung)
	}
	for _, say := range []string{"approved", "", "approved", "denied", ""} {
		if yes, err := rings(say); !yes {
			t.Error("after a yes the next one rings:", err)
		}
	}
	_, err := rings("")
	refused(t, papers.CodePhonePause, err)
}

// owns gives an app's person a phone that counts. Somebody else agrees to it.
func (m *machine) owns(pi *standin.Service, a *client.App) *standin.Phone {
	m.t.Helper()
	phone, code := phoneOf(pi, names[a.Person]), ""
	_, err := rings(m.t, pi, phone, "approved", func() (err error) { code, err = a.AddPhone(m.t.Context()); return err })
	check(m.t, err)
	check(m.t, a.LetPhoneIn(m.t.Context(), code, nil))
	return phone
}

func (m *machine) endsAll() {
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	for id := range m.c.sessions {
		m.c.end(id, "the test goes on")
	}
}

// A phone counts once two people have agreed, however long it has waited for the second one. It takes itself and
// others away, and lets nobody in.
func TestPhoneTakesAway(t *testing.T) {
	m := startAll(t)
	pi, boss := m.proIdentity(), m.boss()
	phone := m.owns(pi, boss)
	if s, _ := m.c.status(); !strings.Contains(s, "with a phone: 1") {
		t.Error(s)
	}
	carla := m.newcomer("u3")
	carlas := phoneOf(pi, "carla")
	add := func(p *standin.Phone) string {
		t.Helper()
		_, err := rings(t, pi, p, "approved", func() error { _, err := carla.AddPhone(t.Context()); return err })
		check(t, err)
		return p.Code()
	}
	code := add(carlas)
	boss.ByPhone = true
	if err := boss.LetPhoneIn(t.Context(), code, nil); !errors.Is(err, approval.ErrNotOnPhone) {
		t.Error("the phone lets somebody in:", err)
	}
	refuse := func(code string, change func(*text.ApprovalAccess, *papers.NewStep)) {
		t.Helper()
		c, err := boss.List.RemovePhone("u0", approval.PhoneKey{Public: phone.Listed().Key}.ID(), 1)
		check(t, err)
		var n papers.NewStep
		change(&c, &n)
		n.Text, err = text.Bytes(c)
		check(t, err)
		refused(t, code, boss.Call("POST", "/v1/app/access/phone", n, nil))
	}
	refuse(papers.CodeInvalid, func(c *text.ApprovalAccess, _ *papers.NewStep) { *c = boss.List.Change(1) }) // it changes no phone
	refuse(papers.CodeInvalid, func(_ *text.ApprovalAccess, n *papers.NewStep) { n.Locked = []papers.Locked{{}} })
	refuse(papers.CodeInvalid, func(c *text.ApprovalAccess, _ *papers.NewStep) {
		*c = boss.List.AddPhone(text.AccessPerson{ID: "u3", Username: "carla"}, carlas.Listed(), 1)
	})
	refuse(papers.CodeOldList, func(c *text.ApprovalAccess, _ *papers.NewStep) { c.Previous = &text.Hash{9} })
	boss.ByPhone = false

	// A week later nobody can let it in any more, unless somebody has said yes before. Then a newer one doesn't push it out either.
	later := func() {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		for i := range m.c.access.Phones {
			m.c.access.Phones[i].Asked -= int64(waitKey / time.Second)
		}
	}
	later()
	if w, err := boss.WaitingPhones(); err != nil || len(w) != 0 {
		t.Error(w, err)
	}
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		*c = boss.List.AddPhone(text.AccessPerson{ID: "u3", Username: "carla"}, carlas.Listed(), c.Made)
	}, nil))
	add(carlas)
	second := boss.Second
	boss.Second = nil
	check(t, boss.LetPhoneIn(t.Context(), code, nil))
	later()
	add(pi.Phone(carlas.User))
	check(t, second.Answer(t.Context(), boss.List.Number, true))
	boss.Second = second
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { // without any right she would have no page
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionWatch}}}
	}, nil))

	carla.ByPhone = true
	shown, err := rings(t, pi, carlas, "denied", func() error { return carla.RemovePhone(t.Context(), code) })
	refused(t, papers.CodeDenied, err)
	if l := m.lastLog(phoneDenied); shown != "Remove approval key|Username: carla|Type: Phone|Code: "+code || l != "Remove approval key of carla" {
		t.Error(shown, l)
	}
	_, err = rings(t, pi, carlas, "approved", func() error { return carla.RemovePhone(t.Context(), code) })
	check(t, err)
	refused(t, papers.CodeNoPhone, carla.RemovePhone(t.Context(), phone.Code()))

	// One person at ProIdentity is one person here, whatever ProIdentity says about an address.
	dora := m.newcomer("u4")
	pi.Person(phone.User, "dora@example.com")
	_, err = rings(t, pi, phone, "approved", func() error { _, err := dora.AddPhone(t.Context()); return err })
	refused(t, papers.CodeInvalid, err)
}
