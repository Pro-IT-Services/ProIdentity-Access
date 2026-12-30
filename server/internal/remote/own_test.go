//go:build linux && lab

package remote

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"proidentity/remote/access"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

var inJSON = regexp.MustCompile(`"[A-Za-z0-9_-]{16,}"`)

// hears is everything that the app of somebody gets from every call that only looks: answers and refusals, and what stands inside of
// signed texts.
func (m *machine) hears(id string, a *client.App) string {
	m.t.Helper()
	var all strings.Builder
	get := func(path string, call func(answer any) error) {
		var got json.RawMessage
		if err := call(&got); err != nil {
			fmt.Fprintln(&all, path, err)
		}
		fmt.Fprintln(&all, path, string(got))
		for _, x := range inJSON.FindAllString(string(got), -1) {
			if b, err := base64.RawURLEncoding.DecodeString(strings.Trim(x, `"`)); err == nil {
				fmt.Fprintln(&all, path, string(b))
			}
		}
	}
	for _, path := range []string{"/status", "/own", "/computer"} {
		get(path, func(answer any) error {
			return client.Call(http.DefaultClient, "GET", m.web(m.who(id))+path, nil, answer)
		})
	}
	for _, path := range []string{"devices", "access", "access?after=0", "sessions", "asks", "alerts", "people", "waiting", "installers", "scanners", "updates", "outside", "recordings"} {
		get(path, func(answer any) error { return a.Call("GET", "/v1/app/"+path, nil, answer) })
	}
	return all.String()
}

// Each person's app hears only of devices on which the person has a right.
func TestOnlyOwnDevices(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	m.between("SRV-TWO")
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	names["u6"], names["u7"] = "emil", "fritz"
	defer func() { delete(names, "u6"); delete(names, "u7") }()
	emil, fritz, anna := m.newcomer("u6"), m.newcomer("u7"), m.human("u1")
	status := func(id string) string {
		t.Helper()
		var s papers.Status
		check(t, client.Call(http.DefaultClient, "GET", m.web(m.who(id))+"/status", nil, &s))
		return fmt.Sprint(s.Permissions)
	}
	invited := "[remote.sessions.read remote.use]"
	if s := status("u6"); s != invited {
		t.Error("whoever is invited has", s)
	}
	m.lets(carla, false)
	m.lets(dora, true)
	m.lets(emil, false)
	m.lets(fritz, false, text.SessionWatch)
	check(t, boss.Change(t.Context(), func(*text.ApprovalAccess) {}, nil)) // nothing: only the newest list
	switches := text.AccessGroup{ID: papers.NewID(), Name: "Switches"}
	one, two := m.find(boss, "SRV-ONE"), m.find(boss, "SRV-TWO")
	at, err := boss.Place(one)
	check(t, err)
	until := func(seconds uint64) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) {
			c.Limited = []text.AccessLimited{{Person: "u3", Device: at.Keys, Kinds: []string{text.SessionTerminal}, Until: c.Made + seconds}}
		}
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{switches}
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: switches.ID, Kinds: []string{text.SessionWeb}}}
		until(7200)(c)
	}, nil))
	id, _, err := boss.Reach(t.Context(), two, aSwitch(switches.ID), true)
	check(t, err)
	check(t, carla.Load())
	x, _, _ := m.work(carla, "SRV-ONE")
	defer x.Close()
	says(t, x, "hello")
	session := m.runs(boss, 1)[0].Session

	// What the app of each kind of person hears of each device, in any answer.
	for _, p := range []struct {
		who, id string
		app     *client.App
		status  string
		hears   string
	}{
		{"confirms changes", "u0", boss, "[remote.access.manage remote.panel remote.recordings.view remote.sessions.end remote.sessions.read remote.sessions.watch remote.use]", "SRV-ONE SRV-TWO SWITCH-3 " + switchAddress},
		{"has a right on two", "u3", carla, invited, "SRV-ONE SRV-TWO SWITCH-3 " + switchAddress}, // SRV-TWO only as the way to the switch, see below
		{"sees recordings", "u4", dora, "[remote.recordings.view remote.sessions.read remote.use]", "SRV-ONE SRV-TWO SWITCH-3 " + switchAddress},
		{"watches the servers", "u7", fritz, "[remote.sessions.read remote.sessions.watch remote.use]", "SRV-ONE SRV-TWO"},
		{"has a key and no right", "u6", emil, "[]", ""},
		{"is a full admin without a right", "u1", anna, "[remote.panel remote.sessions.end remote.sessions.read remote.use]", ""},
	} {
		if s := status(p.id); s != p.status {
			t.Errorf("whoever %s has %s", p.who, s)
		}
		all, found := m.hears(p.id, p.app), []string{}
		for _, word := range []string{"SRV-ONE", "SRV-TWO", "SWITCH-3", switchAddress} {
			if strings.Contains(all, word) {
				found = append(found, word)
			}
		}
		if s := strings.Join(found, " "); s != p.hears {
			t.Errorf("the app of whoever %s hears of %q", p.who, s)
		}
		for _, number := range []text.ID{one.ID, two.ID, id, session} {
			if p.hears == "" && strings.Contains(all, number.String()) {
				t.Errorf("the app of whoever %s hears of a number", p.who)
			}
		}
	}
	for _, path := range []string{"devices", "access", "sessions", "asks"} { // nothing at all, as if nobody had invited him
		refused(t, papers.CodeNotAllowed, emil.Call("GET", "/v1/app/"+path, nil, nil))
	}
	_, err = client.NewApp(t.Context(), m.c.keys.server, "u6", "iu6", newKey(), client.Post(http.DefaultClient, m.web(m.who("u6"))+"/app/certificate"))
	refused(t, papers.CodeNotAllowed, err)

	// Of what somebody has no right on, only what the app checks: no state but that it is connected, no version, no computer, no time.
	only := func(d papers.Device) papers.Device {
		return papers.Device{ID: d.ID, Name: d.Name, System: d.System, Connected: d.Connected, Entry: d.Entry, Through: d.Through}
	}
	lines := func(a *client.App, slim ...string) {
		t.Helper()
		list, err := a.Devices()
		check(t, err)
		for _, d := range list {
			if a, b := asJSON(d), asJSON(only(d)); (a == b) != slices.Contains(slim, d.Name) {
				t.Errorf("%s: %s", d.Name, a)
			}
		}
	}
	lines(carla, "SRV-TWO")
	lines(dora, "SRV-ONE", "SRV-TWO", "SWITCH-3")
	lines(fritz)

	// A device without a right answers exactly as one that doesn't exist, whatever is asked.
	same := func(a *client.App, path string, body func(text.ID) any, hidden text.ID) {
		t.Helper()
		x, y := a.Call("POST", path, body(hidden), nil), a.Call("POST", path, body(papers.NewID()), nil)
		if x == nil || y == nil || x.Error() != y.Error() || !strings.Contains(x.Error(), papers.CodeNotFound) {
			t.Errorf("%s: %v, and of none: %v", path, x, y)
		}
	}
	for _, a := range []*client.App{carla, dora, fritz} {
		hidden := map[*client.App]text.ID{carla: two.ID, dora: one.ID, fritz: id}[a]
		for _, kind := range []string{text.SessionTerminal, text.SessionScreen, text.SessionWeb, text.SessionDesktop} {
			same(a, "/v1/app/sessions", func(d text.ID) any { return papers.AskSession{Agent: d, Kind: kind} }, hidden)
		}
		same(a, "/v1/app/asks", func(d text.ID) any {
			return papers.AskLimited{Device: d, Kinds: []string{text.SessionTerminal}, Hours: 2, Why: "to look at the logs"}
		}, hidden)
	}
	same(dora, "/v1/app/sessions", func(s text.ID) any { return papers.AskSession{Kind: text.SessionWatch, Watch: s} }, session)
	for _, s := range []text.ID{session, papers.NewID()} {
		refused(t, papers.CodeNotFound, dora.Call("POST", "/v1/app/sessions/"+s.String()+"/end", nil, nil))
	}

	more := papers.AskLimited{Device: one.ID, Kinds: []string{text.AbilityCopyTo}, Hours: 2, Why: "a new version"}
	sees := func(a *client.App, want string) {
		t.Helper()
		list, err := a.Devices()
		check(t, err)
		found := []string{}
		for _, d := range list {
			found = append(found, d.Name)
		}
		if s := strings.Join(found, " "); s != want {
			t.Errorf("sees %q instead of %q", s, want)
		}
	}
	// Somebody takes a right away: all of it is gone at once, with the connection and with a question for more that waits.
	check(t, carla.Call("POST", "/v1/app/asks", more, nil))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Limited = []text.AccessLimited{{Person: "u3", Device: at.Keys, Until: c.Made}}
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: switches.ID}}
	}, nil))
	m.runs(boss, 0)
	if all, err := boss.AllAsks(); err != nil || len(all.Limited) != 0 {
		t.Error("her question still waits:", all, err)
	}
	if s := status("u3"); s != "[]" {
		t.Error("without any right she has", s)
	}
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/devices", nil, nil))

	// And one comes: at once, without a new sign-in. When its time is over, all is gone again, however much she has asked for before. Those who
	// confirm changes still have her question, and with their yes the device comes back.
	check(t, boss.Change(t.Context(), until(2), nil))
	sees(carla, "SRV-ONE")
	more.Kinds = append(more.Kinds, text.SessionTerminal)
	check(t, carla.Call("POST", "/v1/app/asks", more, nil))
	m.until("her time is over", func() bool {
		return m.c.device(func(d *device) bool { _, ok := m.c.list.MayOn("u3", place(d, nil), text.SessionTerminal); return ok }) == nil
	})
	if s := status("u3"); s != "[]" {
		t.Error("after the end she has", s)
	}
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/devices", nil, nil))
	check(t, boss.Change(t.Context(), func(*text.ApprovalAccess) {}, nil)) // a change of something else takes no question away
	waits, err := boss.AllAsks()
	if check(t, err); len(waits.Limited) != 1 {
		t.Fatal(waits)
	}
	check(t, boss.Give(t.Context(), waits.Limited[0]))
	sees(carla, "SRV-ONE")

	// Also through a role, and only while today's tables agree.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"u6"}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: switches.ID, Kinds: []string{text.SessionWeb}}}
	}, nil))
	if s := status("u6"); s != "[]" {
		t.Error("out of the role he has", s)
	}
	m.people.change(func() { m.people.roles = map[string][]string{"u6": {"r1"}} })
	if s := status("u6"); s != invited {
		t.Error("in the role he has", s)
	}
	sees(emil, "SRV-TWO SWITCH-3")
	// Somebody corrects the name of the switch, and nobody has looked there again yet: he goes on seeing it, and his question waits.
	question := papers.AskLimited{Device: id, Kinds: []string{text.SessionTerminal}, Hours: 2, Why: "to look at the logs"}
	check(t, emil.Call("POST", "/v1/app/asks", question, nil))
	x3 := boss.Target(m.find(boss, "SWITCH-3")).AccessTarget
	x3.Name = "SWITCH-3B"
	h, err := access.TargetHash(x3)
	check(t, err)
	b, err := text.Bytes(x3)
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{h} }, func(n *papers.NewStep) error {
		n.Targets = []papers.Bytes{b}
		return nil
	}))
	sees(emil, "SRV-TWO SWITCH-3B")
	if all, err := boss.AllAsks(); err != nil || len(all.Limited) != 1 {
		t.Error("his question is gone:", all, err)
	}
	check(t, emil.Call("POST", "/v1/app/asks", question, nil))
	// Somebody takes him out of the role in the panel: the switch is gone at once, also while his question waits, and also if he keeps another right.
	m.people.change(func() { m.people.roles = nil })
	if s := status("u6"); s != "[]" {
		t.Error("taken out of the role he has", s)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u6"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionWatch}}}
	}, nil))
	sees(emil, "SRV-ONE SRV-TWO")
	refused(t, papers.CodeNotFound, emil.Call("POST", "/v1/app/asks", question, nil))

	// Whoever still has to register a key keeps the page.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		p, _ := boss.List.Person("u7")
		p.Keys, p.HPKE = nil, nil
		c.People, c.Grants = []text.AccessPerson{p}, []text.AccessGrant{{Who: access.PersonName("u7"), Group: boss.List.Groups[0].ID}}
	}, nil))
	if s := status("u7"); s != invited {
		t.Error("whoever has lost the key has", s)
	}
}

func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// Which device knows a newer list, or is the copy of another one, hears only whoever sees that device.
func TestErrorsNameNoOthers(t *testing.T) {
	m := startAll(t)
	host := faketarget.NewKey()
	m.agent("SRV-ONE", host)
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false)
	one := m.find(boss, "SRV-ONE")
	at, err := boss.Place(one)
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Limited = []text.AccessLimited{{Person: "u3", Device: at.Keys, Kinds: []string{text.SessionTerminal}, Until: c.Made + 3600}}
	}, nil))
	m.agent("SRV-TWO", host)
	for a, names := range map[*client.App]bool{carla: false, boss: true} {
		err := a.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal}, nil)
		if refused(t, papers.CodeSameHostKey, err); strings.Contains(err.Error(), "SRV-TWO") != names || strings.Contains(err.Error(), "both") != names {
			t.Error(err)
		}
	}
	m.c.mu.Lock()
	d := m.c.device(func(d *device) bool { return d.Name == "SRV-TWO" })
	d.Proven, d.ProvenBy = m.c.list.Number+1, []string{"second"}
	m.c.mu.Unlock()
	for a, names := range map[*client.App]string{carla: "", boss: "SRV-TWO"} {
		var got papers.Access
		if check(t, a.Call("GET", "/v1/app/access", nil, &got)); got.Newer == 0 || got.NewerOn != names || !slices.Equal(got.NewerBy, []string{"second"}) {
			t.Errorf("%d on %q by %v", got.Newer, got.NewerOn, got.NewerBy)
		}
	}
	if err := m.c.older(false); err == nil || strings.Contains(err.Error(), "SRV") {
		t.Error(err)
	}
}

// A question shows a device only as long as nobody has taken the device away from whoever asks: neither by the right to confirm changes, nor in
// the moment in which the question comes.
func TestAskedAndTakenAway(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false, text.SessionWatch)
	r, err := dora.Register(t.Context())
	check(t, err)
	check(t, m.manager(r))
	ask := papers.AskLimited{Device: m.find(boss, "SRV-ONE").ID, Kinds: []string{text.SessionTerminal}, Hours: 2, Why: "to look at the logs"}
	nothing := func(a *client.App) {
		t.Helper()
		if all, err := boss.AllAsks(); err != nil || len(all.Limited) != 0 {
			t.Error("the question waits all the same:", all, err)
		}
		refused(t, papers.CodeNotAllowed, a.Call("GET", "/v1/app/devices", nil, nil))
	}

	// Dora has no right on the device, and sees it because she confirms changes.
	check(t, dora.Call("POST", "/v1/app/asks", ask, nil))
	if all, err := boss.AllAsks(); err != nil || len(all.Limited) != 1 {
		t.Fatal(all, err)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		p, _ := boss.List.Person("u4")
		p.Manages = false
		c.People = []text.AccessPerson{p}
	}, nil))
	nothing(dora)

	taken := false
	m.c.tell = func(title string, _, _ []string) error {
		if strings.HasPrefix(title, "Somebody asks for access") { // between the check and the storing
			taken = true
			check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
				c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: boss.List.Groups[0].ID}}
			}, nil))
		}
		return nil
	}
	refused(t, papers.CodeNotFound, carla.Call("POST", "/v1/app/asks", ask, nil))
	if !taken {
		t.Error("nobody has heard of the question")
	}
	nothing(carla)
}
