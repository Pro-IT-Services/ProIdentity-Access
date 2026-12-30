//go:build linux && lab

package remote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/agent"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	path "proidentity/remote/direct"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/recording"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// These tests use the real agent, with a small SSH server beside it.

func echoLines(c *faketarget.Terminal) uint32 {
	lines := bufio.NewScanner(c)
	for lines.Scan() {
		if lines.Text() == "exit" {
			return 0
		}
		fmt.Fprintf(c, "you: %s\r\n", lines.Text())
	}
	return 0
}

// agent is a device that has joined, was added and runs. host is its SSH host key.
func (m *machine) agent(name string, host ssh.Signer) (stop func()) {
	m.t.Helper()
	srv := &faketarget.Server{Shell: echoLines, Host: []ssh.Signer{host}, User: "alice", Password: "secret"}
	return m.runsAs(name, func(a *agent.Agent) { a.SSH, a.HostKeys = srv.Dial, srv.Host })
}

func (m *machine) runsAs(name string, what func(*agent.Agent)) (stop func()) {
	m.t.Helper()
	f, s := agent.Folder(m.t.TempDir()), m.line()
	s.Address = strings.TrimSuffix(m.web(bernd), "/api/v1/remote")
	a, err := agent.Join(m.t.Context(), f, s, true)
	check(m.t, err)
	x, err := a.Status()
	check(m.t, err)
	check(m.t, m.add(x.DeviceCode, name))
	a.Policy = m.maker.Policy()
	a.Warn = func(context.Context, path.Path, func(*terminal.Ended)) (func(), string, error) {
		return func() {}, "", nil
	}
	what(a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	stop = func() { cancel(); <-done }
	m.t.Cleanup(stop)
	m.isThere(name)
	return stop
}

func (m *machine) isThere(name string) {
	m.t.Helper()
	m.until(name+" is connected", func() bool {
		return m.c.device(func(d *device) bool { return d.Name == name && d.State == accepted && d.events != nil }) != nil
	})
}

// work opens a terminal. watched hears who watches.
func (m *machine) work(v *client.App, name string) (s *terminal.Session, d papers.Device, watched chan []string) {
	m.t.Helper()
	d = m.find(v, name)
	s, watched, err := m.tries(v, name)
	check(m.t, err)
	return s, d, watched
}

func (m *machine) tries(v *client.App, name string) (s *terminal.Session, watched chan []string, err error) {
	return m.triesWith(v, name, "secret")
}

func (m *machine) triesWith(v *client.App, name, password string) (s *terminal.Session, watched chan []string, err error) {
	list, err := v.Devices()
	if err != nil {
		return nil, nil, err
	}
	d := list[slices.IndexFunc(list, func(d papers.Device) bool { return d.Name == name })]
	keys, err := text.Read[text.KeyAgent](d.Keys)
	if err != nil {
		return nil, nil, err
	}
	c, err := v.Open(m.t.Context(), d)
	if err != nil {
		return nil, nil, err
	}
	watched = make(chan []string, 10)
	s, err = terminal.Connect(c, terminal.Options{Device: keys, User: "alice", Cols: 80, Rows: 24, Watched: func(n []string) { watched <- n }, Password: func() ([]byte, error) { return []byte(password), nil }})
	return s, watched, err
}

// windows makes a computer with our agent one with a screen: the agent of these tests runs on Linux and says so.
func (m *machine) windows(name string) {
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	m.c.device(func(d *device) bool { return d.Name == name }).System = "windows-amd64"
}

func (m *machine) find(v *client.App, name string) papers.Device {
	m.t.Helper()
	list, err := v.Devices()
	check(m.t, err)
	i := slices.IndexFunc(list, func(d papers.Device) bool { return d.Name == name })
	if i < 0 {
		m.t.Fatal(list)
	}
	return list[i]
}

func says(t *testing.T, s *terminal.Session, line string) {
	t.Helper()
	check(t, s.Input([]byte(line+"\n")))
	for out := ""; !strings.Contains(out, "you: "+line); {
		b, err := s.Receive()
		if err != nil {
			t.Fatalf("%q, %v", out, err)
		}
		out += string(b)
	}
}

// reads is the last thing that somebody reads who works.
func reads(t *testing.T, s *terminal.Session, why, detail string) {
	t.Helper()
	for {
		if _, err := s.Receive(); err != nil {
			e, ok := errors.AsType[*terminal.Ended](err)
			if !ok || e.Why != why || !strings.Contains(e.Detail, detail) {
				t.Errorf("%v, expected %s and %q", err, why, detail)
			}
			return
		}
	}
}

func (m *machine) runs(v *client.App, n int) []papers.Running {
	m.t.Helper()
	var list []papers.Running
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		check(m.t, v.Call("GET", "/v1/app/sessions", nil, &list))
		if len(list) == n {
			return list
		}
		if time.Now().After(end) {
			m.t.Fatalf("%d running: %+v", len(list), list)
		}
	}
}

func (m *machine) complete(v *client.App, id text.ID) (all papers.Recordings) {
	m.t.Helper()
	for end := time.Now().Add(40 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		check(m.t, v.Call("GET", "/v1/app/recordings", nil, &all))
		if i := slices.IndexFunc(all.Recordings, func(r papers.Recording) bool { return r.Session == id }); i >= 0 && all.Recordings[i].State == papers.RecordingComplete {
			return all
		}
		if time.Now().After(end) {
			m.t.Fatalf("no complete recording: %+v", all.Recordings)
		}
	}
}

// lastLog is the newest line of this kind.
func (m *machine) lastLog(kind string) string {
	m.t.Helper()
	m.logs(kind)
	time.Sleep(50 * time.Millisecond) // the log is written beside
	m.people.mu.Lock()
	defer m.people.mu.Unlock()
	for _, e := range slices.Backward(m.people.log) {
		if e.Kind == kind {
			return e.Detail
		}
	}
	return ""
}

func startAll(t *testing.T) *machine {
	t.Helper()
	m := newMachine(t)
	m.startAll()
	return m
}

func (m *machine) startAll() {
	m.t.Helper()
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
}

// The whole way: a terminal, who sees it in the list, watches it, ends it, and plays it back, each
// with a touch. What isn't allowed is tried at each place.
func TestRecordedWatchedAndEnded(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false, text.SessionTerminal)
	m.lets(dora, false, text.SessionTerminal)

	x, d, watched := m.work(carla, "SRV-ONE")
	keys, err := text.Read[text.KeyAgent](d.Keys)
	check(t, err)
	says(t, x, "top secret")
	run := m.runs(boss, 1)[0]
	if run.Username != "carla" || run.Computer != "PC-CARLA" || run.Device != "SRV-ONE" || run.Kind != text.SessionTerminal || run.Gap || len(run.Watchers) != 0 || time.Since(time.Unix(run.Since, 0)) > time.Minute {
		t.Errorf("%+v", run)
	}
	if l := m.logs(sessionApproved); !strings.HasPrefix(l, "carla|PC-CARLA|SRV-ONE|the terminal, approved with the security key ") {
		t.Error(l)
	}
	m.runs(dora, 0) // she sees only what she may watch, and ends only her own

	// Watching: only with the right to it, with a touch of its own, and only with a line in the log.
	_, err = dora.Watch(t.Context(), d, run.Session)
	refused(t, papers.CodeNotFound, err)
	refused(t, papers.CodeNotFound, dora.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
	_, err = boss.Watch(t.Context(), d, text.ID{1})
	refused(t, papers.CodeNotFound, err)
	m.people.change(func() { m.people.noLog = true })
	_, err = boss.Watch(t.Context(), d, run.Session)
	refused(t, papers.CodeOff, err)
	m.people.change(func() { m.people.noLog = false })
	w, err := boss.Watch(t.Context(), d, run.Session)
	check(t, err)
	for seen := ""; !strings.Contains(seen, "top secret"); {
		e, err := w.Receive()
		check(t, err)
		seen += string(e.Data)
	}
	says(t, x, "more")
	select {
	case n := <-watched:
		if !slices.Equal(n, []string{"somebody"}) {
			t.Error("the person who works sees", n)
		}
	default:
		t.Error("the person who works doesn't hear that somebody watches")
	}
	both := m.runs(boss, 2)
	i := slices.IndexFunc(both, func(r papers.Running) bool { return r.Kind == text.SessionWatch })
	if i < 0 || both[i].Username != "somebody" || !slices.Equal(both[1-i].Watchers, []string{"somebody"}) {
		t.Errorf("%+v", both)
	}
	if l := m.logs(watchBegin); !strings.HasPrefix(l, `somebody|PC-SOMEBODY|SRV-ONE|the terminal of "carla" from "PC-CARLA", number `+run.Session.String()+", approved with the security key ") {
		t.Error(l)
	}

	check(t, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
	reads(t, x, terminal.WhyEnded, "somebody")
	refused(t, papers.CodeNotFound, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
	m.runs(boss, 0)
	if l := m.logs(sessionEndedBy); l != `somebody|PC-SOMEBODY|SRV-ONE|the terminal of "carla" from "PC-CARLA"` {
		t.Error(l)
	}
	m.logs(sessionBegin)
	m.logs(sessionEnd)
	m.logs(watchEnd)

	// The recording.
	all := m.complete(boss, run.Session)
	if r := all.Recordings[0]; len(all.Recordings) != 1 || r.Username != "carla" || r.Device != "SRV-ONE" || r.Pieces < 2 || r.Size == 0 {
		t.Errorf("%+v", all.Recordings)
	}
	for _, call := range []string{"GET /v1/app/recordings", "GET /v1/app/recordings/" + run.Session.String(), "POST /v1/app/recordings/ask", "POST /v1/app/recordings/open"} {
		method, path, _ := strings.Cut(call, " ")
		refused(t, papers.CodeNotAllowed, carla.Call(method, path, papers.OpenRecording{Session: run.Session, Reason: "curious"}, nil))
	}
	shown := ""
	play := func(reason string) (*recording.Report, error) {
		shown = ""
		return boss.Play(t.Context(), keys, run.Session, reason, func(e recording.Event) error {
			if e.Kind == recording.Output {
				shown += string(e.Data)
			}
			return nil
		})
	}
	_, err = play("no")
	refused(t, papers.CodeInvalid, err)
	m.people.change(func() { m.people.noLog = true })
	_, err = play("a complaint")
	refused(t, papers.CodeOff, err)
	m.people.change(func() { m.people.noLog = false })
	r, err := play("a complaint")
	check(t, err)
	if !r.Complete || !strings.Contains(shown, "you: top secret") || r.Ticket.Username != "carla" {
		t.Error(r, shown)
	}
	if l := m.logs(recordingOpened); !strings.HasPrefix(l, "somebody|PC-SOMEBODY|SRV-ONE|a complaint, approved with the security key ") {
		t.Error(l)
	}
	m.onlyApproved(run.Session)

	// The device's own list names it, and says so if the server loses it.
	own, err := sign.Open[text.RecordingSessions](keys.Keys, all.Sessions[0].Signed)
	if err != nil || len(own.Sessions) != 1 || own.Sessions[0].Session != run.Session {
		t.Error(own, err)
	}

	// Whatever lies on the server shows nothing.
	check(t, filepath.WalkDir(m.host().State, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if i, err := d.Info(); err != nil || i.Mode() != 0o600 {
			t.Error(path, i.Mode(), err)
		}
		b, err := os.ReadFile(path)
		if bytes.Contains(b, []byte("secret")) && !strings.HasSuffix(path, fileAccess) || bytes.Contains(b, []byte("alice")) {
			t.Error("can be read on the server:", path)
		}
		return err
	}))
}

// onlyApproved: the server's half of a recording comes only for an approval of exactly this, once.
func (m *machine) onlyApproved(id text.ID) {
	m.t.Helper()
	boss := m.boss()
	ask := func() (v text.ApprovalOpenRecording) {
		var asked papers.Asked
		check(m.t, boss.Call("POST", "/v1/app/recordings/ask", papers.AskRecording{Session: id, Reason: "a test"}, &asked))
		v, err := text.Read[text.ApprovalOpenRecording](asked.Text)
		check(m.t, err)
		return v
	}
	me, _ := boss.List.Person("u0")
	open := func(v, signed text.ApprovalOpenRecording) error {
		s, _, err := boss.Token.Sign(m.t.Context(), signed, access.Keys(me), nil)
		check(m.t, err)
		b, err := text.Bytes(v)
		check(m.t, err)
		return boss.Call("POST", "/v1/app/recordings/open", papers.ApprovedRecording{Text: b, Approval: papers.ByKey(s)}, &papers.Opened{})
	}
	v := ask()
	other := v
	other.Reason = "something else"
	refused(m.t, papers.CodeNotAllowed, open(v, other))
	refused(m.t, papers.CodeNotAllowed, open(other, other)) // not the text that this server has asked
	check(m.t, open(v, v))
	refused(m.t, papers.CodeNotAllowed, open(v, v)) // once
}

// A person who works reads why it ends, whoever ends it. Recordings are complete afterwards,
// also if this server has started again meanwhile.
func TestTheEndSaysWhy(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	m.agent("SRV-TWO", faketarget.NewKey())
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)

	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	id := m.runs(boss, 1)[0].Session
	m.people.change(func() { m.people.gone = "u3" })
	reads(t, x, terminal.WhyWithdrawn, "no longer use it")
	m.people.change(func() { m.people.gone = "" })
	m.complete(boss, id)

	y, _, _ := m.work(carla, "SRV-TWO")
	says(t, y, "two")
	m.runs(boss, 1)
	m.takeOut("SRV-TWO")
	reads(t, y, terminal.WhyWithdrawn, "removed")
	m.until("its link is cut", func() bool {
		return m.c.device(func(d *device) bool { return d.Name == "SRV-TWO" }).events == nil
	})

	z, _, _ := m.work(carla, "SRV-ONE")
	says(t, z, "three")
	id = m.runs(boss, 1)[0].Session
	m.stop()
	m.start()
	m.isThere("SRV-ONE")
	says(t, z, "still here")
	reads(t, z, terminal.WhyWithdrawn, "after a new start")
	m.complete(m.boss(), id)
}

// newcomer is somebody whom the first admin has invited.
func (m *machine) newcomer(id string) *client.App {
	m.t.Helper()
	check(m.t, m.boss().Call("POST", "/v1/app/people/"+id+"/invite", nil, nil))
	return m.human(id)
}

// Who may do what: only what somebody who may has confirmed, and only while today's tables agree.
func TestRights(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, anna, carla := m.boss(), m.human("u1"), m.newcomer("u3")
	refused(t, papers.CodeNotFound, boss.Call("POST", "/v1/app/people/u9/invite", nil, nil))
	group := access.GroupName(boss.List.Groups[0].ID)

	// Being a full admin, or invited, opens the page and nothing else.
	for _, a := range []*client.App{anna, carla} {
		if list, err := a.Devices(); err != nil || len(list) != 0 {
			t.Error(list, err)
		}
		_, err := a.Asks(m.find(boss, "SRV-ONE"), nil)
		refused(t, papers.CodeNotFound, err)
		refused(t, papers.CodeNotAllowed, a.Call("GET", "/v1/app/people", nil, nil))
		refused(t, papers.CodeNotAllowed, a.Call("POST", "/v1/app/joins", struct{}{}, nil))
		refused(t, papers.CodeNotAllowed, a.Call("GET", "/v1/app/waiting", nil, nil))
	}

	// Carla registers a key. It gives her nothing, and she can't confirm it herself.
	r, err := carla.Register(t.Context())
	check(t, err)
	if waiting, err := boss.Waiting(); err != nil || waiting[codeOf(r)].Username != "carla" || waiting[codeOf(r)].Computer != "PC-CARLA" {
		t.Error(waiting, err)
	}
	if waiting, err := anna.Waiting(); err != nil || len(waiting) != 0 {
		t.Error("anna sees", waiting, err)
	}
	if err := carla.LetIn(t.Context(), codeOf(r), false, func(_ *text.ApprovalAccess, p *text.AccessPerson) { p.Manages = true }); err == nil {
		t.Error("carla has let herself in")
	}
	// Nor does she pass on what somebody else has signed.
	mine := boss.List.Change(1)
	mine.Groups = []text.AccessGroup{{ID: text.ID{8}, Name: "Mine"}}
	signed, _, err := boss.Token.Sign(t.Context(), mine, access.Keys(boss.List.People[0]), nil)
	check(t, err)
	passed, err := access.StepOf(mine, signed)
	check(t, err)
	refused(t, papers.CodeNotAllowed, carla.Call("POST", "/v1/app/access", papers.NewStep{Step: passed}, nil))
	// Nor does a key count that hasn't waited here, or a name that this server doesn't know.
	p := text.AccessPerson{ID: "u3", Username: "carla", Keys: []text.AccessKey{r.Access}, HPKE: new(text.HPKEKey(r.HPKE))}
	for what, change := range map[string]func(*text.AccessPerson){
		"another name":           func(p *text.AccessPerson) { p.Username = "dora" },
		"another person":         func(p *text.AccessPerson) { p.ID = "u4" },
		"an own key of a server": func(p *text.AccessPerson) { p.HPKE = boss.List.People[0].HPKE },
		"a key that never waited": func(p *text.AccessPerson) {
			p.Keys = []text.AccessKey{{Credential: []byte{1}, Key: r.Access.Key, Registration: r.Access.Registration, Object: r.Access.Object}}
		},
		"recordings without the key for them": func(p *text.AccessPerson) { p.Recordings = true },
		"a phone": func(p *text.AccessPerson) {
			p.Phones = []text.AccessPhone{{User: "x", Organisation: "y", Key: r.Access.Key}}
		},
	} {
		q := p
		change(&q)
		refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{q} }, nil))
		if m.c.list.Number != boss.List.Number {
			t.Fatal("taken all the same:", what)
		}
	}

	// A role: she has the right as long as she is in it, by the signed list and by today's tables.
	m.people.change(func() { m.people.roles = map[string][]string{"u3": {"r1"}} })
	check(t, boss.LetIn(t.Context(), codeOf(r), false, func(c *text.ApprovalAccess, _ *text.AccessPerson) {
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{"u3"}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal}}}
	}))
	if l := m.lastLog(accessChanged); !strings.Contains(l, `the role "Technicians" may in the group "Servers": terminal`) || !strings.Contains(l, `"carla" has a new security key`) {
		t.Error(l)
	}
	x, d, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	m.people.change(func() { m.people.roles = nil })
	reads(t, x, terminal.WhyWithdrawn, "no longer use it")
	refused(t, papers.CodeNotAllowed, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: d.ID, Kind: text.SessionTerminal}, nil)) // without any right
	m.people.change(func() { m.people.roles = map[string][]string{"u3": {"r1"}, "u1": {"r1"}} })                                               // anna is in the role only in the tables
	if list, err := anna.Devices(); err != nil || len(list) != 0 {
		t.Error("a role in the database alone gives a right:", list, err)
	}

	// A right that is taken away ends what runs, at once.
	x, _, _ = m.work(carla, "SRV-ONE")
	says(t, x, "two")
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{group} }, nil)) // there is a device in it
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.RoleName("r1")} }, nil))
	start := time.Now()
	reads(t, x, terminal.WhyWithdrawn, "")
	if time.Since(start) > 2*time.Second {
		t.Error("only after", time.Since(start))
	}

	// Two at once: the second one has to look again.
	old := boss.List
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{7}, Name: "Office"}} }, nil))
	c := old.Change(1)
	s, _, err := boss.Token.Sign(t.Context(), c, access.Keys(boss.List.People[0]), nil)
	check(t, err)
	step, err := access.StepOf(c, s)
	check(t, err)
	refused(t, papers.CodeOldList, boss.Call("POST", "/v1/app/access", papers.NewStep{Step: step}, nil))

	// The device moves to the other group, under another name. Everybody hears the same.
	moved, err := boss.List.Device(m.find(boss, "SRV-ONE").Entry)
	check(t, err)
	moved.Name, moved.Group = "SRV-NEW", text.ID{7}
	check(t, boss.Enter(t.Context(), moved))
	m.until("it has its new name", func() bool { return m.c.device(func(d *device) bool { return d.Name == "SRV-NEW" }) != nil })

	// A further key of her own opens the same, once somebody who may confirm has agreed. Without any right she has no page for it.
	refused(t, papers.CodeNotAllowed, carla.Further(t.Context(), softkey.Token{Key: softkey.New(m.maker)}))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: moved.Group, Kinds: []string{text.SessionWatch}}}
	}, nil))
	second := softkey.Token{Key: softkey.New(m.maker)}
	check(t, carla.Further(t.Context(), second))
	if n := len(m.c.access.Locked["u3"]); n != 1 {
		t.Error("before anybody has agreed", n, "of her keys open something")
	}
	check(t, boss.Answer(t.Context(), m.c.list.Number, true))
	carla.Token, carla.Second = second, boss
	check(t, carla.Further(t.Context(), softkey.Token{Key: softkey.New(m.maker)}))
	if n := len(m.c.access.Locked["u3"]); n != 3 {
		t.Error(n, "of her keys open something")
	}

	// Somebody who sees recordings lets dora see them, too, with the same touch.
	dora := m.newcomer("u4")
	r, err = dora.Register(t.Context())
	check(t, err)
	check(t, boss.LetIn(t.Context(), codeOf(r), true, nil))
	if all := m.complete(dora, m.c.recordings.facts()[0].Session); len(all.Recordings) != 2 {
		t.Error(all)
	}
	if list, err := dora.Devices(); err != nil || len(list) != 1 { // otherwise her app misses it
		t.Error("she sees recordings, but not of which devices:", list, err)
	}
	keys, err := text.Read[text.KeyAgent](d.Keys)
	check(t, err)
	for _, x := range m.c.recordings.facts() { // also what was recorded before
		if r, err := dora.Play(t.Context(), keys, x.Session, "a test", func(recording.Event) error { return nil }); err != nil || r.Pieces < 2 {
			t.Error(r, err)
		}
	}

	// The list survives a new start. If somebody has changed it, nothing goes on.
	number := m.c.list.Number
	m.stop()
	m.start()
	if l := m.c.list; l == nil || l.Number != number || len(l.People) != 4 {
		t.Error(l)
	}
	file := filepath.Join(m.host().State, fileAccess)
	b, err := os.ReadFile(file)
	check(t, err)
	var stored rights
	check(t, json.Unmarshal(b, &stored))
	stored.Steps = slices.Delete(stored.Steps, 1, 2)
	b, err = json.Marshal(stored)
	check(t, err)
	check(t, os.WriteFile(file, b, 0o600))
	if err := m.c.load(m.c.host); err == nil {
		t.Error("a step is missing, and nobody notices")
	}
	check(t, os.Remove(file))
	if err := m.c.load(m.c.host); err == nil {
		t.Error("the whole list is missing, and nobody notices")
	}
}

// Nobody has a security key any more: the first admin opens the recovery file. And a server that
// was put back to an older state shows nothing until then.
func TestRecovery(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss := m.boss()
	before, err := os.ReadFile(filepath.Join(m.host().State, fileAccess))
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{7}, Name: "Office"}} }, nil))
	m.until("the device knows it", func() bool { return true })
	time.Sleep(300 * time.Millisecond)

	m.stop()
	check(t, os.WriteFile(filepath.Join(m.host().State, fileAccess), before, 0o600))
	m.start()
	m.isThere("SRV-ONE")
	m.until("the device has said what it knows", func() bool { return m.c.older(true) != nil })
	if said, code := m.c.status(); code != 1 || !strings.Contains(said, "an older state") {
		t.Error(code, said)
	}
	if l := m.logs(papers.AlertOlder); !strings.HasPrefix(l, "||SRV-ONE|the device knows list ") || !strings.HasSuffix(l, "The newer steps are signed by somebody, second") {
		t.Error(l)
	}
	refused(t, papers.CodeOldList, m.boss().Call("GET", "/v1/app/recordings", nil, nil))

	// With another security key and the main key. The device takes it, too.
	boss = m.enters("u0", softkey.Token{Key: softkey.New(m.maker)}, annaKey)
	r, err := boss.Register(t.Context())
	check(t, err)
	var got papers.Access
	check(t, boss.Call("GET", "/v1/app/access", nil, &got))
	check(t, boss.Load())
	if got.Newer <= boss.List.Number {
		t.Error("the app doesn't hear how far the device is:", got.Newer, boss.List.Number)
	}
	key, err := m.mainKey.Key()
	check(t, err)
	recordings, err := appside.OpenRecovery(*boss.List, m.mainKey, got.Recovery) // the file opens what was recorded before, too
	check(t, err)
	whole := boss.List.ApprovalAccess
	whole.Number, whole.Previous = got.Newer+1, nil
	whole.People = slices.Clone(whole.People)
	whole.People[0].Keys, whole.People[0].HPKE = []text.AccessKey{r.Access}, new(text.HPKEKey(r.HPKE))
	signed, err := key.Sign(whole)
	check(t, err)
	n := papers.NewStep{Step: papers.Step{Whole: &signed}}
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/access", n, nil)) // nobody could see new recordings
	list, _, err := access.Next(m.c.keys.server.MainKey, nil, n.Step)
	check(t, err)
	b, err := appside.LockRecordings(list, whole.People[0], recordings)
	check(t, err)
	n.Recordings = map[string]papers.Bytes{"u0": b}
	check(t, boss.Call("POST", "/v1/app/access", n, nil))
	if l := m.lastLog(accessChanged); !strings.Contains(l, "with the recovery file") {
		t.Error(l)
	}
	check(t, boss.Load())
	x, _, _ := m.work(boss, "SRV-ONE")
	says(t, x, "hello")
	if m.c.older(true) != nil {
		t.Error("still older than the device")
	}
	if _, err := m.first.Ticket(t.Context(), m.find(boss, "SRV-ONE"), nil); err == nil {
		t.Error("the lost security key still counts")
	}
}

func (m *machine) working() papers.Working { return m.c.working().Working }

// Setting up counts only when root has typed the code of exactly this app.
func TestSetUp(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	status := func(who remotehook.Caller) (s papers.Status) {
		check(t, client.Call(http.DefaultClient, "GET", m.web(who)+"/status", nil, &s))
		return s
	}
	post := func(who remotehook.Caller) func(string, any, any) error {
		web := m.web(who)
		return func(path string, body, answer any) error {
			return client.Call(http.DefaultClient, "POST", web+path, body, answer)
		}
	}
	_, _, err := client.SetUp(t.Context(), post(anna), softkey.Token{Key: softkey.New(m.maker)}, nil, m.maker.Policy(), "Mine", false)
	refused(t, papers.CodeNotAllowed, err) // it is on
	m.c.mu.Lock()
	m.c.setup.Keys, m.c.keys, m.c.list = nil, nil, nil
	m.c.mu.Unlock()
	if s := status(anna); s.State != papers.StateSetup || len(s.Permissions) != 2 || s.Server != nil {
		t.Error(s)
	}
	if s := status(m.who("u3")); len(s.Permissions) != 0 {
		t.Error(s)
	}
	web := anna
	web.Installation = ""
	for _, who := range []remotehook.Caller{m.who("u3"), web} {
		_, _, err = client.SetUp(t.Context(), post(who), softkey.Token{Key: softkey.New(m.maker)}, nil, m.maker.Policy(), "Mine", false)
		refused(t, papers.CodeNotAllowed, err)
	}
	foreign := softkey.NewMaker("Somebody else")
	_, _, err = client.SetUp(t.Context(), post(anna), softkey.Token{Key: softkey.New(foreign)}, nil, foreign.Policy(), "Mine", false)
	refused(t, papers.CodeInvalid, err) // a key without the maker's proof

	secret, first, err := client.SetUp(t.Context(), post(anna), softkey.Token{Key: softkey.New(m.maker)}, nil, m.maker.Policy(), "One", false)
	check(t, err)
	for i := range maxPending { // a stolen sign-in on many computers takes only its own place
		thief := m.who("u0")
		thief.Installation = fmt.Sprint(thief.Installation, i)
		_, _, err := client.SetUp(t.Context(), post(thief), softkey.Token{Key: softkey.New(m.maker)}, nil, m.maker.Policy(), "Stolen", false)
		check(t, err)
	}
	if n := len(m.c.waitingSetups()); n != 2 {
		t.Error(n, "set-ups wait")
	}
	_, second, err := client.SetUp(t.Context(), post(m.who("u0")), softkey.Token{Key: softkey.New(m.maker)}, nil, m.maker.Policy(), "Two", false)
	check(t, err)
	if s := status(anna); s.State != papers.StateConfirm || s.Server != nil {
		t.Error(s)
	}
	if said, _ := m.c.status(); !strings.Contains(said, `"anna" has set it up on "PC-ANNA"`) || strings.Contains(said, first) {
		t.Error(said)
	}
	if said, code := m.c.run([]string{"confirm", "0000-0000-0000-0000"}); code != 1 {
		t.Error(said)
	}
	m.stop()
	m.start() // it waits also after a new start
	if said, code := m.c.run([]string{"confirm", first}); code != 0 || !strings.Contains(said, `"anna"`) {
		t.Fatal(said)
	}
	if said, code := m.c.run([]string{"confirm", second}); code != 1 {
		t.Error("a second one:", said)
	}
	if s := status(anna); s.State != papers.StateOn || s.Server == nil || m.c.list.People[0].ID != "u1" || m.c.list.Groups[0].Name != "One" {
		t.Error(s)
	}
	b, err := os.ReadFile(filepath.Join(m.host().State, fileSetup))
	if err != nil || bytes.Contains(b, []byte(base64.RawURLEncoding.EncodeToString(secret[:]))) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(secret[:]))) {
		t.Error("the main key lies on the server", err)
	}
}

// device's calls without a relay between: what a hacked device could send.
func (m *machine) says(d *device, method, path string, body []byte) int {
	w := httptest.NewRecorder()
	m.c.calls(link.Identity{Role: link.Agent, ID: d.ID}).ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(body)))
	return w.Code
}

// direct is a device that sends each piece at once.
type direct struct {
	m    *machine
	d    *device
	id   text.ID
	code int
	last []byte
}

func (s *direct) Begin(piece []byte, half text.Random) error {
	b, err := json.Marshal(papers.BeginRecording{Piece: piece, Half: half[:]})
	check(s.m.t, err)
	s.code, s.last = s.m.says(s.d, "POST", "/v1/agent/recordings", b), b
	return s.err()
}

func (s *direct) Piece(n uint64, piece []byte) error {
	s.code, s.last = s.m.says(s.d, "POST", fmt.Sprintf("/v1/agent/recordings/%v/%d", s.id, n), piece), piece
	return s.err()
}

func (s *direct) err() error {
	if s.code >= 300 {
		return errors.New(http.StatusText(s.code))
	}
	return nil
}

// ticketFor signs one as Control does. key is the device's.
func (m *machine) ticketFor(d *device, made time.Time) (text.Signed, text.ID) {
	id := papers.NewID()
	s, err := m.c.keys.tickets.Sign(text.TicketSession{MainKey: m.c.keys.MainKey, List: m.c.keys.List.Number, Session: id, AgentValue: text.Random{1}, Agent: d.ID, AgentKeys: d.sum, Device: d.Name, App: text.ID{1}, AppKeys: text.Hash{1},
		Computer: "PC-ANNA", Username: "anna", Person: "u1", Kind: text.SessionTerminal, Access: 1, Asked: uint64(made.Unix()), Made: uint64(made.Unix()), Until: uint64(made.Unix()) + 60})
	check(m.t, err)
	return s, id
}

// A login that fails has its recording, but the device has signed that there was nothing to see. The log says who, when, where and why, once.
func TestNothingSeen(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	if _, _, err := m.triesWith(carla, "SRV-ONE", "guess"); err == nil {
		t.Fatal("it opens")
	}
	if l := m.logs(sessionEnd); l != "carla|PC-CARLA|SRV-ONE|before there was anything to see: the login was refused" {
		t.Error(l)
	}
	m.runs(carla, 0)
	time.Sleep(2 * goodbye) // the relay has let it go, too
	if kinds, _ := m.people.lines(); len(slices.DeleteFunc(kinds, func(k string) bool { return k != sessionEnd })) != 1 {
		t.Error("not one line about its end:", kinds)
	}
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "hello")
	check(t, x.Close())
	var list []papers.Recording
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if list = m.c.panelRecordings(); len(list) == 2 && list[0].Seen > 0 && list[1].Nothing != "" {
			break
		}
	}
	if len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	if list[0].Nothing != "" || list[0].Seen < list[0].Began || list[1].Nothing != "the login was refused" || list[1].Seen != 0 || list[1].State != papers.RecordingComplete {
		t.Errorf("%+v", list)
	}
	d := m.c.device(func(*device) bool { return true })
	signed := m.c.signedSessions()[0].Seen
	l, err := sign.Open[text.RecordingSeen](d.keys.Keys, *signed)
	check(t, err)
	other, err := sign.NewKey()
	check(t, err)
	forged, err := other.Sign(l)
	check(t, err)
	b, err := json.Marshal(forged)
	check(t, err)
	if code := m.says(d, "POST", "/v1/agent/seen", b); code != http.StatusBadRequest {
		t.Error("marks that somebody else has signed:", code)
	}
	if w := nothingSeen("a word that nobody knows,\nwith a second line"); strings.Contains(w, "\n") || !strings.Contains(w, "nobody knows") {
		t.Error(w)
	}
}

// What the server stores: only the next piece of this device's own recording, only while there
// is space, and for 90 days.
func TestPieces(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	add := func(name string) (*device, sign.Key) {
		k, err := sign.NewKey()
		check(t, err)
		keys, err := k.Public()
		check(t, err)
		d := &device{ID: papers.NewID(), State: accepted, Name: name}
		d.Keys, err = text.Bytes(text.KeyAgent{MainKey: m.c.keys.MainKey, Keys: keys, HPKE: text.HPKEKey{1}, WireGuard: text.WireGuardKey{1}})
		check(t, err)
		check(t, d.read())
		m.c.setup.Agents = append(m.c.setup.Agents, d)
		return d, k
	}
	one, key := add("SRV-ONE")
	two, other := add("SRV-TWO")
	list := m.c.list.ForRecording()
	approved := time.Now().Add(-time.Minute)
	ticket, id := m.ticketFor(one, approved)
	s := &direct{m: m, d: one, id: id}
	w, err := recording.NewWriter(s, key, list, ticket)
	check(t, err)
	first := s.last
	w.Output([]byte("hello"))

	// A hacked device says that there was nothing to see in the recording of another one.
	made, why := uint64(time.Now().Unix()), terminal.WhyLogin
	for path, x := range map[string]text.Labeled{"sessions": text.RecordingSessions{MainKey: m.c.keys.MainKey, Agent: two.ID, Made: made, Number: 1, Version: "0.8.1", Access: 1, Step: text.Hash{1}},
		"seen": text.RecordingSeen{MainKey: m.c.keys.MainKey, Agent: two.ID, Made: made, Sessions: []text.SeenSession{{Session: id, Why: &why}}}} {
		signed, err := other.Sign(x)
		check(t, err)
		b, err := json.Marshal(signed)
		check(t, err)
		if code := m.says(two, "POST", "/v1/agent/"+path, b); code != http.StatusNoContent {
			t.Fatal(path, code)
		}
	}
	if l := m.c.panelRecordings(); len(l) != 1 || l[0].Nothing != "" {
		t.Error("the mark of another device counts")
	}

	// Its last word about a session comes before its first question. The log has both lines all the same.
	quick := papers.NewID()
	m.c.mu.Lock()
	m.c.sessions[quick] = &session{device: one, name: one.Name, granted: true, asked: time.Now(), until: time.Now().Add(time.Hour), ticket: text.TicketSession{Session: quick, Kind: text.SessionTerminal}}
	m.c.mu.Unlock()
	last, err := json.Marshal(papers.GoOn{Session: quick, Nothing: reach.ByApp + terminal.WhyLogin})
	check(t, err)
	if code := m.says(one, "POST", "/v1/agent/session", last); code != http.StatusNoContent {
		t.Error("the last word:", code)
	}
	time.Sleep(100 * time.Millisecond) // the log is written beside
	if kinds, detail := m.people.lines(); !slices.Contains(kinds, sessionBegin) || !slices.Contains(kinds, sessionEnd) || detail != "before there was anything to see: by the word of the app: the login was refused" {
		t.Errorf("%q, %q", kinds, detail)
	}

	if code := m.says(one, "POST", "/v1/agent/recordings", first); code != http.StatusOK {
		t.Error("the same begin again:", code)
	}
	if x, err := recording.NewWriter(s, key, list, ticket); err == nil || s.code != http.StatusConflict {
		t.Error("another first piece for the same session:", x, s.code)
	}
	if code := m.says(two, "POST", "/v1/agent/recordings", first); code != http.StatusBadRequest {
		t.Error("the recording of another device:", code)
	}
	stolen := &direct{m: m, d: two, id: id}
	if _, err := recording.NewWriter(stolen, other, list, ticket); err == nil {
		t.Error("a recording with the ticket of another device")
	}
	old, _ := m.ticketFor(one, time.Now().Add(-recording.Keep-time.Hour))
	if _, err := recording.NewWriter(&direct{m: m, d: one}, key, list, old); err == nil {
		t.Error("a recording that is too old")
	}

	minFree = 1 << 62
	w.Output(bytes.Repeat([]byte("x"), recording.PieceSize)) // closes a piece
	if s.code != http.StatusInsufficientStorage || w.Trouble() == nil {
		t.Error("the disk is full:", s.code)
	}
	w.Tick()
	minFree = 0
	defer func() { minFree = 1 << 20 }()
	kinds := func(kind string) (n int) {
		time.Sleep(100 * time.Millisecond) // the log is written beside
		all, _ := m.people.lines()
		for _, k := range all {
			if k == kind {
				n++
			}
		}
		return n
	}
	if n := kinds(recordingFull); n != 1 {
		t.Error("lines about the full disk:", n)
	}
	w.Tick()
	check(t, w.Trouble())
	spoiled := bytes.Clone(s.last)
	spoiled[len(spoiled)-1] ^= 1
	path := "/v1/agent/recordings/" + id.String() + "/"
	h, err := recording.Head(one.keys.Keys, s.last)
	check(t, err)
	now, next := fmt.Sprint(h.Number), fmt.Sprint(h.Number+1)
	for what, x := range map[string]struct {
		number string
		piece  []byte
		code   int
	}{"changed": {now, spoiled, 400}, "with another number": {next, s.last, 400}, "a second time": {now, s.last, 409}, "too large": {next, make([]byte, recording.MaxPiece+10), 400}} {
		if code := m.says(one, "POST", path+x.number, x.piece); code != x.code {
			t.Errorf("a piece %s: %d", what, code)
		}
	}
	if code := m.says(two, "POST", path+now, s.last); code != http.StatusBadRequest {
		t.Error("a piece from another device:", code)
	}

	// A crash in the middle of a piece, and a new start.
	f, err := os.OpenFile(m.c.recordings.pieces(id), os.O_APPEND|os.O_WRONLY, 0)
	check(t, err)
	_, err = f.WriteString("half of a piece")
	check(t, errors.Join(err, f.Close()))
	m.stop()
	m.c.recordings = openRecordings(m.host().State)
	m.c.tidy()
	if l := m.c.listRecordings(); len(l) != 1 || l[0].State != papers.RecordingIncomplete || kinds(recordingIncomplete) != 0 {
		t.Error(l) // it may still come
	}
	x := m.c.recordings.of(id)
	x.Got -= 3601
	m.c.tidy()
	m.c.tidy()
	if n := kinds(recordingIncomplete); n != 1 {
		t.Error("lines about the missing end:", n)
	}
	check(t, w.End("exit"))
	b, err := os.ReadFile(m.c.recordings.pieces(id))
	check(t, err)
	if r := recording.Play(bytes.NewReader(b), one.keys, id, nil, nil); !r.Complete {
		t.Error(r)
	}
	if err := s.Piece(9, s.last); err == nil {
		t.Error("something comes after the end")
	}
	m.indexIsRight(id)

	x.Began -= int64(recording.Keep/time.Second) + 1
	m.c.tidy()
	if left, err := filepath.Glob(filepath.Join(m.host().State, "*", id.String()+"*")); err != nil || len(left) != 0 || kinds(recordingDeleted) != 1 {
		t.Error("after 90 days there is still", left, err)
	}
}

// The panel: full admins see the list, end sessions and read the log. It has no way to watch or
// to open a recording, and no keys.
func TestPanel(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "hello")
	run := m.runs(carla, 1)[0]
	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true} // in a browser
	ask := func(who remotehook.Caller, method, path string, answer any) error {
		return client.Call(http.DefaultClient, method, m.web(who)+path, nil, answer)
	}
	for _, call := range []string{"GET /sessions", "POST /sessions/" + run.Session.String() + "/end", "GET /recordings", "GET /events", "GET /devices", "GET /rights", "POST /joins", "GET /alerts", "POST /alerts/seen"} {
		method, path, _ := strings.Cut(call, " ")
		refused(t, papers.CodeNotAllowed, ask(bernd, method, path, nil))
	}
	var list []papers.Running
	if err := ask(petra, "GET", "/sessions", &list); err != nil || len(list) != 1 || list[0].Session != run.Session {
		t.Error(list, err)
	}
	var recordings []papers.Recording
	if err := ask(petra, "GET", "/recordings", &recordings); err != nil || len(recordings) != 1 || recordings[0].State != papers.RecordingRuns || recordings[0].Keys != nil {
		t.Error(recordings, err)
	}
	var log []papers.LogEntry
	if err := ask(petra, "GET", "/events?before=7", &log); err != nil || len(log) != 1 || log[0].ID != 7 {
		t.Error(log, err)
	}
	var devices papers.PanelDevices
	m.joined("second")
	if err := ask(petra, "GET", "/devices", &devices); err != nil || len(devices.Devices) != 1 || devices.Devices[0].Name != "SRV-ONE" || devices.Devices[0].Group != "Servers" || !devices.Devices[0].Connected ||
		len(devices.Waiting) != 1 || devices.Waiting[0].Computer != "second" {
		t.Errorf("%+v, %v", devices, err)
	}
	var have papers.PanelRights
	if err := ask(petra, "GET", "/rights", &have); err != nil || len(have.People) != 3 || have.People[2].Username != "carla" || have.People[2].Keys != 1 || !have.People[0].Manages ||
		len(have.Groups) != 1 || have.Groups[0].Devices != 1 || len(have.Groups[0].Rights) != 2 || !have.Groups[0].Rights[1].Use || have.Groups[0].Rights[1].Watch {
		t.Errorf("%+v, %v", have, err)
	}
	// The line leads to the address in the browser, and only to one with https.
	join := func(origin string) (j papers.Join, status int) {
		q, err := http.NewRequest("POST", m.web(petra)+"/joins", nil)
		check(t, err)
		q.Header.Set("Origin", origin)
		q.Host = "a b" // as if a proxy had lost the name
		r, err := http.DefaultClient.Do(q)
		check(t, err)
		defer r.Body.Close()
		_ = json.NewDecoder(r.Body).Decode(&j)
		return j, r.StatusCode
	}
	if j, code := join("http://vpn.example.com"); code == http.StatusOK {
		t.Error(j)
	}
	m.gives("0.9.3", nil)
	m.verified()
	if j, code := join("http://vpn.example.com"); code == http.StatusOK {
		t.Error(j)
	}
	if j, _ := join("https://vpn.example.com"); !strings.Contains(j.Windows, "install?system=windows) } https://vpn.example.com "+j.Code+"-") {
		t.Error(j)
	}
	if j, code := join("https://vpn.example.com"); code != http.StatusOK || !strings.Contains(j.Line, "https://vpn.example.com/api/v1/remote/agent/install) && ") || !strings.Contains(j.Line, " "+j.Code+"-") || !strings.Contains(j.Line, `| sudo sh -c "$s" sh https://vpn.example.com -;`) {
		t.Error(code, j)
	}

	// A sign-in of an app, copied to another computer: it lacks the proof of the app's own one.
	stolen := m.who("u1")
	stolen.Installation = ""
	refused(t, papers.CodeNotAllowed, ask(stolen, "POST", "/sessions/"+run.Session.String()+"/end", nil))
	refused(t, papers.CodeNotAllowed, ask(stolen, "POST", "/joins", nil))
	says(t, x, "goes on")
	check(t, ask(petra, "POST", "/sessions/"+run.Session.String()+"/end", nil))
	reads(t, x, terminal.WhyEnded, "petra")
	if l := m.logs(sessionEndedBy); !strings.HasPrefix(l, "petra||SRV-ONE|") {
		t.Error(l)
	}

	// A sign-in that was renewed lasts longer behind the link, too. Another one of the same person doesn't.
	until := func() int64 {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		return m.c.setup.Apps[len(m.c.setup.Apps)-1].Until
	}
	later, before := m.who("u3"), until()
	later.Until += 1000
	other := later
	other.Session = "another"
	check(t, ask(other, "GET", "/status", nil))
	if until() != before {
		t.Error("another sign-in has made it longer")
	}
	check(t, ask(later, "GET", "/status", nil))
	if until() != later.Until {
		t.Error("a renewed sign-in doesn't last longer")
	}
}

// Two machines from one image: a login for one would work on the other. Nobody knows which one is
// the copy, so both are refused until root removes one, or one has new keys.
func TestCopiedMachine(t *testing.T) {
	m := startAll(t)
	host, second := faketarget.NewKey(), faketarget.NewKey()
	m.agent("SRV-ONE", host)
	stop := m.agent("SRV-COPY", host)
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	list, err := carla.Devices()
	check(t, err)
	at := func(name string) *device { return m.c.device(func(d *device) bool { return d.Name == name }) }
	show := func(name string, keys ...ssh.Signer) int {
		t.Helper()
		var proven []papers.HostKey
		for _, k := range keys {
			proof, err := terminal.ProveHostKey(k, m.c.keys.MainKey, at(name).sum)
			check(t, err)
			proven = append(proven, papers.HostKey{Key: k.PublicKey().Marshal(), Proof: proof})
		}
		b, err := json.Marshal(proven)
		check(t, err)
		return m.says(at(name), "POST", "/v1/agent/hostkeys", b)
	}
	both := func(when string) {
		t.Helper()
		for _, d := range list {
			_, err := carla.Ticket(t.Context(), d, nil)
			if refused(t, papers.CodeSameHostKey, err); !strings.Contains(fmt.Sprint(err), "SRV-ONE") || !strings.Contains(fmt.Sprint(err), "SRV-COPY") {
				t.Error(when, d.Name, err)
			}
		}
	}
	both("at first")
	if l := m.logs(deviceCopied); !strings.Contains(l, "SRV-COPY") || !strings.Contains(l, "SRV-ONE") {
		t.Error(l)
	}
	if code := show("SRV-ONE", host, second); code != http.StatusConflict {
		t.Error(code)
	}
	both("after one of them has shown another key, too")
	if code := show("SRV-COPY", faketarget.NewKey()); code != http.StatusNoContent {
		t.Error("a device with new keys:", code)
	}
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "hello")
	x.Close()
	if code := show("SRV-COPY", host); code != http.StatusConflict {
		t.Error(code)
	}
	m.takeOut("SRV-ONE")
	check(t, carla.Load())
	_, err = carla.Ticket(t.Context(), list[0], nil)
	check(t, err)
	stop()

	d := m.c.device(func(d *device) bool { return d.Name == "SRV-COPY" })
	proof, err := terminal.ProveHostKey(faketarget.NewKey(), m.c.keys.MainKey, d.sum)
	check(t, err)
	b, err := json.Marshal([]papers.HostKey{{Key: host.PublicKey().Marshal(), Proof: proof}})
	check(t, err)
	if code := m.says(d, "POST", "/v1/agent/hostkeys", b); code != http.StatusBadRequest {
		t.Error("a host key without its private half:", code)
	}
}

// A hacked relay doesn't say that a terminal runs. The device does.
func TestHiddenSession(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("hiding", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.agent("SRV-ONE", faketarget.NewKey())
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	id := m.runs(carla, 1)[0].Session
	m.logs(sessionBegin)
	m.c.mu.Lock()
	if m.c.sessions[id].relayed {
		t.Fatal("this relay doesn't hide anything")
	}
	m.c.sessions[id].since -= int64(relayTime/time.Second) + 1
	m.c.mu.Unlock()
	b, err := json.Marshal(papers.GoOn{Session: id})
	check(t, err)
	for range 2 {
		if code := m.says(m.c.device(func(*device) bool { return true }), "POST", "/v1/agent/session", b); code != http.StatusNoContent {
			t.Error(code)
		}
	}
	m.logs(sessionHidden)
	if kinds, _ := m.people.lines(); len(slices.DeleteFunc(kinds, func(k string) bool { return k != sessionHidden })) != 1 {
		t.Error("not one line about it")
	}
	check(t, carla.Call("POST", "/v1/app/sessions/"+id.String()+"/end", nil, nil))
	reads(t, x, terminal.WhyEnded, "carla")
	m.logs(sessionEnd)

	// Also one that nobody has said anything about yet.
	list, err := carla.Devices()
	check(t, err)
	_, err = carla.Ticket(t.Context(), list[0], nil)
	check(t, err)
	m.c.mu.Lock()
	for i := range m.c.sessions {
		id = i
	}
	m.c.mu.Unlock()
	check(t, carla.Call("POST", "/v1/app/sessions/"+id.String()+"/end", nil, nil))
	m.until("it has ended", func() bool { return len(m.c.sessions) == 0 })
}

// The disk of the server makes trouble for a moment. The device keeps its pieces and repeats.
func TestStorageError(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	carla := m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	x, _, _ := m.work(carla, "SRV-ONE")
	says(t, x, "one")
	id := m.runs(carla, 1)[0].Session
	m.until("the recording has begun", func() bool { return m.c.recordings.of(id) != nil })
	file := m.c.recordings.pieces(id)
	check(t, os.Rename(file, file+".away"))
	_ = x.Input([]byte("exit\n"))
	reads(t, x, terminal.WhyExit, "")
	time.Sleep(time.Second) // it has tried
	if a, _ := m.c.recordings.about(id); a.Ended {
		t.Fatal("stored without a file")
	}
	check(t, os.Rename(file+".away", file))
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if a, _ := m.c.recordings.about(id); a.Ended {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the device has given up its recording")
		}
	}
	b, err := os.ReadFile(file)
	check(t, err)
	if r := recording.Play(bytes.NewReader(b), m.c.device(func(*device) bool { return true }).keys, id, nil, nil); !r.Complete {
		t.Error(r)
	}
}
