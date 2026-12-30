//go:build linux

package remote

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

// fakePeople stands for today's tables. people_dbtest_test.go tries the real ones.
type fakePeople struct {
	mu      sync.Mutex
	blocked error
	gone    string              // one person who is blocked
	roles   map[string][]string // by person
	sits    map[string]string   // by person, the name of the computer. Otherwise everybody has an own one
	noLog   bool
	key     string // for ProIdentity
	vpn     []vpnSession // at 192.168.213.5
	log     []store.Event
	sees    map[string]int64 // up to which line of the log somebody has seen the alerts
}

// Only the first two are full admins. Bernd nobody has invited.
var names = map[string]string{"u0": "somebody", "u1": "anna", "u2": "bernd", "u3": "carla", "u4": "dora", "u5": "second"}

func (p *fakePeople) account(id string) (person, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == p.gone || names[id] == "" {
		return person{}, errNotAllowed
	}
	return person{Username: names[id], Email: names[id] + "@example.com", Admin: id < "u2", Roles: p.roles[id]}, p.blocked
}

func (p *fakePeople) person(s signIn) (person, error) {
	x, err := p.account(s.Person)
	p.mu.Lock()
	defer p.mu.Unlock()
	if x.Computer = p.sits[s.Person]; x.Computer == "" {
		x.Computer = "PC-" + strings.ToUpper(names[s.Person])
	}
	return x, err
}

func (p *fakePeople) everybody() (papers.People, error) {
	return papers.People{People: []papers.Account{{ID: "u3", Username: "carla"}}, Roles: []papers.Role{{ID: "r1", Name: "Technicians", People: []string{"u3"}}}}, nil
}

func (p *fakePeople) sessionsAt(a netip.Addr) ([]vpnSession, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.String() != "192.168.213.5" {
		return nil, nil
	}
	return p.vpn, nil
}

func (p *fakePeople) add(e store.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noLog {
		return errors.New("no log")
	}
	p.log = append(p.log, e)
	return nil
}

func (p *fakePeople) events(before int64, n int) ([]papers.LogEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return []papers.LogEntry{{ID: before, Kind: "test"}}, nil
}

func (p *fakePeople) alerts(after int64) (list []papers.Alert, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, e := range slices.Backward(p.log) {
		if int64(i) >= after && slices.Contains(alertKinds, e.Kind) {
			list = append(list, papers.Alert{ID: int64(i + 1), At: e.At, Kind: e.Kind, Username: e.Username, Computer: e.Computer, Device: e.Device, Detail: e.Detail})
		}
	}
	return list, nil
}

func (p *fakePeople) seen(person string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sees[person], nil
}

func (p *fakePeople) see(person string, line int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sees == nil {
		p.sees = map[string]int64{}
	}
	p.sees[person] = line
	return nil
}

// lines are the kinds in the log, with the detail of the last one.
func (p *fakePeople) lines() (kinds []string, last string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.log {
		kinds, last = append(kinds, e.Kind), e.Detail
	}
	return kinds, last
}

func (p *fakePeople) change(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func (p *fakePeople) serverName() string { return "Test server" }

func (p *fakePeople) secondFactor(id string) (bool, error) { return id != "u1", nil }

func (p *fakePeople) proIdentity() (pushauth.Account, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return pushauth.Account{APIKey: p.key}, nil
}

func (p *fakePeople) set(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blocked = err
}

var (
	anna               = remotehook.Caller{Person: "u1", Username: "anna", Admin: true, Installation: "i1", SignedInOn: "i1", Session: "s1", Until: 1 << 40}
	bernd              = remotehook.Caller{Person: "u2"}
	annaKey, secondKey = newKey(), newKey()
)

func newKey() sign.Key {
	k, err := sign.NewKey()
	if err != nil {
		panic(err)
	}
	return k
}

// web is port 443, with somebody who is signed in.
func (m *machine) web(who remotehook.Caller) string {
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		m.c.Routes(r, r, func(*http.Request) remotehook.Caller { return who })
	})
	s := httptest.NewServer(r)
	m.t.Cleanup(s.Close)
	return s.URL + "/api/v1/remote"
}

// line is a new line for a device, as the panel gives it, and what the device makes of it.
func (m *machine) line() papers.Settings {
	m.t.Helper()
	j, err := m.c.newJoin("somebody")
	check(m.t, err)
	l, err := papers.JoinLine("https://vpn.example.com", j.Code, m.c.keys.server.MainKey)
	check(m.t, err)
	s, err := papers.JoinSettings("https://vpn.example.com", l[strings.LastIndex(l, " ")+1:], m.c.keys.server)
	check(m.t, err)
	return s
}

func (m *machine) who(id string) remotehook.Caller {
	return remotehook.Caller{Person: id, Username: names[id], Admin: id < "u2", Installation: "i" + id, SignedInOn: "i" + id, Session: "s" + id, Until: time.Now().Add(time.Hour).Unix()}
}

// human is somebody with an app, and with a security key that nobody has confirmed yet.
func (m *machine) human(id string) *client.App {
	m.t.Helper()
	key, err := sign.NewKey()
	check(m.t, err)
	return m.enters(id, softkey.Token{Key: softkey.New(m.maker)}, key)
}

// app is the one of a full admin whom nobody has given a right.
func (m *machine) app(ctx context.Context) (*client.App, error) {
	return client.NewApp(ctx, m.c.keys.server, anna.Person, anna.Installation, annaKey, client.Post(http.DefaultClient, m.web(anna)+"/app/certificate"))
}

// enters connects an app of somebody.
func (m *machine) enters(id string, token softkey.Token, key sign.Key) *client.App {
	m.t.Helper()
	who := m.who(id)
	web := m.web(who)
	a, err := client.NewApp(m.t.Context(), m.c.keys.server, id, who.Installation, key, client.Post(http.DefaultClient, web+"/app/certificate"), client.Post(http.DefaultClient, web+"/app/tunnel"))
	check(m.t, err)
	a.Token, a.Policy, a.Computer = token, m.maker.Policy(), "PC-"+strings.ToUpper(names[id])
	return a
}

// setUp is the first admin at the app, and root who types the code.
func (m *machine) setUp() {
	m.t.Helper()
	token, code := softkey.Token{Key: softkey.New(m.maker)}, ""
	var err error
	web := m.web(m.who("u0"))
	m.mainKey, code, err = client.SetUp(m.t.Context(), func(path string, body, answer any) error {
		return client.Call(http.DefaultClient, "POST", web+path, body, answer)
	},
		token, m.pc, m.maker.Policy(), "Servers", m.one)
	check(m.t, err)
	if said, no := m.c.run([]string{"confirm", strings.ToLower(code)}); no != 0 {
		m.t.Fatal(said)
	}
	m.first = &client.App{Token: token, On: m.pc}
}

// boss is the first admin's app, connected. The relay has to run. Unless there shall be only one, a second person
// may confirm changes, too, and agrees at once to what boss proposes.
func (m *machine) boss() *client.App {
	m.t.Helper()
	if m.first.Policy.Models == nil {
		second := m.first.Second
		on := m.first.On
		m.first = m.enters("u0", m.first.Token.(softkey.Token), annaKey)
		m.first.On, m.first.Typed = on, m.codes.phone("u0")
		if second != nil {
			m.first.Second = m.enters("u5", second.Token.(softkey.Token), secondKey)
		}
	}
	check(m.t, m.first.Load())
	if m.first.Second == nil && !m.alone {
		check(m.t, m.first.Call("POST", "/v1/app/people/u5/invite", nil, nil))
		second := m.enters("u5", softkey.Token{Key: softkey.New(m.maker)}, secondKey)
		check(m.t, m.second(second))
		m.first.Second = second
	}
	return m.first
}

// second lets in the second person who may confirm changes: root types the code on the server, and boss agrees alone.
func (m *machine) second(a *client.App) error {
	m.t.Helper()
	r, err := a.Register(m.t.Context())
	check(m.t, err)
	if said, no := m.c.run([]string{"confirm", codeOf(r)}); no != 0 {
		m.t.Fatal(said)
	}
	return m.manager(r)
}

// manager is boss who lets in a security key, with the right to confirm changes.
func (m *machine) manager(r appside.Registered) error {
	return m.first.LetIn(m.t.Context(), codeOf(r), false, func(_ *text.ApprovalAccess, p *text.AccessPerson) { p.Manages = true })
}

// codeOf is what the owner of a new security key reads out.
func codeOf(r appside.Registered) string {
	code, err := r.Code()
	if err != nil {
		panic(err)
	}
	return code
}

// lets confirms a security key of somebody. kinds are the rights on the first group.
func (m *machine) lets(a *client.App, recordings bool, kinds ...string) {
	m.t.Helper()
	r, err := a.Register(m.t.Context())
	check(m.t, err)
	check(m.t, m.boss().LetIn(m.t.Context(), codeOf(r), recordings, func(c *text.ApprovalAccess, p *text.AccessPerson) {
		if len(kinds) > 0 {
			c.Grants = []text.AccessGrant{{Who: access.PersonName(p.ID), Group: m.first.List.Groups[0].ID, Kinds: kinds}}
		}
	}))
	check(m.t, m.first.Load())
	if err := a.Load(); recordings || len(kinds) > 0 {
		check(m.t, err)
	} else { // a key alone shows nothing
		refused(m.t, papers.CodeNotAllowed, err)
	}
}

// joined is a device that has asked.
func (m *machine) joined(computer string) *client.Device {
	m.t.Helper()
	d, err := client.NewDevice(m.line(), computer, client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(m.t, err)
	if said, err := d.Join(); err != nil || said != "waiting" {
		m.t.Fatal(said, err)
	}
	return d
}

// add is what the admin does in the app after comparing the code.
func (m *machine) add(code, name string) error {
	return m.boss().Add(m.t.Context(), code, name, m.first.List.Groups[0].ID)
}

// takeOut removes a device in the app.
func (m *machine) takeOut(name string) {
	m.t.Helper()
	d := m.c.device(func(d *device) bool { return d.Name == name && d.State == accepted })
	check(m.t, m.boss().Change(m.t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(d.sum)} }, nil))
}

// connected is a device that is accepted and has its stream open.
func (m *machine) connected(name string) *client.Device {
	m.t.Helper()
	d := m.joined("computer")
	check(m.t, m.add(d.Code(), name))
	m.serve(d)
	return d
}

func (m *machine) serve(d *client.Device) {
	m.t.Helper()
	if said, err := d.Status(); err != nil || said != "accepted" {
		m.t.Fatal(said, err)
	}
	w, err := d.Way()
	check(m.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	m.t.Cleanup(cancel)
	ready, ended := make(chan struct{}), make(chan error, 1)
	go func() { ended <- d.Serve(ctx, w, func() { close(ready) }, func(s string) { m.t.Log(d.Name, s) }) }()
	select {
	case <-ready:
	case err := <-ended:
		m.t.Fatal(err)
	}
}

func refused(t *testing.T, code string, err error) {
	t.Helper()
	if r, ok := errors.AsType[*client.Refused](err); !ok || r.Said.Code != code {
		t.Errorf("%v, expected a refusal with the code %s", err, code)
	}
}

func ends(t *testing.T, c net.Conn, within time.Duration) {
	t.Helper()
	start := time.Now()
	c.SetDeadline(start.Add(within))
	if _, err := io.Copy(io.Discard, c); errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= within {
		t.Error("it goes on")
	}
}

// The whole way: two devices ask, the admin adds them in the app and approves a session with the
// security key.
func TestFirstSession(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()

	one, two := m.connected("SRV-ONE"), m.joined("second")
	if _, err := two.Way(); err == nil || err.Error() != "not-accepted" {
		t.Error("a device that nobody has added gets certificates:", err)
	}
	if m.add(one.Code(), "SRV-TWO") == nil {
		t.Error("the code of a device that is there works again")
	}
	refused(t, papers.CodeInvalid, m.add(two.Code(), "srv-one"))
	check(t, m.add(two.Code(), "SRV-TWO"))

	a := m.boss()
	list, err := a.Devices()
	if err != nil || len(list) != 2 || list[0].Name != "SRV-ONE" || !list[0].Connected || list[1].Name != "SRV-TWO" || list[1].Connected {
		t.Fatal(list, err)
	}
	_, err = a.Ticket(t.Context(), list[1], nil)
	refused(t, papers.CodeNotConnected, err)
	gone := list[0]
	gone.ID = text.ID{1}
	_, err = a.Ticket(t.Context(), gone, nil)
	refused(t, papers.CodeNotFound, err)

	// Control signs no ticket without the approval of exactly this, by this person's own key.
	for what, change := range map[string]func(*text.ApprovalConnection){
		"for something else": func(v *text.ApprovalConnection) { v.Until++ },
		"by another key":     func(*text.ApprovalConnection) {},
	} {
		v, err := a.Asks(list[0], nil)
		check(t, err)
		signed, key := v, softkey.Token{Key: m.first.Token.(softkey.Token).Key}
		if change(&signed); what == "by another key" {
			key = softkey.Token{Key: softkey.New(m.maker)}
		}
		s, _ := key.Key.Sign(signed, nil)
		err = a.Call("POST", "/v1/app/sessions/"+v.Session.String()+"/approval", papers.ByKey(s), &papers.Granted{})
		if refused(t, papers.CodeNotAllowed, err); m.c.sessions[v.Session].granted {
			t.Error("granted", what)
		}
	}

	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))
	m.until("Control knows of the session", func() bool {
		for _, s := range m.c.sessions {
			return s.runs && s.person.Username == "somebody" && s.name == "SRV-ONE"
		}
		return false
	})
	if text, _ := m.c.status(); !strings.Contains(text, "Devices: 2, 1 connected, 0 waiting") || !strings.Contains(text, "Connections: 1, live views: 0") || !strings.Contains(text, "People with a security key: 2") {
		t.Error(text)
	}
	c.Close()
	m.until("it is over", func() bool { return len(m.c.sessions) == 0 })

	// All of it survives a new start of the server.
	m.stop()
	m.start()
	m.bothReady()
	m.serve(one)
	a = m.boss()
	if list, err := a.Devices(); err != nil || len(list) != 2 || !list[0].Connected {
		t.Fatal(list, err)
	}
	c, err = a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))
	if text, code := m.c.run([]string{"off"}); code != 0 {
		t.Fatal(text)
	}
	ends(t, c, 3*time.Second)
	refused(t, papers.CodeOff, client.Call(http.DefaultClient, "POST", m.web(bernd)+"/agent/ask", struct{}{}, nil))
	refused(t, papers.CodeOff, client.Call(http.DefaultClient, "GET", m.web(bernd)+"/agent/server", nil, nil))
	refused(t, papers.CodeOff, client.Call(http.DefaultClient, "POST", m.web(anna)+"/setup/ask", struct{}{}, nil))
	var s papers.Status
	if err := client.Call(http.DefaultClient, "GET", m.web(anna)+"/status", nil, &s); err != nil || s.State != "off" || s.Server != nil {
		t.Error(s, err)
	}
}

// Whose sign-in has ended, or who has no right, gets nothing, and what runs ends.
func TestWhoMay(t *testing.T) {
	client.GoOnEvery = 200 * time.Millisecond
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.connected("SRV-ONE")

	var s papers.Status
	check(t, client.Call(http.DefaultClient, "GET", m.web(bernd)+"/status", nil, &s))
	if s.State != "on" || s.Server != nil || s.ServerID != (text.ID{}) || len(s.Permissions) != 0 {
		t.Error("somebody without the right sees:", s)
	}
	check(t, client.Call(http.DefaultClient, "GET", m.web(anna)+"/status", nil, &s))
	if s.Server == nil || s.MainKey != m.c.keys.server.MainKey || fmt.Sprint(s.Permissions) != "[remote.panel remote.sessions.end remote.sessions.read remote.use]" || s.ServerName != "Test server" {
		t.Error("an admin sees:", s)
	}
	certificate := func(who remotehook.Caller, person, installation string) error {
		_, err := client.NewApp(t.Context(), m.c.keys.server, person, installation, annaKey, client.Post(http.DefaultClient, m.web(who)+"/app/certificate"))
		return err
	}
	web := anna // a sign-in in the browser, or one that names a computer without its key
	web.Installation = ""
	refused(t, papers.CodeNotAllowed, certificate(web, "u1", "i1"))
	refused(t, papers.CodeInvalid, certificate(anna, "u2", "i1"))
	refused(t, papers.CodeInvalid, certificate(anna, "u1", "i2"))
	refused(t, papers.CodeNotAllowed, certificate(m.who("u3"), "u3", "iu3")) // nobody has invited carla

	a := m.boss()
	list, err := a.Devices()
	check(t, err)
	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))
	time.Sleep(3 * client.GoOnEvery)
	check(t, echo(c)) // it may go on

	// The database is away for a moment: nothing is allowed, but nothing ends either.
	m.people.set(errors.New("no database"))
	if _, err := a.Devices(); err == nil {
		t.Error("without a database nobody can say who may")
	}
	m.people.set(nil)

	m.people.set(errNotAllowed) // blocked, or signed out
	ends(t, c, 3*time.Second)
	_, err = a.Devices()
	refused(t, papers.CodeNotAllowed, err)
	_, err = a.Ticket(t.Context(), list[0], nil)
	refused(t, papers.CodeNotAllowed, err)
	refused(t, papers.CodeNotAllowed, certificate(anna, "u1", "i1"))
	m.people.set(nil)

	// The same computer with other keys: the ones before count for nothing.
	old := m.enters("u1", softkey.Token{}, annaKey)
	other, _ := sign.NewKey()
	m.enters("u1", softkey.Token{}, other)
	refused(t, papers.CodeNotAllowed, old.Call("GET", "/v1/app/devices", nil, nil))
	if c, err := old.Way().ToControl(t.Context()); err == nil {
		c.Close()
		t.Error("replaced keys still open a link")
	}
}

func TestRemovedDevice(t *testing.T) {
	client.GoOnEvery = time.Minute // so that only the server can end it
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	d := m.connected("SRV-ONE")
	w, err := d.Way()
	check(t, err)
	a := m.boss()
	list, err := a.Devices()
	check(t, err)
	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))

	m.takeOut("SRV-ONE")
	ends(t, c, 3*time.Second)
	if list, err := a.Devices(); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
	if said, err := d.Status(); err != nil || said != "removed" {
		t.Error(said, err)
	}
	if _, err := d.Way(); err == nil {
		t.Error("a removed device gets new certificates")
	}
	if c, err := w.ToControl(t.Context()); err == nil {
		c.Close()
		t.Error("a removed device connects with its old certificates")
	}
	m.until("nothing of it is left", func() bool { return len(m.c.sessions) == 0 && len(m.c.links) == 2 }) // of the two who confirm changes
}

// The device has lost only its link with Control, so nothing else ends the session.
func TestDeviceIsGone(t *testing.T) {
	client.GoOnEvery = time.Minute
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.connected("SRV-ONE")
	a := m.boss()
	list, err := a.Devices()
	check(t, err)
	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))

	m.c.mu.Lock()
	d := m.c.deviceOf(list[0].ID)
	d.events.stop()
	m.c.mu.Unlock()
	m.until("the device is gone", func() bool { return d.events == nil })
	m.c.check()
	check(t, echo(c)) // it may come back
	m.c.mu.Lock()
	d.LastSeen -= int64(away.Seconds()) + 1
	m.c.mu.Unlock()
	m.c.check()
	ends(t, c, 3*time.Second)
}

// A session ends with the security key that has approved it, whoever has the right: the server cuts
// it, whatever the device does.
func TestKeyIsGone(t *testing.T) {
	client.GoOnEvery = time.Minute // so that only the server can end it
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.connected("SRV-ONE")
	a := m.boss()
	list, err := a.Devices()
	check(t, err)
	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(c))

	second := softkey.Token{Key: softkey.New(m.maker)}
	check(t, a.Further(t.Context(), second))
	check(t, a.Load())
	check(t, echo(c))
	a.Token = second
	o, err := a.Open(t.Context(), list[0])
	check(t, err)
	check(t, echo(o))
	check(t, a.Load())
	check(t, a.Change(t.Context(), func(c *text.ApprovalAccess) {
		me := a.List.People[0]
		me.Keys = me.Keys[1:]
		c.People = []text.AccessPerson{me}
	}, nil))
	ends(t, c, 3*time.Second)
	check(t, echo(o))
}

// A hacked device says that it knows a much higher number of the list. Without the signed steps that
// concerns nobody else, and the way back stays open.
func TestFalseNumber(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	d := m.connected("SRV-ONE")
	a := m.boss()
	w, err := d.Way()
	check(t, err)
	c, err := w.ToControl(t.Context())
	check(t, err)
	defer c.Close()
	h := way.Requests(c)

	var said papers.DeviceAccess
	check(t, client.Call(h, "GET", "http://control/v1/agent/access?after=18446744073709551615", nil, &said))
	if !said.Prove || len(said.Steps) != 0 {
		t.Errorf("%+v", said)
	}
	key, err := sign.NewKey()
	check(t, err)
	whole := a.List.ApprovalAccess
	whole.Number, whole.Previous = 1<<64-1, nil
	own, err := key.Sign(whole)
	check(t, err)
	for what, p := range map[string]papers.Proof{
		"nothing":                {},
		"the steps that we know": {Steps: m.c.access.Steps},
		"a list of its own":      {Steps: []papers.Step{{Whole: &own}}},
		"no beginning":           {Steps: m.c.access.Steps[1:]},
	} {
		if err := client.Call(h, "POST", "http://control/v1/agent/access", p, nil); err == nil {
			t.Error("taken as a proof:", what)
		}
	}
	check(t, a.Call("GET", "/v1/app/recordings", nil, nil))
	var got papers.Access
	check(t, a.Call("GET", "/v1/app/access", nil, &got))
	if err := m.c.older(true); err != nil || got.Newer != 0 {
		t.Error("everybody hears of it:", got.Newer, err)
	}
	if x := m.c.panelDevices().Devices; len(x) != 1 || !strings.Contains(x[0].Trouble, "newer list") {
		t.Errorf("the device itself isn't named: %+v", x)
	}
}

// Somebody who may confirm has the keys of a device, and shows a step only as its proof. The server takes nothing of it and counts as
// put back to an older state, and everybody hears which device it is and who has signed the step.
func TestPrivateStep(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	d, boss := m.connected("SRV-ONE"), m.boss()
	mallory := boss.Second
	check(t, mallory.Load())
	step := mallory.List.Change(uint64(time.Now().Unix()))
	step.Groups, step.Waits = []text.AccessGroup{{ID: text.ID{7}, Name: "Office"}}, true
	me, _ := mallory.List.Person("u5")
	s, _, err := mallory.Token.Sign(t.Context(), step, access.Keys(me), nil)
	check(t, err)
	own, err := access.StepOf(step, s)
	check(t, err)
	w, err := d.Way()
	check(t, err)
	c, err := w.ToControl(t.Context())
	check(t, err)
	defer c.Close()
	before := m.c.list.Number
	check(t, client.Call(way.Requests(c), "POST", "http://control/v1/agent/access", papers.Proof{Steps: append(slices.Clone(m.c.access.Steps), own)}, nil))
	if err := m.c.older(true); m.c.list.Number != before || err == nil || !strings.Contains(err.Error(), `"SRV-ONE" knows`) || !strings.Contains(err.Error(), "signed by second)") {
		t.Error(m.c.list.Number-before, err)
	}
	if l := m.logs(papers.AlertOlder); !strings.HasPrefix(l, "||SRV-ONE|") || !strings.HasSuffix(l, "The newer steps are signed by second") {
		t.Error(l)
	}
	var got papers.Access
	check(t, boss.Call("GET", "/v1/app/access", nil, &got))
	if got.Newer != before+1 || got.NewerOn != "SRV-ONE" || !slices.Equal(got.NewerBy, []string{"second"}) {
		t.Error("the app doesn't hear who:", got.Newer, got.NewerOn, got.NewerBy)
	}
}

// Strangers use up what one address may ask. A device that is known here still gets its answers, up to
// a limit of its own.
func TestStrangersAsk(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	d := m.connected("SRV-ONE")
	other, err := client.NewDevice(m.line(), "stranger", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	for range 25 {
		_, err = other.Status()
	}
	refused(t, papers.CodeLimit, err)
	if said, err := d.Status(); err != nil || said != "accepted" {
		t.Error("strangers keep out a known device:", said, err)
	}
	for range 25 {
		_, err = d.Status()
	}
	refused(t, papers.CodeLimit, err)
}

// Whoever has very many addresses fills the table, and nobody else is kept out by that.
func TestManyAddresses(t *testing.T) {
	var l limits
	from := func(i int) string { return fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff) }
	for i := range maxCounted + 100 {
		if !l.stranger("ask", from(i), 1, time.Hour) {
			t.Fatal("a new address is refused:", i)
		}
	}
	if len(l.others) > maxCounted {
		t.Error("the table grows without a limit:", len(l.others))
	}
	if l.stranger("ask", strings.Replace(from(maxCounted+99), "::1", "::2", 1), 1, time.Hour) {
		t.Error("the same network counts as another one, or the newest was forgotten")
	}
	if !l.stranger("ask", from(0), 1, time.Hour) {
		t.Error("not the oldest was forgotten")
	}
	if !l.ok("device x", 1, time.Hour) || l.ok("device x", 1, time.Hour) {
		t.Error("strangers count with the devices")
	}
}

// A sign-in that somebody has copied from an app lacks the proof of its computer. With it nothing can
// be changed, by none of the calls that there are. A new one is tried here by itself.
func TestStolenSignIn(t *testing.T) {
	m := newMachine(t)
	stolen := m.who("u0")
	stolen.Installation = ""
	signedIn := chi.NewRouter()
	m.c.Routes(chi.NewRouter(), signedIn, func(*http.Request) remotehook.Caller { return stolen })
	n := 0
	try := func(state string) {
		check(t, chi.Walk(signedIn, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			if method == http.MethodGet {
				return nil
			}
			n++
			w := httptest.NewRecorder()
			signedIn.ServeHTTP(w, httptest.NewRequest(method, strings.ReplaceAll(route, "{id}", papers.NewID().String()), strings.NewReader("{}")))
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "doesn't come from there") {
				t.Errorf("%s %s while it is %s: %d %s", method, route, state, w.Code, w.Body)
			}
			return nil
		}))
	}
	try("off")
	m.on("127.0.0.1")
	try("on")
	if n < 10 {
		t.Error("tried only", n)
	}
}

// A line is for one device and for one day.
func TestJoin(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	ask := client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask")
	s := m.line()
	asks := func(s papers.Settings, computer string) (*client.Device, string, error) {
		d, err := client.NewDevice(s, computer, ask)
		check(t, err)
		said, err := d.Join()
		return d, said, err
	}
	wrong := s
	wrong.JoinCode = papers.NewJoinCode()
	d, said, err := asks(wrong, "computer")
	if err != nil || said != "unknown-code" {
		t.Error(said, err)
	}
	_, err = d.Status()
	refused(t, papers.CodeInvalid, err) // nobody has noted it
	_, _, err = asks(s, "a\nb")
	refused(t, papers.CodeInvalid, err)

	d, said, err = asks(s, "computer")
	if err != nil || said != "waiting" {
		t.Fatal(said, err)
	}
	if said, err := d.Join(); err != nil || said != "waiting" || len(m.c.setup.Agents) != 1 {
		t.Error("asked twice:", said, err, len(m.c.setup.Agents))
	}
	if _, said, err := asks(s, "another one"); err != nil || said != "unknown-code" {
		t.Error("a second device with the same line:", said, err)
	}
	b, err := os.ReadFile(filepath.Join(m.host().State, fileAccess))
	if err != nil || strings.Contains(string(b), s.JoinCode) {
		t.Error("the code itself lies on the server", err)
	}
	if m.add("0000-0000-0000-0000", "SRV") == nil {
		t.Error("another code")
	}
	m.c.setup.Agents[0].LastSeen -= 8 * 24 * 3600
	if m.add(d.Code(), "SRV") == nil {
		t.Error("it hasn't asked for more than a week")
	}
	m.c.access.Joins[0].Until -= 25 * 3600
	if said, err := d.Join(); err != nil || said != "unknown-code" {
		t.Error("a line from yesterday:", said, err)
	}

	d, err = client.NewDevice(m.line(), "computer", ask)
	check(t, err)
	for i := range papers.MostWaiting {
		var id text.ID
		rand.Read(id[:])
		m.c.setup.Agents = append(m.c.setup.Agents, &device{ID: id, State: waiting, sum: text.Hash{byte(i), byte(i >> 8), 1}, LastSeen: time.Now().Unix()})
	}
	if said, err := d.Join(); err != nil || said != "code-full" {
		t.Error(said, err)
	}
	for range 25 {
		_, err = d.Join()
	}
	refused(t, papers.CodeLimit, err)
}

// After half of their time relay and Control get new certificates, and nothing ends.
func TestNewCertificates(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.connected("SRV-ONE")
	a := m.boss()
	list, err := a.Devices()
	check(t, err)
	c, err := a.Open(t.Context(), list[0])
	check(t, err)
	before := m.c.working()
	m.c.mu.Lock()
	aged := *before
	aged.issued = time.Now().Add(-renewAfter - time.Minute)
	m.c.keys = &aged
	m.c.mu.Unlock()
	m.c.check()
	if k := m.c.working(); time.Since(k.issued) > time.Minute || string(k.relay.PQ) == string(before.relay.PQ) {
		t.Error("no new certificates")
	}
	check(t, echo(c))
	_, err = m.app(t.Context())
	check(t, err)
}

func (m *machine) logs(kind string) string {
	m.t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		m.people.mu.Lock()
		for _, e := range m.people.log {
			if e.Kind == kind {
				m.people.mu.Unlock()
				return e.Username + "|" + e.Computer + "|" + e.Device + "|" + e.Detail
			}
		}
		m.people.mu.Unlock()
		if time.Now().After(end) {
			kinds, _ := m.people.lines()
			m.t.Errorf("%s isn't in the log: %v", kind, kinds)
			return ""
		}
	}
}

// Every reason why a session can end has words for the log and the panel, also one that comes later.
func TestWordsOf(t *testing.T) {
	n := 0
	for _, f := range []string{"terminal/terminal.go", "reach/reach.go", "screen/screen.go"} {
		b, err := os.ReadFile("../../remote/" + f)
		check(t, err)
		for _, m := range regexp.MustCompile(`(?m)^(?:\t|const )Why\w+ += "([^"]+)"`).FindAllSubmatch(b, -1) {
			if n++; strings.Contains(wordsOf(string(m[1])), `"`) {
				t.Errorf("%s: no words for %q", f, m[1])
			}
		}
	}
	if n < 35 {
		t.Error("only so many reasons were found:", n)
	}
	if w := wordsOf(reach.ByApp + "a word that nobody knows"); w != `by the word of the app: "a word that nobody knows"` {
		t.Error(w)
	}
}
