//go:build linux && lab

package remote

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/access"
	"proidentity/remote/agent"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/agent/through"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/sign"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

const (
	switchAddress = "192.0.2.7"
	secondAddress = "2001:db8::7" // of the same switch
)

// between is a device with our agent that finds a switch behind itself: a web page and an SSH server.
func (m *machine) between(name string) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>Switch</title>") }))
	m.t.Cleanup(page.Close)
	other := &faketarget.Server{Shell: echoLines, Host: []ssh.Signer{faketarget.NewKey()}, User: "alice", Password: "secret"}
	own := &faketarget.Server{Shell: echoLines, Host: []ssh.Signer{faketarget.NewKey()}, User: "alice", Password: "secret"}
	m.runsAs(name, func(a *agent.Agent) {
		a.SSH, a.HostKeys = own.Dial, own.Host
		a.Through = func(server []netip.Addr) through.Dialer {
			d := through.New(server)
			d.Own = func() ([]netip.Addr, error) { return nil, nil }
			d.Connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
				switch to.String() {
				case switchAddress + ":80", "[" + secondAddress + "]:80":
					return (&net.Dialer{}).DialContext(ctx, "tcp", page.Listener.Addr().String())
				case switchAddress + ":22", "[" + secondAddress + "]:22":
					return other.Dial(ctx)
				}
				return nil, errors.New("connection refused")
			}
			return d
		}
	})
}

func aSwitch(group text.ID) text.AccessTarget {
	return text.AccessTarget{Name: "SWITCH-3", Group: group, Address: switchAddress, Web: []uint64{80}, SSH: 22}
}

func (m *machine) page(v *client.App, name string) (*reachSession, error) {
	d := m.find(v, name)
	s := &reachSession{ended: make(chan error, 1)}
	x, err := v.Page(m.t.Context(), d, func([]string) {}, func() {})
	if err != nil {
		return nil, err
	}
	s.close, s.dial = x.Close, x.Dial
	check(m.t, x.Picture(screen.Picture{Number: 1, Width: 8, Height: 8, First: true, Last: true, Data: []byte{1}}))
	go func() { s.ended <- x.Run() }()
	return s, nil
}

type reachSession struct {
	close func() error
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
	ended chan error
}

// A switch is added with one touch and used by somebody who has rights only on its group: page, terminal,
// list, live view, log and recording name it, and the device in between.
func TestTargets(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	m.between("SRV-TWO")
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(dora, false, text.SessionTerminal, text.SessionWatch, text.SessionWeb) // on the servers only
	m.lets(carla, false)
	switches := text.AccessGroup{ID: papers.NewID(), Name: "Switches"}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{switches}
		c.Grants = []text.AccessGrant{{Who: access.PersonName("u3"), Group: switches.ID, Kinds: []string{text.SessionTerminal, text.SessionWeb}}}
	}, nil))
	one := m.find(boss, "SRV-ONE")
	id, found, err := boss.Reach(t.Context(), one, aSwitch(switches.ID), true)
	check(t, err)
	if found.Address != switchAddress || len(found.Web) != 1 || found.SSH == nil {
		t.Errorf("found %+v", found)
	}
	if l := m.lastLog(accessChanged); l != "was found at 192.0.2.7: web page on port 80 without encryption, SSH" {
		t.Error(l)
	}

	mine := aSwitch(switches.ID)
	own, err := ownAddresses()
	check(t, err)
	mine.Name, mine.Address = "OUR SERVER", own[0].String() // the device can't know this one by itself
	ours, _, err := boss.Reach(t.Context(), one, mine, true)
	if err == nil || err.Error() != papers.LookOwn {
		t.Errorf("our server at %s: %v", mine.Address, err)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Gone = []string{access.DeviceName(m.c.access.target(func(t access.Target) bool { return t.ID == ours }).Stands.Keys)}
	}, nil))

	// Once more under another name: as long as the first one isn't critical. Then both are, or none.
	twin := aSwitch(switches.ID)
	twin.Name = "SWITCH-AGAIN"
	other, _, err := boss.Reach(t.Context(), one, twin, true)
	check(t, err)
	critical := func(others int, ids ...text.ID) error {
		return boss.Change(t.Context(), func(c *text.ApprovalAccess) {
			for _, id := range ids {
				x := m.c.access.target(func(t access.Target) bool { return t.ID == id })
				c.Critical = append(c.Critical, x.Mark(uint64(others)))
			}
		}, nil)
	}
	refused(t, papers.CodeInvalid, critical(1, id))
	check(t, critical(1, id, other))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Gone = []string{access.DeviceName(m.c.access.target(func(t access.Target) bool { return t.ID == other }).Stands.Keys)}
	}, nil))
	twin.ID = text.ID{}
	_, _, err = boss.Reach(t.Context(), one, twin, true)
	refused(t, papers.CodeInvalid, err)
	// The second address of the switch: what was found there says that it is the same one, so it doesn't count without the mark.
	twin.Name, twin.Address = "PRINTER-9", secondAddress
	other, _, err = boss.Reach(t.Context(), one, twin, true)
	refused(t, papers.CodeInvalid, err)
	if x := m.c.access.target(func(t access.Target) bool { return t.ID == other }); x == nil || x.Found != nil {
		t.Errorf("%+v", x)
	}
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Gone = []string{access.DeviceName(m.c.access.target(func(t access.Target) bool { return t.ID == other }).Stands.Keys)}
	}, nil))
	check(t, critical(0, id))

	list, err := carla.Devices()
	check(t, err)
	// She sees the switch, and the device that reaches it, because her app connects to that one.
	if len(list) != 2 || list[0].Name != "SRV-ONE" || list[1].ID != id || list[1].Through != one.ID || !list[1].Connected || carla.Target(list[1]).Found == nil {
		t.Errorf("carla sees %+v", list)
	}
	_, err = m.page(dora, "SRV-ONE")
	if err == nil {
		t.Error("a page of a device with our agent")
	}
	_, err = dora.AsksFor(m.find(boss, "SRV-ONE"), text.SessionWeb, nil)
	refused(t, papers.CodeInvalid, err)
	for _, kind := range []string{text.SessionWeb, text.SessionTerminal} { // as if it weren't there
		refused(t, papers.CodeNotFound, dora.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: id, Kind: kind}, nil))
	}
	refused(t, papers.CodeNotFound, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: one.ID, Kind: text.SessionTerminal}, nil))

	for name, n := range map[string]int{"SRV-ONE": 1, "SRV-TWO": 0} { // a device hears only of those that it reaches
		var said papers.DeviceAccess
		w := httptest.NewRecorder()
		calls, ask := m.c.calls(link.Identity{Role: link.Agent, ID: m.find(boss, name).ID}), httptest.NewRequest("GET", "/v1/agent/access", nil)
		calls.ServeHTTP(w, ask)
		if err := json.Unmarshal(w.Body.Bytes(), &said); err != nil || len(said.Targets) != n || !slices.Equal(said.Server, own) {
			t.Errorf("%s hears of %+v, %v", name, said, err)
		}
		interfaceAddresses = func() ([]net.Addr, error) { return nil, errors.New("not now") }
		w = httptest.NewRecorder()
		calls.ServeHTTP(w, ask)
		if interfaceAddresses = net.InterfaceAddrs; w.Code != http.StatusInternalServerError {
			t.Errorf("a server that doesn't know its addresses says %d %s", w.Code, w.Body)
		}
	}

	page, err := m.page(carla, "SWITCH-3")
	check(t, err)
	h := &http.Client{Transport: &http.Transport{DialContext: page.dial}}
	r, err := h.Get("http://" + switchAddress + "/")
	check(t, err)
	if b, _ := io.ReadAll(r.Body); !strings.Contains(string(b), "Switch") {
		t.Errorf("the page says %q", b)
	}
	run := m.runs(boss, 1)[0]
	if run.Kind != text.SessionWeb || run.Agent != id || run.Device != "SWITCH-3" || run.Through != "SRV-ONE" {
		t.Errorf("%+v", run)
	}
	if l := m.logs(sessionApproved); !strings.HasPrefix(l, "carla|PC-CARLA|SWITCH-3|the web page, approved with the security key ") {
		t.Error(l)
	}
	m.runs(dora, 0) // she may watch only the server
	refused(t, papers.CodeNotFound, dora.Call("POST", "/v1/app/sessions", papers.AskSession{Kind: text.SessionWatch, Watch: run.Session}, nil))
	check(t, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
	if e, ok := errors.AsType[*terminal.Ended](<-page.ended); !ok || e.Why != terminal.WhyEnded || e.Detail != "somebody" {
		t.Error(e)
	}
	rec := m.complete(boss, run.Session).Recordings[0]
	if rec.Device != "SWITCH-3" || rec.Through != "SRV-ONE" || rec.Agent != one.ID || rec.Kind != text.SessionWeb {
		t.Errorf("%+v", rec)
	}

	d := m.find(carla, "SWITCH-3")
	keys, err := carla.KeysOf(d)
	check(t, err)
	c, err := carla.Open(t.Context(), d)
	check(t, err)
	x, err := terminal.Connect(c, terminal.Options{Device: keys, Other: carla.Target(d).Found.SSH, User: "alice", Cols: 80, Rows: 24, Watched: func([]string) {}, Password: func() ([]byte, error) { return []byte("secret"), nil }})
	check(t, err)
	says(t, x, "hello")
	run = m.runs(boss, 1)[0]
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { // the boss may watch it
		c.Grants = []text.AccessGrant{{Who: access.PersonName(boss.Person), Group: switches.ID, Kinds: []string{text.SessionWatch}}}
	}, nil))
	w, err := boss.Watch(t.Context(), m.find(boss, "SWITCH-3"), run.Session)
	check(t, err)
	for seen := ""; !strings.Contains(seen, "you: hello"); {
		e, err := w.Receive()
		check(t, err)
		if e.Kind == recording.Output {
			seen += string(e.Data)
		}
	}

	// All of it survives a new start. Then the switch goes, and SRV-ONE can go only with what it reaches.
	r2, newest, err := readRights(m.host().State, m.c.working())
	if err != nil || len(r2.targets) != 1 || r2.targets[0].Found == nil || newest.Number != m.c.list.Number {
		t.Errorf("%+v, %v", r2.targets, err)
	}
	sum := carla.Target(d).Through
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(sum)} }, nil))
	says(t, x, "still there")
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(carla.Target(d).Stands.Keys)} }, nil))
	reads(t, x, terminal.WhyWithdrawn, "removed or changed")
	if list, err := carla.Devices(); err != nil || len(list) != 0 {
		t.Errorf("carla still sees %+v, %v", list, err)
	}
	m.takeOut("SRV-ONE")
}

// A switch is marked as critical before anybody has looked there, and is then found to be the same as an ordinary entry. That
// one opens nothing any more (package agent), but it doesn't hold up other changes, such as taking somebody out.
func TestCriticalFoundLater(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal)
	one := m.find(boss, "SRV-ONE")
	_, _, err := boss.Reach(t.Context(), one, aSwitch(boss.List.Groups[0].ID), true)
	check(t, err)
	keys, err := text.Read[text.KeyAgent](one.Keys)
	check(t, err)
	v := aSwitch(boss.List.Groups[0].ID)
	v.Name, v.Address, v.MainKey = "DB", secondAddress, boss.List.MainKey
	v.Through, err = text.Sum(keys)
	check(t, err)
	x, err := appside.NewTarget(v)
	check(t, err)
	entry, err := text.Bytes(x.AccessTarget)
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Devices, c.Critical = []text.AccessDeviceHash{x.Stands}, []text.AccessCritical{x.Mark(1)}
	}, func(n *papers.NewStep) error { n.Targets = []papers.Bytes{entry}; return nil }))
	var seen papers.Seen
	check(t, boss.Call("POST", "/v1/app/targets/"+x.ID.String()+"/look", nil, &seen))
	_, err = x.Saw(*seen.Seen, keys)
	check(t, err)
	found, err := x.Finish(true)
	check(t, err)
	check(t, boss.Call("POST", "/v1/app/targets/"+x.ID.String()+"/found", found, nil))
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName("u3")} }, nil))
	twin := aSwitch(boss.List.Groups[0].ID)
	twin.Name = "SWITCH-4"
	_, _, err = boss.Reach(t.Context(), one, twin, true)
	refused(t, papers.CodeInvalid, err)
}

// What was found counts once, and only as the app of whoever has added it has made it fast. The server
// looks at nothing that isn't in the list, for nobody who may not confirm, and one at a time.
func TestTargetIsFast(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal, text.SessionWeb)
	group, one := boss.List.Groups[0].ID, m.find(boss, "SRV-ONE")
	path := func(id text.ID, what string) string { return "/v1/app/targets/" + id.String() + "/" + what }

	id, _, err := boss.Reach(t.Context(), one, text.AccessTarget{Name: "nobody there", Group: group, Address: "192.0.2.9", Web: []uint64{80}}, true)
	if err == nil || err.Error() != papers.LookNoAnswer {
		t.Error(err)
	}
	_, err = boss.AsksFor(m.find(boss, "nobody there"), text.SessionWeb, nil)
	refused(t, papers.CodeInvalid, err)
	refused(t, papers.CodeNotAllowed, carla.Call("POST", path(id, "look"), nil, nil))
	refused(t, papers.CodeNotAllowed, carla.Call("POST", path(id, "found"), text.Signed{}, nil))
	refused(t, papers.CodeNotFound, boss.Call("POST", path(papers.NewID(), "look"), nil, nil))
	d := m.c.device(func(d *device) bool { return d.Name == "SRV-ONE" })
	if code := m.says(d, "POST", "/v1/agent/look", []byte(`{"target":"`+id.String()+`","why":"no-answer"}`)); code != http.StatusNotFound {
		t.Error("an answer that nobody has asked for:", code)
	}
	for why, want := range map[string]int{papers.LookNoName: http.StatusNoContent, papers.LookOwn: http.StatusNoContent, papers.LookNoNLA: http.StatusNoContent, papers.LookNoAnswer: http.StatusNoContent, "because": http.StatusBadRequest, "": http.StatusBadRequest} {
		m.c.mu.Lock()
		m.c.looks[d.ID] = &look{id, make(chan papers.Seen, 1)}
		m.c.mu.Unlock()
		if code := m.says(d, "POST", "/v1/agent/look", []byte(`{"target":"`+id.String()+`","why":"`+why+`"}`)); code != want {
			t.Errorf("the answer %q: %d", why, code)
		}
	}
	m.c.mu.Lock()
	delete(m.c.looks, d.ID)
	m.c.mu.Unlock()

	if p := m.c.panelDevices().Devices; len(p) != 2 || p[0].Through != "SRV-ONE" || p[0].Address != "192.0.2.9" || !strings.Contains(p[0].Trouble, "Nothing was found") {
		t.Errorf("the panel shows %+v", p)
	}

	// Only the key that the app has made for this entry can say what was found.
	a := boss.List.Devices[len(boss.List.Devices)-1]
	other, err := sign.NewKey()
	check(t, err)
	signs := func(k sign.Key, f text.Found) (text.Signed, error) { // only the device in between checks Seen
		seen, err := k.Sign(text.LinkSeen{MainKey: boss.List.MainKey, Agent: d.sum, Found: f})
		check(t, err)
		return k.Sign(text.AccessFound{Found: f, Seen: seen})
	}
	false_, err := signs(other, text.Found{Entry: a.Entry, Address: "192.0.2.9", Web: []text.FoundWeb{{Port: 80}}})
	check(t, err)
	refused(t, papers.CodeInvalid, boss.Call("POST", path(id, "found"), false_, nil))

	// Once more at the right address: the same device, with a new entry and a new key.
	v := aSwitch(group)
	v.ID = id
	again, _, err := boss.Reach(t.Context(), one, v, true)
	if err != nil || again != id || len(m.c.access.targets) != 1 {
		t.Fatal(err, again, m.c.access.targets)
	}
	refused(t, papers.CodeInvalid, boss.Call("POST", path(id, "look"), nil, nil))
	refused(t, papers.CodeInvalid, boss.Call("POST", path(id, "found"), false_, nil))
	page, err := m.page(carla, "SWITCH-3")
	check(t, err)
	m.runs(boss, 1)
	_, _, err = boss.Reach(t.Context(), one, v, true) // confirmed anew, so nothing that was found before counts
	check(t, err)
	if e, ok := errors.AsType[*terminal.Ended](<-page.ended); !ok || e.Why != terminal.WhyWithdrawn {
		t.Error(e)
	}

	// A hacked app has kept the key and signs twice. Only the first one counts.
	key, err := sign.NewKey()
	check(t, err)
	mine := aSwitch(group)
	mine.ID, mine.Name, mine.MainKey, mine.Through = papers.NewID(), "SWITCH-5", boss.List.MainKey, d.sum
	mine.Finder, err = key.Public()
	check(t, err)
	stands, err := access.TargetHash(mine)
	check(t, err)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{stands} }, func(n *papers.NewStep) error {
		b, err := text.Bytes(mine)
		n.Targets = []papers.Bytes{b}
		return err
	}))
	file := filepath.Join(m.c.host.State, fileAccess)
	for host := range byte(2) {
		f, err := signs(key, text.Found{Entry: stands.Entry, Address: switchAddress, SSH: &text.FoundSSH{HostKey: []byte{host}}})
		check(t, err)
		if host == 0 { // it can't be saved, so nobody hears that it was
			check(t, errors.Join(os.Rename(file, file+".old"), os.MkdirAll(filepath.Join(file, "in the way"), 0o700)))
			if err := boss.Call("POST", path(mine.ID, "found"), f, nil); err == nil {
				t.Error("nothing was saved, and the app hears that all is well")
			}
			check(t, errors.Join(os.RemoveAll(file), os.Rename(file+".old", file)))
		}
		if err := boss.Call("POST", path(mine.ID, "found"), f, nil); host == 0 {
			check(t, err)
		} else {
			refused(t, papers.CodeInvalid, err)
		}
	}
	if x := m.c.access.target(func(t access.Target) bool { return t.ID == mine.ID }); x.Found.SSH.HostKey[0] != 0 {
		t.Error("the second one counts")
	}

	// Names stand once, and what reaches a device has to be there.
	v.ID, v.Name = text.ID{}, "srv-one"
	_, _, err = boss.Reach(t.Context(), one, v, true)
	refused(t, papers.CodeInvalid, err)
	v.Name, v.Through = "SWITCH-4", text.Hash{1}
	v.MainKey = boss.List.MainKey
	x, err := appside.NewTarget(v)
	check(t, err)
	entry, err := text.Bytes(x.AccessTarget)
	check(t, err)
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{x.Stands} }, func(n *papers.NewStep) error {
		n.Targets = []papers.Bytes{entry}
		return nil
	}))
	refused(t, papers.CodeInvalid, boss.Change(t.Context(), func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{x.Stands} }, nil))
}
