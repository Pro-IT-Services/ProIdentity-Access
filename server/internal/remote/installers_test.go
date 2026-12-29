//go:build linux && lab

package remote

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/update"
	"proidentity/remote/update/updatetest"
)

// comes is a computer on which somebody has started an installer with this code and group. lost: it says that it was here before.
func (m *machine) comes(code string, group text.ID, computer string, lost ...bool) (*client.Device, string) {
	m.t.Helper()
	line, err := papers.LineCode(code, m.c.keys.server.MainKey, group)
	check(m.t, err)
	s, err := papers.JoinSettings("https://vpn.example.com", line, m.c.keys.server)
	check(m.t, err)
	d, err := client.NewDevice(s, computer, client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(m.t, err)
	d.LostKeys = len(lost) > 0
	said, err := d.Join()
	check(m.t, err)
	return d, said
}

// An installer brings computers onto the list of those that wait, up to its number and its end, and nothing more. Two people
// let them in at once.
func TestInstallers(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	group := boss.List.Groups[0].ID
	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	ask := m.panel(petra)
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: papers.NewID(), Computers: 3, Days: 7}, nil))
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: papers.MostComputers + 1, Days: 7}, nil))
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/installers", papers.NewInstaller{Group: group, Computers: 3, Days: 7}, nil))
	var i papers.Installer
	check(t, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: 3, Days: 7}, &i))

	first, said := m.comes(i.Code, group, "PC-01")
	if said != waiting {
		t.Fatal(said)
	}
	_, said2 := m.comes(i.Code, group, "PC-02")
	_, said3 := m.comes(i.Code, group, "pc-01")
	_, said4 := m.comes(i.Code, group, "PC-04")
	if got := []string{said2, said3, said4}; !slices.Equal(got, []string{waiting, waiting, papers.ResultCodeFull}) {
		t.Error("its number doesn't count:", got)
	}
	if said, err := first.Join(); err != nil || said != waiting {
		t.Error("the same computer again:", said, err)
	}
	if _, said := m.comes(i.Code, papers.NewID(), "PC-05"); said != papers.ResultUnknownCode {
		t.Error("another group:", said)
	}
	m.stop()
	m.start()
	boss = m.boss()
	ask = m.panel(petra)
	if _, said := m.comes(i.Code, group, "PC-06"); said != papers.ResultCodeFull {
		t.Error("after a new start:", said)
	}

	// The app sorts them, and one step lets in those that fit.
	var got []papers.WaitingDevice
	check(t, boss.Call("GET", "/v1/app/waiting", nil, &got))
	all := appside.Newcomers(*boss.List, group, got, nil)
	if len(all) != 3 || all[0].Name != "PC-02" && all[0].Apart != "" {
		t.Fatalf("%+v", all)
	}
	fit := slices.DeleteFunc(slices.Clone(all), func(n appside.Newcomer) bool { return n.Apart != "" && n.Apart != appside.ApartAddress }) // the test asks from 127.0.0.1
	if len(fit) != 1 || fit[0].Name != "PC-02" {
		t.Errorf("the two with the same name don't stand apart: %+v", all)
	}
	var entries []papers.Bytes
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) { entries, _ = appside.LetIn(c, group, fit) }, func(n *papers.NewStep) error { n.Devices = entries; return nil }))
	if d := m.c.device(func(d *device) bool { return d.Name == "PC-02" }); d == nil || d.State != accepted || d.entry.Compared {
		t.Errorf("%+v", d)
	}
	if said, err := first.Status(); err != nil || said != waiting {
		t.Error("another one came in with it:", said, err)
	}

	// The panel has ready lines, which lead to this server. The installer is the released file under another name.
	var list []papers.Installer
	check(t, ask("GET", "/installers", nil, &list))
	if len(list) != 1 || list[0].Used != 3 || list[0].GroupName != "Servers" || list[0].Files != nil {
		t.Errorf("without the agents: %+v", list)
	}
	refused(t, papers.CodeNoAgents, ask("GET", "/installers/"+i.ID.String()+"/windows", nil, nil))
	m.gives("0.9.3", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	check(t, ask("POST", "/joins", nil, nil)) // now this server knows under which address the panel is open
	check(t, ask("GET", "/installers", nil, &list))
	f := list[0].Files
	word, err := papers.WordOf(`C:\Downloads\` + f.Name)
	check(t, err)
	if address, code, err := papers.ReadWord(word); err != nil || address != "https://vpn.example.com" || !strings.HasPrefix(code, i.Code) || !strings.Contains(f.Unix, "'%s\\n' "+code+" | sudo") || !strings.Contains(f.Unix, " "+address+" -;") || f.Arguments != "JOIN="+word {
		t.Errorf("%+v %v", f, err)
	}
	r, err := http.Get(m.web(petra) + "/installers/" + i.ID.String() + "/windows")
	check(t, err)
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "the MSI" || !strings.Contains(r.Header.Get("Content-Disposition"), f.Name) {
		t.Errorf("%q %v", b, r.Header)
	}

	// After its end only a computer that has lost its keys comes with it, and after "Stop" none.
	m.c.installers.List[0].Until = time.Now().Unix() - 1
	if _, said := m.comes(i.Code, group, "PC-07"); said != papers.ResultCodeEnded {
		t.Error("after the end:", said)
	}
	back, _ := m.comes(i.Code, group, "PC-02")
	back.LostKeys = true
	if said, err := back.Join(); err != nil || said != waiting {
		t.Error("it has lost its keys:", said, err)
	}
	for n := range mostLost { // it is only their word
		m.c.setup.Agents = append(m.c.setup.Agents, &device{ID: papers.NewID(), State: waiting, sum: text.Hash{byte(n), 9}, LastSeen: time.Now().Unix(), Lost: i.ID})
	}
	again, _ := m.comes(i.Code, group, "PC-08")
	again.LostKeys = true
	if said, err := again.Join(); err != nil || said != papers.ResultCodeFull {
		t.Error("as many as somebody likes:", said, err)
	}
	if said, err := back.Join(); err != nil || said != waiting {
		t.Error("one that waits already:", said, err)
	}
	back.LostKeys = false
	if _, err := back.Join(); err != nil || m.c.device(func(d *device) bool { return d.Lost == i.ID && d.Keys != nil }) == nil {
		t.Error("it takes its word back, and with it the mark:", err)
	}
	m.c.setup.Agents = slices.DeleteFunc(m.c.setup.Agents, func(d *device) bool { return d.sum[1] == 9 && d.Keys == nil })
	check(t, boss.Call("POST", "/v1/app/installers/"+i.ID.String()+"/stop", nil, nil))
	back, _ = m.comes(i.Code, group, "PC-01")
	back.LostKeys = true
	if said, err := back.Join(); err != nil || said != papers.ResultUnknownCode {
		t.Error("it was stopped:", said, err)
	}
	// Whoever has a copy can't use it up without end by coming and going, whatever he says about lost keys.
	check(t, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: 1, Days: 7}, &i))
	used := func() int { return len(m.c.installers.List[len(m.c.installers.List)-1].Seen) }
	d, _ := m.comes(i.Code, group, "PC-10")
	if used() != 1 {
		t.Error("a computer that waits takes no place")
	}
	if check(t, d.Gone()); used() != 0 {
		t.Error("one that has gone keeps its place")
	}
	if _, said := m.comes(i.Code, group, "PC-11", true); said != waiting || used() != 0 {
		t.Error("lost keys:", said, used())
	}
	if _, said := m.comes(i.Code, group, "PC-12"); said != waiting {
		t.Error("a real one:", said)
	}
	if m.logs(installerMade) == "" || m.logs(installerStopped) == "" {
		t.Error("the log doesn't say it")
	}
}

// Whoever is signed in to the app may add the own computer, if somebody has said so.
func TestOwnComputer(t *testing.T) {
	m := startAll(t)
	m.gives("0.9.3", nil)
	boss := m.boss()
	group := boss.List.Groups[0].ID
	ask := func(who remotehook.Caller, x *papers.Own) error {
		return client.Call(http.DefaultClient, "GET", m.web(who)+"/own", nil, x)
	}
	check(t, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: 2, Days: 7}, nil))
	refused(t, papers.CodeNotFound, ask(m.who("u7"), nil))
	var i papers.Installer
	check(t, boss.Call("POST", "/v1/app/installers", papers.NewInstaller{Group: group, Computers: 2, Days: 7, Own: true}, &i))
	var x papers.Own
	check(t, ask(m.who("u7"), &x))
	if x.Code != i.Code || x.Group != group || x.Server.MainKey != m.c.keys.server.MainKey {
		t.Errorf("%+v", x)
	}
	refused(t, papers.CodeNotFound, ask(remotehook.Caller{Person: "u7"}, nil)) // in a browser
}

// A new version goes to a few first. If one of them goes back, nobody else gets it before a person says so.
func TestRollout(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	told := m.tells()
	m.gives("0.9.3", nil)
	one, two := m.joined("one"), m.joined("two")
	check(t, m.add(one.Code(), "ONE"))
	check(t, m.add(two.Code(), "TWO"))
	offered := func(d *client.Device, version string, back *text.WentBack) *text.Offer {
		t.Helper()
		o, err := d.Update(version, back)
		check(t, err)
		return o
	}
	if offered(m.joined("three"), "0.9.2", nil) != nil {
		t.Error("a device that waits gets an update")
	}
	if offered(one, "0.9.3", nil) != nil {
		t.Error("it has this version already")
	}
	o := offered(one, "0.9.2", nil)
	if o == nil || o.Now || o.Hours != nil {
		t.Fatalf("%+v", o)
	}
	if r, err := updatetest.Keys(t).CheckAgent(o.Release, string(o.Signatures)); err != nil || r.Version != "0.9.3" {
		t.Error(r, err)
	}
	if offered(two, "0.9.2", nil) != nil {
		t.Error("all get it at once")
	}
	group := boss.List.Groups[0].ID
	check(t, boss.Call("POST", "/v1/app/updates", papers.SetUpdates{Groups: []papers.UpdateGroup{{Group: group, Test: true, From: 22, To: 5}}}, nil))
	refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/updates", papers.SetUpdates{Groups: []papers.UpdateGroup{{Group: group, From: 24}}}, nil))
	if o := offered(two, "0.9.2", nil); o == nil || o.Hours == nil || *o.Hours != (text.Hours{From: 22, To: 5}) {
		t.Errorf("the test group: %+v", o)
	}
	check(t, boss.Call("POST", "/v1/app/updates", papers.SetUpdates{Groups: []papers.UpdateGroup{{Group: group}}}, nil))

	back := &text.WentBack{Version: "0.9.3", Why: update.WhyCrashed, At: uint64(time.Now().Unix())}
	offered(one, "0.9.2", back)
	if s := told.one(t, "The new version of the agent"); !strings.Contains(s, "ONE") || !strings.Contains(m.logs(papers.AlertBack), "ONE") {
		t.Error(s)
	}
	late := m.joined("four")
	check(t, m.add(late.Code(), "FOUR"))
	if offered(late, "0.9.2", nil) != nil {
		t.Error("it goes on after one went back")
	}
	var x papers.Updates
	check(t, boss.Call("GET", "/v1/app/updates", nil, &x))
	if x.State != update.Stopped || x.Stopped != "ONE" || x.Version != "0.9.3" || len(x.Devices) != 3 || x.Devices[1].Back == nil || x.Devices[1].Version != "0.9.2" {
		t.Errorf("%+v", x)
	}
	m.stop()
	m.start()
	boss = m.boss()
	m.gives("0.9.3", nil)
	ask := m.panel(remotehook.Caller{Person: "u9", Username: "petra", Admin: true})
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/updates", papers.SetUpdates{Now: true}, nil))
	check(t, ask("GET", "/updates", nil, &x))
	if x.State != update.Stopped {
		t.Error("after a new start it goes on by itself:", x.State)
	}
	check(t, ask("POST", "/updates", papers.SetUpdates{Now: true}, nil))
	late.Ask = client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask")
	if o := offered(late, "0.9.2", nil); o == nil || !o.Now {
		t.Errorf("now, to all: %+v", o)
	}
	if _, err := late.Update("0.9.2; rm", nil); err == nil {
		t.Error("something else than a version is noted")
	}
	// A new version of the server begins again with a few.
	m.gives("0.9.4", nil)
	if m.c.agents.Rollout.State != update.Testing || m.c.agents.Rollout.Now {
		t.Errorf("%+v", m.c.agents.Rollout)
	}
}

// The last word of an agent that somebody takes away, and the signed steps for one that wasn't connected when it was taken out.
func TestGoneAndSteps(t *testing.T) {
	m := startAll(t)
	d := m.connected("ONE")
	url := m.web(bernd) + "/agent/steps"
	if p, err := d.Steps(url); err != nil || len(p.Steps) == 0 {
		t.Error("a device that is in gets no steps:", err)
	}
	m.until("it works", func() bool { return m.c.works() })
	if a, err := d.State(); err != nil || !a.Works {
		t.Error(a, err)
	}
	w := m.joined("two")
	_, err := w.Steps(url)
	refused(t, papers.CodeNotAllowed, err) // whoever has an installer would read all names
	_, err = m.stranger().Steps(url)
	refused(t, papers.CodeNotAllowed, err)
	check(t, w.Gone())
	if n := m.c.waits(); n != 0 {
		t.Error(n, "still wait")
	}
	check(t, d.Gone())
	check(t, d.Gone())
	if l := m.logs(deviceGone); strings.Count(l, "ONE") != 1 {
		t.Error(l)
	}
	if e := m.c.device(func(d *device) bool { return d.Name == "ONE" }); e.State != accepted {
		t.Error("a device has taken itself out of the list")
	}
	sum := m.c.device(func(d *device) bool { return d.Name == "ONE" }).sum
	m.takeOut("ONE")
	out := m.c.list.Number
	check(t, m.boss().Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Groups = []text.AccessGroup{{ID: papers.NewID(), Name: "Later"}}
	}, nil))
	p, err := d.Steps(url)
	check(t, err)
	var l *access.List
	for _, s := range p.Steps {
		next, _, err := access.Next(m.c.keys.server.MainKey, l, s)
		check(t, err)
		l = &next
	}
	if l == nil || l.Number != out || slices.ContainsFunc(l.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == sum }) {
		t.Errorf("the steps don't end with the one that has taken it out: %+v", l)
	}
	m.c.mu.Lock()
	m.c.relay.heard = time.Now().Add(-time.Minute)
	if m.c.works() {
		t.Error("the relay has said nothing for a minute, and everything works")
	}
	m.c.mu.Unlock()
}

// stranger is a device that has never asked here.
func (m *machine) stranger() *client.Device {
	d, err := client.NewDevice(m.line(), "stranger", nil)
	check(m.t, err)
	return d
}

// disk is a small one for the recordings of a server, with some that have been there for a while. The free space is what
// the system says.
func (m *machine) disk(size string) *recordings {
	m.t.Helper()
	folder := m.t.TempDir()
	check(m.t, unix.Mount("tmpfs", folder, "tmpfs", 0, "size="+size))
	m.t.Cleanup(func() { _ = unix.Unmount(folder, unix.MNT_DETACH) })
	before, enough, more := minFree, enoughFree, aside
	minFree, enoughFree, aside = 5<<20, 6<<20, 2<<20
	m.t.Cleanup(func() { minFree, enoughFree, aside = before, enough, more })
	m.c.recordings = openRecordings(folder)
	check(m.t, errors.Join(os.Mkdir(filepath.Join(folder, "recordings"), 0o700), os.Mkdir(filepath.Join(folder, "halves"), 0o700)))
	return m.c.recordings
}

// keeps puts a finished recording of 1 MB there, so many days old.
func (r *recordings) keeps(t *testing.T, agent text.ID, days int) text.ID {
	t.Helper()
	id, at := papers.NewID(), time.Now().AddDate(0, 0, -days).Unix()
	a := about{Ended: true, Got: at, Recording: papers.Recording{Session: id, Agent: agent, Device: agent.String()[:2], Username: "anna", Began: at, Until: at, Size: 1 << 20}}
	x := &stored{}
	check(t, errors.Join(os.WriteFile(r.pieces(id), make([]byte, 1<<20), 0o600), os.WriteFile(r.half(id), make([]byte, 32), 0o600), r.write(x, a)))
	r.all[id] = x
	return id
}

// The server always keeps space free. The oldest finished recordings go first, and those of a device that floods it before others.
func TestMakeRoom(t *testing.T) {
	m := startAll(t)
	told := m.tells()
	r := m.disk("20m")
	one, two := text.ID{1}, text.ID{2}
	var ids []text.ID
	for day := range 16 { // the first one is the oldest. Both devices have as many
		ids = append(ids, r.keeps(t, []text.ID{one, two}[day%2], 60-day))
	}
	running := ids[0]
	m.c.mu.Lock()
	m.c.sessions[running] = &session{runs: true}
	m.c.mu.Unlock()
	check(t, m.c.makeRoom(two))
	left := r.facts()
	if len(left) < 12 || len(left) > 14 || r.of(running) == nil || r.of(ids[1]) != nil || r.of(ids[15]) == nil {
		t.Errorf("%d are left, or others than the newest", len(left))
	}
	if _, err := os.Stat(r.half(ids[1])); err == nil {
		t.Error("the half of a deleted one is there")
	}
	if s := told.one(t, "Recordings were deleted"); !strings.Contains(s, "recordings before") {
		t.Error(s)
	}
	if l := r.clearedList(); !slices.Contains(l, ids[1]) || slices.Contains(l, ids[15]) {
		t.Error("the app can't tell them from missing ones:", l)
	}
	if again := openRecordings(r.folder); again.of(ids[1]) != nil {
		t.Error("it is back after a new start")
	}

	// One device floods the server: its own go, although others are older, and whoever asks.
	r = m.disk("20m")
	old := r.keeps(t, two, 80)
	for day := range 16 {
		r.keeps(t, one, 20-day)
	}
	check(t, m.c.makeRoom(two))
	if r.of(old) == nil {
		t.Error("it wipes out the recordings of others")
	}
	// It has only running ones, which nobody deletes. Then its pieces stay with it, and it stops early enough that others have room.
	r = m.disk("20m")
	old = r.keeps(t, two, 80)
	for range 14 {
		id := r.keeps(t, one, 1)
		m.c.mu.Lock()
		m.c.sessions[id] = &session{runs: true}
		m.c.mu.Unlock()
	}
	if err := m.c.makeRoom(one); err != errFull || r.of(old) == nil {
		t.Error("it goes on:", err)
	}
	r.keeps(t, two, 1)
	check(t, errors.Join(r.delete(old), m.c.makeRoom(two)))

	// Something else fills the disk: nothing is left to delete, and the devices keep their pieces.
	r = m.disk("20m")
	r.keeps(t, one, 10)
	check(t, os.WriteFile(filepath.Join(r.folder, "else"), make([]byte, 17<<20), 0o600))
	if err := m.c.makeRoom(one); err != errFull || len(r.facts()) != 0 {
		t.Error(err, len(r.facts()))
	}
	m.c.mu.Lock()
	clear(m.c.sessions)
	m.c.mu.Unlock()
}
