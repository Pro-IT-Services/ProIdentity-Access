package remote

import (
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/update"
	"wg-client/internal/remote/browse"
)

// The installer is the file that we have released, and it leads to the server that this app knows, whatever the server says.
func TestInstallers(t *testing.T) {
	s := newStandIn(t)
	s.release("0.9.3", "0.9.1", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	a := s.app(t, "anna")
	group := must(a.Devices()).Groups[0].ID
	if _, err := a.NewInstaller("nothing", 3, 7, false, false); code(err) != codeRequest {
		t.Error(err)
	}
	if _, err := a.NewInstaller(group, papers.MostComputers+1, 7, false, false); code(err) != codeRequest {
		t.Error(err)
	}
	i, err := a.NewInstaller(group, 3, 7, true, false)
	if err != nil || i.Group != "Servers" || !i.Works || !i.Own || i.Computers != 3 {
		t.Fatalf("%+v %v", i, err)
	}
	l, err := a.InstallerLines(i.ID)
	if err != nil {
		t.Fatal(err)
	}
	word := must(papers.WordOf(l.Name))
	at, line, err := papers.ReadWord(word)
	if err != nil || at != address || !strings.Contains(l.Unix, " "+line+" | sudo") || !strings.Contains(l.Unix, " "+address+" -;") || l.Arguments != "JOIN="+word || !strings.Contains(l.Script, l.Name) {
		t.Errorf("%+v %v", l, err)
	}
	if x, err := papers.JoinSettings(at, line, s.Server.Server); err != nil || x.Secret == nil {
		t.Error("it doesn't lead to this server, or has no secret:", err)
	}
	if again := must(a.InstallerLines(i.ID)); again != l {
		t.Error("each time another secret:", again)
	}
	if _, err := papers.JoinSettings(at, line, newStandIn(t).Server.Server); err == nil {
		t.Error("another main key passes")
	}

	folder := t.TempDir()
	asked := ""
	a.Service.host.SaveFile = func(name string) (string, error) { asked = name; return filepath.Join(folder, "renamed.msi"), nil }
	path, err := a.SaveInstaller(i.ID)
	if err != nil || filepath.Base(path) != l.Name || asked != l.Name || string(must(os.ReadFile(path))) != "the MSI" {
		t.Errorf("%q, asked %q: %v", path, asked, err)
	}
	os.Remove(path)
	// A hacked server gives out something else: nothing of it is there afterwards.
	file := filepath.Join(s.agents.folder, "agent-0.9.3-windows-amd64-setup")
	if err := os.WriteFile(file, []byte("the MSJ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SaveInstaller(i.ID); code(err) != codeNotOurs {
		t.Error("another program:", err)
	}
	if left := must(os.ReadDir(folder)); len(left) != 0 {
		t.Error("it is there:", left)
	}
	s.release("0.9.4", "0.9.3", nil)
	if err := os.WriteFile(filepath.Join(s.agents.folder, update.FileText), []byte(strings.Replace(string(s.agents.signs().Release), "0.9.4", "0.9.5", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.InstallerLines(i.ID); code(err) != codeNotOurs {
		t.Error("another text than the one that was signed:", err)
	}
	// An older one with a known hole, although it is ours.
	s.release("0.9.4", "0.9.3", nil)
	if _, err := a.InstallerLines(i.ID); err != nil {
		t.Fatal(err)
	}
	s.release("0.9.3", "0.0.0", nil) // it may run, but this app has seen a newer one
	if _, err := a.InstallerLines(i.ID); code(err) != codeOldAgent {
		t.Error("an old one:", err)
	}
	if _, err := a.NewLine(); code(err) != codeOldAgent {
		t.Error("an old one, in the line for one device:", err)
	}
	if err := a.StopInstaller(i.ID); err != nil {
		t.Fatal(err)
	}
	if x := must(a.Installers()); len(x) != 1 || !x[0].Stopped || x[0].Works {
		t.Errorf("%+v", x)
	}
}

// Many computers with one touch each of two people. Both see names, users and addresses, and what doesn't fit isn't among them.
func TestLetInMany(t *testing.T) {
	s, a, jana := twoAdmins(t)
	group := s.list.Groups[0].ID
	s.add("SRV-DB01", "db01", "", true)
	jana.yes(t)
	code1 := papers.NewJoinCode()
	s.comes("PC-02", `EXAMPLE\anna`, "192.168.1.22", code1, group, nil)
	s.comes("PC-01", "", "192.168.1.21", code1, group, nil)
	s.comes("srv-db01", "", "192.168.1.23", code1, group, nil)
	s.comes("PC-04", "", "198.51.100.4", code1, group, nil)
	s.comes("PC-05", "", "192.168.1.25", code1, papers.NewID(), nil)
	s.comes("PC-06", "", "192.168.1.26", code1, group, func(q *text.QuestionJoin) { q.LostKeys = true })
	s.comes("PC-07", "", "192.168.1.27", code1, group, func(q *text.QuestionJoin) { q.Group = nil })
	x := must(a.Devices())
	if len(x.Arrived) != 1 || x.Arrived[0].Group != "Servers" {
		t.Fatalf("%+v", x.Arrived)
	}
	list := x.Arrived[0].List
	names := func(list []Newcomer) (out []string) {
		for _, n := range list {
			out = append(out, n.Name)
		}
		return out
	}
	if !slices.Equal(names(list), []string{"PC-01", "PC-02", "PC-04"}) || list[1].User != `EXAMPLE\anna` || list[1].Address != "192.168.1.22" || list[0].Outside || !list[2].Outside {
		t.Errorf("%+v", list)
	}
	apart := map[string]string{}
	for _, w := range x.Waiting {
		apart[w.Computer] = w.Apart
	}
	if len(apart) != 4 || apart["srv-db01"] != appside.ApartName || apart["PC-06"] != appside.ApartLost || apart["PC-07"] != appside.ApartOne || apart["PC-05"] == "" {
		t.Errorf("%v", apart)
	}
	if _, err := a.Service.LetIn(a.newest(), x.Arrived[0].GroupID, []string{list[0].ID, "another"}); code(err) != codeRequest {
		t.Error("one that the page hasn't shown:", err)
	}
	d, err := a.Service.LetIn(a.newest(), x.Arrived[0].GroupID, []string{list[0].ID, list[1].ID})
	if err != nil || says(d) != "+device  PC-01; +device  PC-02" || !d.Facts[0].NotCompared || d.Others != 1 {
		t.Fatalf("%q %+v %v", says(d), d, err)
	}
	if _, err := a.Service.Sign(d.ID, false); err != nil {
		t.Fatal(err)
	}
	if x := must(a.Devices()); len(x.Devices) != 1 || len(x.Arrived[0].List) != 1 {
		t.Errorf("one person alone has let them in, or they still wait: %+v", x)
	}
	c := jana.access(t).News.Changes
	if len(c) != 1 || !slices.Equal(names(c[0].Newcomers), []string{"PC-01", "PC-02"}) || c[0].Newcomers[1].User != `EXAMPLE\anna` || c[0].Newcomers[1].Address != "192.168.1.22" {
		t.Fatalf("the second person sees something else: %+v", c)
	}
	jana.yes(t)
	x = must(a.Devices())
	i := slices.IndexFunc(x.Devices, func(d Device) bool { return d.Name == "PC-02" })
	if len(x.Devices) != 3 || i < 0 || x.Devices[i].Code == "" {
		t.Fatalf("%+v", x.Devices)
	}

	// Its code is compared later. Until then no password goes there, and it can't become critical.
	pc := x.Devices[i]
	if _, err := a.Service.SetCritical(a.newest(), pc.ID, 1); code(err) != codeNotShown {
		t.Error("critical without a comparison:", err)
	}
	if _, err := a.Service.CompareDevice(a.newest(), pc.ID, "0000-0000-0000-0000"); code(err) != codeRequest {
		t.Error("another code:", err)
	}
	d, err = a.Service.CompareDevice(a.newest(), pc.ID, pc.Code)
	if err != nil || len(d.Facts) != 1 || d.Facts[0].What != access.FactCompared || d.Others != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	must(a.Service.Sign(d.ID, false))
	jana.yes(t)
	if x := must(a.Devices()); x.Devices[slices.IndexFunc(x.Devices, func(d Device) bool { return d.Name == "PC-02" })].Code != "" {
		t.Error("it still wants to be compared")
	}

	// One that has lost its keys takes the place of its entry, with the mark.
	x = must(a.Devices())
	old := x.Devices[slices.IndexFunc(x.Devices, func(d Device) bool { return d.Name == "PC-02" })]
	d, err = a.Service.SetCritical(a.newest(), old.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	must(a.Service.Sign(d.ID, false))
	if len(jana.access(t).News.Changes) > 0 {
		jana.yes(t)
	}
	lost := x.Waiting[slices.IndexFunc(x.Waiting, func(w Waiting) bool { return w.Apart == appside.ApartLost })]
	d, err = a.Service.ReplaceDevice(a.newest(), lost.Code, old.ID)
	if err != nil || d.Others != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	must(a.Service.Sign(d.ID, false))
	jana.yes(t)
	x = must(a.Devices())
	x.Devices = slices.DeleteFunc(x.Devices, func(d Device) bool { return !d.OK }) // the stand-in goes on showing the old one
	if n := x.Devices[slices.IndexFunc(x.Devices, func(d Device) bool { return d.Name == "PC-02" })]; len(x.Devices) != 3 || n.ID == old.ID || n.Critical != 1 || n.Code != "" || n.GroupID != old.GroupID {
		t.Errorf("%+v", n)
	}
}

// Computers that prove that they have come with an installer of this app. Nobody compares their codes, and both people read why.
func TestProven(t *testing.T) {
	s, a, jana := twoAdmins(t)
	s.release("0.9.3", "0.0.0", nil)
	group := s.list.Groups[0].ID
	i := must(a.NewInstaller(group.String(), 4, 7, false, false))
	settings := func(l Lines) papers.Settings {
		at, line := wordsOf(l.Unix)
		return must(papers.JoinSettings(at, line, s.Server.Server))
	}
	with := settings(must(a.InstallerLines(i.ID)))
	proof := func(secret, group text.ID) func(*text.QuestionJoin) {
		return func(q *text.QuestionJoin) { p := papers.ProofOf(secret, q.Installer, group, q.Keys); q.Proof = &p }
	}
	comes := func(name string, secret text.ID) *device {
		return s.comes(name, "", "192.168.1.21", with.JoinCode, group, proof(secret, group))
	}
	comes("PC-01", *with.Secret)
	question := s.joining[0]
	comes("PC-02", *with.Secret)
	comes("PC-03", papers.NewID()) // the server knows all but the secret
	s.comes("PC-04", "", "192.168.1.24", with.JoinCode, group, nil)
	s.comes("PC-05", "", "192.168.1.25", with.JoinCode, group, proof(*with.Secret, papers.NewID()))
	s.comes("PC-11", "", "203.0.113.9", with.JoinCode, group, proof(*with.Secret, group)) // from outside only the code says whose it is
	comes("PC-12", *with.Secret)
	s.mu.Lock()
	s.joining[len(s.joining)-1].Outside = true
	s.mu.Unlock()
	proven := func(who *app) (names []string) {
		for _, n := range must(who.Devices()).Arrived[0].List {
			if n.Proven {
				names = append(names, n.Name)
			}
		}
		return names
	}
	if x := proven(a); !slices.Equal(x, []string{"PC-01", "PC-02"}) {
		t.Fatal("proven:", x)
	}
	if x := proven(jana); len(x) != 0 {
		t.Error("another app, which knows no secret, believes it:", x)
	}
	// With a server that has only a public address all come over the internet. The secret counts, the person hears that nobody can check from
	// where, and nothing is ticked. An installer for outside proves nothing there either.
	s.mu.Lock()
	for i := range s.joining {
		s.joining[i].NoLocal = true
	}
	s.mu.Unlock()
	if x := proven(a); !slices.Equal(x, []string{"PC-01", "PC-02", "PC-11"}) {
		t.Error("proven, without a local network:", x)
	}
	for _, n := range must(a.Devices()).Arrived[0].List {
		if want := n.Name == "PC-11"; n.NoLocal != want || n.Outside != (n.Name == "PC-12") {
			t.Errorf("%+v", n)
		}
	}
	s.mu.Lock()
	for i := range s.joining {
		s.joining[i].NoLocal = false
	}
	s.mu.Unlock()
	list := must(a.Devices()).Arrived[0].List
	must(a.Devices())
	d := must(a.Service.LetIn(a.newest(), group.String(), []string{list[0].ID, list[1].ID, list[2].ID}))
	if len(d.Facts) != 3 || !d.Facts[0].Proven || d.Facts[0].NotCompared || d.Facts[2].Proven || !d.Facts[2].NotCompared || d.Others != 1 {
		t.Fatalf("%+v", d)
	}
	must(a.Service.Sign(d.ID, false))
	if c := jana.access(t).News.Changes; len(c) != 1 || len(c[0].Newcomers) != 3 || !c[0].Facts[0].Proven {
		t.Fatalf("the second person doesn't read it: %+v", c)
	}
	jana.yes(t)
	if a.one(t, "PC-01").Code != "" || a.one(t, "PC-03").Code == "" {
		t.Error("a proven one has to be compared, or another one doesn't")
	}

	// The server shows the question of a computer once more that was taken out. After the end of the installer nothing is proven, nor after "Stop".
	gone := a.one(t, "PC-01").ID
	d = must(a.Service.RemoveDevice(a.newest(), gone))
	must(a.Service.Sign(d.ID, false))
	if len(jana.access(t).News.Changes) > 0 {
		jana.yes(t)
	}
	comes("PC-06", *with.Secret)
	d = must(a.Service.SetGroup(a.newest(), "", "Others", false))
	must(a.Service.Sign(d.ID, false))
	if len(jana.access(t).News.Changes) > 0 {
		jana.yes(t)
	}
	a.access(t)
	other := s.list.Groups[1].ID
	s.comes("PC-07", "", "192.168.1.27", with.JoinCode, other, proof(*with.Secret, other)) // the server puts a right secret into another group
	s.mu.Lock()
	s.joining = append(s.joining, question)
	s.devices = slices.DeleteFunc(s.devices, func(d *device) bool { return d.Computer == "PC-01" }) // a real server shows no removed one
	s.mu.Unlock()
	if x := must(a.Devices()).Arrived[0].List; !slices.ContainsFunc(x, func(n Newcomer) bool { return n.Name == "PC-01" }) {
		t.Fatalf("it isn't shown again: %+v", x)
	}
	if x := proven(a); !slices.Equal(x, []string{"PC-06"}) {
		t.Error("proven:", x)
	}
	for _, x := range must(a.Devices()).Arrived {
		if x.Group == "Others" && (len(x.List) != 1 || x.List[0].Proven) {
			t.Errorf("for another group: %+v", x)
		}
	}
	// It is for 4 computers. One stands in the list, so only three more can prove it.
	for _, name := range []string{"PC-08", "PC-09", "PC-10"} {
		comes(name, *with.Secret)
	}
	if x := proven(a); !slices.Equal(x, []string{"PC-06", "PC-08", "PC-09"}) {
		t.Error("more computers than it is for:", x)
	}
	s.mu.Lock()
	s.joining = slices.DeleteFunc(s.joining, func(w papers.WaitingDevice) bool {
		q, _, _ := papers.OpenJoin(s.Working.MainKey, w.Question)
		return slices.Contains([]string{"PC-08", "PC-09", "PC-10"}, q.Computer)
	})
	s.mu.Unlock()

	// Whether it counts is decided when somebody lets them in: meanwhile a colleague has stopped it.
	shown := must(a.Devices()).Arrived
	at := slices.IndexFunc(shown, func(x Arrived) bool { return x.Group == "Servers" })
	ids := []string{shown[at].List[slices.IndexFunc(shown[at].List, func(n Newcomer) bool { return n.Name == "PC-06" })].ID}
	if d := must(a.Service.LetIn(a.newest(), group.String(), ids)); !d.Facts[0].Proven {
		t.Errorf("%+v", d)
	}
	s.agents.installers[0].Stopped = true
	if d := must(a.Service.LetIn(a.newest(), group.String(), ids)); d.Facts[0].Proven || !d.Facts[0].NotCompared {
		t.Errorf("a stopped one still proves something: %+v", d)
	}
	s.agents.installers[0].Stopped = false

	defer func() { clockNow = time.Now }()
	clockNow = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if x := proven(a); len(x) != 0 {
		t.Error("after its end:", x)
	}
	clockNow = time.Now
	if err := a.StopInstaller(i.ID); err != nil {
		t.Fatal(err)
	}
	if x := proven(a); len(x) != 0 {
		t.Error("after Stop:", x)
	}
}

// A device that nobody has compared could be one of a hacked server. So nothing is opened there in which somebody types a password.
func TestNotCompared(t *testing.T) {
	s, d, a := behindSRV(t)
	id := a.one(t, "SRV-01").ID
	group := must(a.Devices()).Groups[0].ID
	page := a.adds(t, NewTarget{Name: "Switch", Group: group, Through: id, Address: switchAddress, Web: []uint64{443}, SSH: 22}, true)
	touches := a.touches
	a.Service.host.Window = func(browse.Begin) (PageWindow, error) { return nil, errors.New("a window has opened") }
	entry := text.AccessDevice{KeyAgent: d.keys, Name: "SRV-01", Group: s.list.Groups[0].ID}
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{must(access.HashOf(entry))} })
	s.mu.Lock()
	d.Entry = must(text.Bytes(entry))
	s.mu.Unlock()
	if x := a.one(t, "SRV-01"); x.Code != text.ShortCode(must(text.Sum(d.keys))) {
		t.Errorf("%+v", x)
	}
	for kind, open := range map[string]func() (string, error){
		"a terminal with a password": func() (string, error) { return a.Connect(id, Login{User: "root", Cols: 80, Rows: 24}) },
		"a screen, to work on it":    func() (string, error) { return a.Screen(id, true, false, "", "", false) },
		"Remote Desktop":             func() (string, error) { return a.Desktop(id, false, "", "", false) },
		"a page behind it":           func() (string, error) { return a.Page(page, false, nil, false, "") },
		"a terminal behind it":       func() (string, error) { return a.Connect(page, Login{User: "root", Cols: 80, Rows: 24}) },
	} {
		session, err := open()
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		if st := a.Next(session); st.Do != doEnd || st.Why != codeNotCompared || a.touches != touches {
			t.Errorf("%s: %+v after %d touches", kind, st, a.touches-touches)
		}
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, pem.EncodeToMemory(must(ssh.MarshalPrivateKey(private, ""))), 0o600); err != nil {
		t.Fatal(err)
	}
	a.choose = file
	key := must(a.Connect(id, Login{User: "root", KeyFile: must(a.ChooseKeyFile()), Cols: 80, Rows: 24}))
	if st := a.Next(key); st.Do != doApprove {
		t.Errorf("a terminal with a key file: %+v", st)
	}
	a.Close(key)
	// The question at the PC shows the code, so it has to be possible to come that far. Nothing goes there with it.
	see := must(a.Screen(id, false, false, "", "", false))
	if st := a.Next(see); st.Do != doApprove || st.Approve.Kind != text.SessionScreenView || st.Approve.CopyTo || st.Approve.CopyFrom {
		t.Errorf("only to see it: %+v", st)
	}
	a.Close(see)
	if _, err := a.SetTarget(NewTarget{Name: "NAS", Address: "192.168.1.20", Web: []uint64{443}, Group: group, Through: id}); code(err) != codeNotCompared {
		t.Error("something behind it:", err)
	}
}

// Which version runs where, as the devices have signed it, and a server that keeps one back.
func TestVersions(t *testing.T) {
	s, a, jana := twoAdmins(t)
	one := s.add("PC-ONE", "one", "", true)
	jana.yes(t)
	two := s.add("PC-TWO", "two", "", true)
	jana.yes(t)
	s.release("0.9.3", "0.0.0", nil)
	s.agents.updates = papers.Updates{State: update.Stopped, Stopped: "PC-TWO"}
	now := time.Now()
	defer func() { clockNow = time.Now }()
	clockNow = func() time.Time { return now }
	s.signsVersion(one, "0.9.2", now, nil)
	s.signsVersion(two, "0.9.2", now, &text.WentBack{Version: "0.9.3", Why: update.WhyCrashed, At: uint64(now.Unix())})
	u, err := a.Updates()
	if err != nil || u.Version != "0.9.3" || u.State != update.Stopped || len(u.Devices) != 2 || !u.Devices[0].Signed || !u.Devices[0].Old || u.Devices[0].Late || u.Devices[1].Back != "0.9.3" || !u.Devices[1].Crashed || u.Problem != "" {
		t.Fatalf("%+v %v", u, err)
	}
	of := func(kind string) (out []string) {
		a.Service.alerted = time.Time{}
		for _, x := range a.access(t).News.Alerts {
			if x.Kind == kind {
				out = append(out, x.Device+" "+x.Version)
			}
		}
		return out
	}
	if x := of(papers.AlertBack); !slices.Equal(x, []string{"PC-TWO 0.9.3"}) {
		t.Error(x)
	}
	if x := of(alertLate); len(x) != 0 {
		t.Error(x)
	}
	// The server hides that there is a newer one, and shows a list again and again.
	s.release("0.9.2", "0.0.0", nil)
	now = now.Add(15 * 24 * time.Hour)
	s.signsVersion(one, "0.9.1", now, nil)
	if x := of(alertLate); !slices.Equal(x, []string{"PC-ONE 0.9.1"}) {
		t.Error("nobody hears that it gets no updates:", x)
	}
	if x := of(alertSilent); !slices.Contains(x, "PC-TWO ") {
		t.Error("an old list passes for a new one:", x)
	}
	if u := must(a.Updates()); u.Version != "0.9.2" || !u.Devices[0].Late || !u.Devices[0].Old {
		t.Errorf("%+v", u)
	}
	if x := of(alertNoNews); len(x) != 0 {
		t.Error("two weeks without a newer version:", x)
	}
	defer func(d time.Time) { now = d }(now)
	before := now
	for range 2 {
		now = now.Add(61 * 24 * time.Hour)
		s.signsVersion(one, "0.9.1", now, nil)
		if x := of(alertNoNews); !slices.Equal(x, []string{" 0.9.3"}) {
			t.Error("two months without a newer version, once for each:", x)
		}
	}
	now = before
	s.release("0.9.3", "0.0.0", nil)
	if err := a.UpdateNow(false); err != nil || len(s.agents.set) != 1 || !s.agents.set[0].Now {
		t.Error(err, s.agents.set)
	}

	// The server moves: two people sign it, and the page says who hasn't heard of it.
	if _, err := a.Service.SetAddress(a.newest(), "http://new.example.com"); code(err) != codeMoved {
		t.Error(err)
	}
	d, err := a.Service.SetAddress(a.newest(), "new.example.com/")
	if err != nil || d.Others != 1 || d.Facts[0].What != access.FactAddress || d.Facts[0].Name != "https://new.example.com" {
		t.Fatalf("%+v %v", d, err)
	}
	must(a.Service.Sign(d.ID, false))
	jana.yes(t)
	a.access(t)
	s.signsVersion(two, "0.9.2", now, nil)
	if u := must(a.Updates()); !u.Moved || u.Address != "https://new.example.com" || !slices.Equal(u.Unheard, []string{"PC-ONE"}) {
		t.Errorf("%+v", u)
	}
	if l := must(a.NewLine()); !strings.Contains(l.Line, "https://new.example.com ") {
		t.Error(l.Line)
	}
}

// Whoever has no right at all may still add the own computer, if the company lets people do that.
func TestOwnComputer(t *testing.T) {
	s := newStandIn(t)
	s.release("0.9.3", "0.0.0", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	s.Status.Permissions = nil
	p := s.newApp(t, "peter")
	here := false
	var got, address2, line string
	p.Service.host.Installed = func() bool { return here }
	p.Service.host.Install = func(address, lineCode string, fetch Fetch) error {
		var b strings.Builder
		if _, err := fetch("windows-amd64-setup", &b); err != nil {
			return err
		}
		got, address2, line, here = b.String(), address, lineCode, true
		return nil
	}
	if st := must(p.State()); st.Own || st.Show != "" {
		t.Errorf("%+v", st)
	}
	s.agents.own = &papers.Own{Code: papers.NewJoinCode(), Group: s.list.Groups[0].ID, Server: s.Server.Server, Permit: s.Status.Permit}
	if st := must(p.State()); !st.Own || st.Show != "" {
		t.Errorf("%+v", st)
	}
	o := must(p.OwnComputer())
	if o.Known || o.Server != "vpn.example.com" || o.Code != must(mainKeyCode(s.Server.Server.MainKey)) {
		t.Errorf("%+v", o)
	}
	if err := p.AddOwn("0000-0000-0000-0000"); code(err) != codeOther || got != "" {
		t.Error("another code than the page has shown:", err)
	}
	if err := p.AddOwn(o.Code); err != nil || got != "the MSI" || address2 != address {
		t.Error(got, address2, err)
	}
	if _, err := papers.JoinSettings(address2, line, s.Server.Server); err != nil {
		t.Error(err)
	}
	if st := must(p.State()); st.Own {
		t.Error("it is there already")
	}
	// An app that knows the server doesn't take another one.
	here = false
	s.Status.Permissions = []string{papers.PermissionUse}
	a := s.app(t, "anna")
	a.Service.host.Installed, a.Service.host.Install = p.Service.host.Installed, p.Service.host.Install
	s.agents.own.Server = newStandIn(t).Server.Server
	if _, err := a.OwnComputer(); code(err) != codeOther {
		t.Error("another main key:", err)
	}
	if err := installed(true, nil); code(err) != codeNoInstall {
		t.Error(err)
	}
	if err := installed(false, errors.New("x")); code(err) != codeInstall {
		t.Error(err)
	}
}

// Computers outside: they stand with the others of their group, marked and never ticked. A device whose network blocks the tunnel is named, and
// as long as nobody has ever come through, the router may be the reason. An address that nobody out there reaches makes no installer.
func TestOutside(t *testing.T) {
	s, a, jana := twoAdmins(t)
	group := s.list.Groups[0].ID
	s.outside = papers.Outside{On: true, Address: "vpn.example.com:51850", Port: 51850, To: "192.168.1.10", Ready: true}
	i, err := a.NewInstaller(group.String(), 3, 7, false, true)
	if err != nil || !i.Outside {
		t.Fatalf("%+v %v", i, err)
	}
	s.release("0.9.3", "0.0.0", nil)
	at0, line := wordsOf(must(a.InstallerLines(i.ID)).Unix)
	if x := must(papers.JoinSettings(at0, line, s.Server.Server)); x.Secret != nil {
		t.Error("a secret goes to people's homes, although it proves nothing from there")
	}
	s.comes("PC-HOME", "", "192.168.1.22", papers.NewJoinCode(), group, nil)
	s.joining[0].Outside = true
	x := must(a.Devices())
	if len(x.Arrived) != 1 || len(x.Arrived[0].List) != 1 || !x.Arrived[0].List[0].Outside {
		t.Fatalf("%+v", x)
	}
	d, err := a.Service.LetIn(a.newest(), x.Arrived[0].GroupID, []string{x.Arrived[0].List[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Service.Sign(d.ID, false); err != nil {
		t.Fatal(err)
	}
	jana.yes(t)

	at := s.devices[len(s.devices)-1]
	at.Outside = true
	if x := must(a.Devices()); len(x.Devices) != 1 || !x.Devices[0].Outside || x.Devices[0].Blocked || x.NobodyOutside {
		t.Errorf("%+v", x)
	}
	at.Outside, at.Connected, at.Blocked = false, false, time.Now().Unix()
	if x := must(a.Devices()); !x.Devices[0].Blocked || !x.NobodyOutside {
		t.Errorf("%+v", x)
	}
	s.outside.Last = time.Now().Unix()
	if x := must(a.Devices()); !x.Devices[0].Blocked || x.NobodyOutside {
		t.Errorf("%+v", x)
	}

	d, err = a.Service.SetAddress(a.newest(), "https://192.168.1.10")
	if err == nil {
		_, err = a.Service.Sign(d.ID, false)
	}
	if err != nil {
		t.Fatal(err)
	}
	jana.yes(t)
	if _, err := a.NewInstaller(group.String(), 3, 7, false, true); code(err) != codeOutside {
		t.Error(err)
	}
}
