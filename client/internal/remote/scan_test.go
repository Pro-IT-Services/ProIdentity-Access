package remote

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wg-client/internal/remote/browse"

	"proidentity/remote/access"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/scan/fakescanner"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// asked waits until a copy asks for a password.
func (a *app) asked(t testing.TB, id string) Copy {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if l := a.lines(id); len(l) > 0 && l[len(l)-1].Check == checkPassword {
			return l[len(l)-1]
		}
	}
	t.Fatalf("nobody asks: %+v", a.lines(id))
	return Copy{}
}

func (d *disk) checked() (list []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range d.facts {
		if f.Do == files.Checking {
			list = append(list, strings.TrimSpace(f.Path+" "+f.Result+" "+f.Word))
		}
	}
	return list
}

// From the first scanner on every copy is checked, in both directions, before anything has its name. The list says what has come of it.
func TestScannedCopies(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	s.may("anna", mayCopyAll...)
	x := s.addScanner("SCAN-1")
	x.Threat = map[string]string{"virus": "Eicar-Test-Signature"}
	x.Password = map[string]string{"locked": "open sesame", "locked too": "open sesame", "nobody knows": "x"}
	x.Not = map[string]string{"odd": scan.WhyDamaged}
	d.write(t, "root/there.exe", "virus")
	d.write(t, "root/there.txt", "clean")
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	list := a.look(t, id, At{Entry: -1})
	here := t.TempDir()
	put := func(names ...string) Copy {
		t.Helper()
		a.chosen = nil
		for _, n := range names {
			a.chosen = append(a.chosen, filepath.Join(here, n))
		}
		if _, err := a.Put(id, "files", Where{At: At{List: list.Number, Entry: -1}}); err != nil {
			t.Fatal(err)
		}
		return Copy{}
	}
	for n, b := range map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c", "bad.exe": "virus", "odd.bin": "odd", "one.zip": "locked", "two.zip": "locked too", "three.zip": "nobody knows"} {
		writeFile(t, filepath.Join(here, n), b)
	}

	put("a.txt")
	if c := a.line(t, id, copyDone, copyStopped); c.State != copyDone || c.Scan != scan.Clean || len(c.Found) > 0 || d.read("root/a.txt") != "a" {
		t.Errorf("%+v", c)
	}
	put("bad.exe", "b.txt")
	if c := a.line(t, id, copyStopped); c.Why != files.WhyThreat || c.Detail != "bad.exe" || !slices.Equal(c.Found, []Found{{"bad.exe", scan.Threat, "Eicar-Test-Signature"}}) || d.read("root/bad.exe") != "no file" {
		t.Errorf("%+v", c)
	}
	put("odd.bin")
	if c := a.line(t, id, copyStopped); c.Why != files.WhyUnchecked || !slices.Equal(c.Found, []Found{{"odd.bin", scan.Unchecked, scan.WhyDamaged}}) || d.read("root/odd.bin") != "no file" {
		t.Errorf("%+v", c)
	}
	// One password for two archives of a copy is typed once, after a wrong one.
	put("one.zip", "two.zip")
	c := a.asked(t, id)
	if c.Locked != "one.zip" || c.Tries != 3 {
		t.Errorf("%+v", c)
	}
	if err := a.CopyPassword(c.ID, "wrong"); err != nil {
		t.Fatal(err)
	}
	for c = a.asked(t, id); c.Tries == 3; c = a.asked(t, id) {
	}
	if err := a.CopyPassword(c.ID, "open sesame"); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyDone, copyStopped); c.State != copyDone || c.Scan != scan.Clean {
		t.Errorf("%+v", c)
	}
	put("three.zip")
	if err := a.CopyPassword(a.asked(t, id).ID, ""); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyStopped); c.Why != files.WhyUnchecked || c.Found[0].Word != scan.WhyPassword {
		t.Errorf("%+v", c)
	}

	// From the server.
	list = a.look(t, id, At{Entry: -1})
	if err := a.Get(id, list.Number, []int{list.number("there.txt")}, false); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyDone, copyStopped); c.State != copyDone || c.Scan != scan.Clean || readFile(filepath.Join(a.downloads, "there.txt")) != "clean" {
		t.Errorf("%+v", c)
	}
	if err := a.Get(id, list.Number, []int{list.number("there.exe")}, false); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyStopped); c.Why != files.WhyThreat || c.Found[0].Word != "Eicar-Test-Signature" {
		t.Errorf("%+v", c)
	}
	if l := must(os.ReadDir(a.downloads)); len(l) != 1 {
		t.Error("something else lies there:", l)
	}
	for _, want := range []string{"/root/a.txt clean", "/root/odd.bin unchecked damaged", "/root/one.zip clean", "/root/there.txt clean", "/root/there.exe threat Eicar-Test-Signature"} {
		if !slices.Contains(d.checked(), want) {
			t.Errorf("%q isn't in the recording: %q", want, d.checked())
		}
	}

	// Somebody takes the only scanner away. The check stays on, and with it nothing goes over.
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Gone = []string{access.DeviceName(x.Keys)} })
	put("c.txt")
	for end := time.Now().Add(5 * time.Second); a.lines(id)[len(a.lines(id))-1].Check != checkWaits; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", a.lines(id))
		}
	}
	if err := a.CopyDo(a.lines(id)[len(a.lines(id))-1].ID, "cancel"); err != nil {
		t.Fatal(err)
	}
	if d.read("root/c.txt") != "no file" {
		t.Error("it lies there without a check")
	}
}

// Control can't bring in something else as a scanner, nor one for another session.
func TestFalseScanner(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	s.may("anna", mayCopyAll...)
	x := s.addScanner("SCAN-1")
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	scanner := a.toScanner(a.session(id))
	if c, who, err := scanner(t.Context(), nil); err != nil || who != x.way.Self.ID {
		t.Fatal(who, err)
	} else {
		c.Close()
	}
	other := s.add("SRV-DB01", "db01", "", true)
	for what, lie := range map[string]func(*text.TicketSession){
		"another device":  func(t *text.TicketSession) { t.Agent, t.AgentKeys = other.way.Self.ID, must(text.Sum(other.keys)) },
		"another session": func(t *text.TicketSession) { t.For = &text.ID{7} },
		"a terminal":      func(t *text.TicketSession) { t.Kind, t.For = text.SessionTerminal, nil },
	} {
		if x.lies = lie; true {
			if c, _, err := scanner(t.Context(), nil); err == nil {
				c.Close()
				t.Error(what, "counts as a scanner")
			}
		}
	}
}

// A scanner is added like a device, with its code. From then on files are checked everywhere, everybody who manages access hears of threats and of a scanner
// that doesn't work, and nobody can do anything else with it.
func TestAddingAScanner(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	defer func(was string) { scan.Eset = was }(scan.Eset)
	scan.Eset = "off"
	line, err := a.NewLine()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line.Scanner, " - scanner;") || strings.Contains(line.Line, "scanner") || line.Eset != "" {
		t.Errorf("%q, and with ESET %q, which nobody gets yet", line.Scanner, line.Eset)
	}
	scan.Eset = "on"
	if line := must(a.NewLine()); !strings.Contains(line.Scanner, " - scanner;") || !strings.Contains(line.Eset, " - scanner-eset;") {
		t.Errorf("%q, with ESET %q", line.Scanner, line.Eset)
	}
	code, err := s.asksToJoin(line.Scanner, "scan01")
	if err != nil {
		t.Fatal(err)
	}
	if all := must(a.Devices()); len(all.Waiting) != 1 || !all.Waiting[0].Scanner || all.Waiting[0].Code != code {
		t.Fatalf("%+v", all.Waiting)
	}
	if err := a.AddDevice(code, "SCAN-1", "", ""); err != nil {
		t.Fatal(err)
	}
	now := must(a.Access())
	if !now.Checked || now.Scanners != 1 {
		t.Errorf("%v, %d scanners", now.Checked, now.Scanners)
	}
	d := s.devices[len(s.devices)-1]
	w := d.way
	x := &scanner{Scanner: &fakescanner.Scanner{}, way: w, shown: papers.Scanner{Agent: d.ID, Device: "a name of the server", Keys: d.Keys, Connected: true}}
	s.mu.Lock()
	s.scanners = append(s.scanners, x)
	s.mu.Unlock()
	// Nothing signed has come from it yet. That is worth an alert a day after this app has noticed it, and no sooner.
	defer func() { clockNow = time.Now }()
	silent := func() (at []int64) {
		s.mu.Lock()
		a.alerted = time.Time{}
		s.mu.Unlock()
		for _, x := range must(a.Access()).News.Alerts {
			if x.Kind == papers.AlertScanner && x.Of == scannerSilent {
				at = append(at, x.At)
			}
		}
		return at
	}
	if at := silent(); len(at) != 0 {
		t.Errorf("a new scanner counts as silent since %v", at)
	}
	clockNow = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if at := silent(); len(at) != 1 || time.Since(time.Unix(at[0], 0)).Abs() > time.Minute {
		t.Errorf("a day later: %v", at)
	}
	clockNow = time.Now
	engines := "1.4.6"
	report := func(works bool, why *string, threats ...text.ScanThreat) {
		signed := must(w.Key.Sign(text.ScanReport{MainKey: s.Working.MainKey, Scanner: must(text.Sum(d.keys)), Number: 1, Made: uint64(time.Now().Unix()), Works: works, Why: why, Signatures: uint64(time.Now().Unix()), Engine: engines, Threats: threats}))
		s.mu.Lock()
		x.shown.Report = &signed
		s.mu.Unlock()
	}
	report(true, nil)
	if l := must(a.Scanners()); len(l) != 1 || l[0].Name != "SCAN-1" || l[0].Why != "" || l[0].Engine != "1.4.6" {
		t.Errorf("%+v", l)
	}
	for _, x := range must(a.Devices()).Devices {
		if x.Name == "SCAN-1" && (!x.Scanner || x.Terminal || len(x.Ask) > 0) {
			t.Errorf("%+v", x)
		}
	}
	report(false, new(scan.WhyOld), text.ScanThreat{Number: 1, Time: uint64(time.Now().Unix()), Session: papers.NewID(), Username: "bob", Threat: "Eicar-Test-Signature"})
	alerts := func() (kinds []string) {
		s.mu.Lock()
		a.alerted = time.Time{}
		s.mu.Unlock()
		for _, x := range must(a.Access()).News.Alerts {
			if x.Kind == papers.AlertThreat || x.Kind == papers.AlertScanner {
				kinds = append(kinds, x.Kind+" "+x.Of+" "+x.Device+strings.Join(x.Who, ""))
			}
		}
		slices.Sort(kinds)
		return kinds
	}
	if kinds, want := alerts(), []string{"scan.threat Eicar-Test-Signature bob", "scan.trouble old-signatures SCAN-1", "scan.trouble silent SCAN-1"}; !slices.Equal(kinds, want) {
		t.Errorf("%q", kinds)
	}
	// With ESET beside ClamAV the app names both, and says when it doesn't answer. If it is gone for good, nobody has to look for that himself.
	engines = "1.4.6, ESET 13.2.58.0"
	report(false, new(scan.WhyEset))
	if l := must(a.Scanners()); len(l) != 1 || l[0].Why != scan.WhyEset || l[0].Engine != "1.4.6" || l[0].Eset != "13.2.58.0" {
		t.Errorf("%+v", l)
	}
	if kinds := alerts(); !slices.Contains(kinds, "scan.trouble eset SCAN-1") || slices.Contains(kinds, "scan.trouble no-eset SCAN-1") {
		t.Errorf("%q", kinds)
	}
	engines = "1.4.6"
	report(true, nil)
	if kinds := alerts(); !slices.Contains(kinds, "scan.trouble no-eset SCAN-1") {
		t.Errorf("%q", kinds)
	}
	// Without the scanner the check stays on, and switching it off is a change of its own.
	if err := a.RemoveDevice(a.idOf(d)); err != nil {
		t.Fatal(err)
	}
	if now = must(a.Access()); !now.Checked || now.Scanners != 0 {
		t.Errorf("%v, %d scanners", now.Checked, now.Scanners)
	}
	if err := a.signs(a.SetChecked(a.newest(), false)); err != nil {
		t.Fatal(err)
	}
	if now = must(a.Access()); now.Checked {
		t.Error("it is still on")
	}
}

// Files of a web page are checked in both directions: what somebody saves gets its name only then, and what the page sends reaches the device only then.
func TestFilesOfAPage(t *testing.T) {
	s, srv, a := behindSRV(t)
	uploads := make(chan string, 9)
	s.at(nasAddress+":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			io.WriteString(w, "a page")
			return
		}
		if m, err := r.MultipartReader(); err == nil {
			for p, err := m.NextPart(); err == nil; p, err = m.NextPart() {
				uploads <- p.FormName() + "=" + string(must(io.ReadAll(p)))
			}
			return
		}
		uploads <- string(must(io.ReadAll(r.Body)))
	}), false, false)
	a.devices(t)
	windows := a.windows(t)
	id := a.adds(t, NewTarget{Through: a.idOf(srv), Name: "NAS", Group: s.list.Groups[0].ID.String(), Address: nasAddress, Web: []uint64{80}}, false)
	a.devices(t)
	page := must(a.Page(id, false, map[string]string{"fileChecks": "checks {file}", "fileRefused": "refused {file}", "saved": "kept {file}", "savedClean": "saved {file}"}, false, ""))
	expect(t, a.after(page), doReady, "")
	w := <-windows
	send := func(kind, body string) int {
		t.Helper()
		r := must(w.Post(w.Start+"upload/report.bin", kind, strings.NewReader(body)))
		defer r.Body.Close()
		return r.StatusCode
	}
	form := func(name, body string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\nContent-Type: application/octet-stream\r\n\r\n" + body + "\r\n--b--\r\n"
	}
	const parts = "multipart/form-data; boundary=b"
	place := t.TempDir()
	save := func(number int, name, body string) string {
		t.Helper()
		w.news <- browse.News{Do: browse.Saving, Detail: name}
		w.news <- browse.News{Do: browse.Arrived, Detail: name, Size: uint64(len(body)), Number: number, Path: filepath.Join(place, name)}
		time.Sleep(150 * time.Millisecond) // only then the browser gives it its name
		writeFile(t, filepath.Join(w.Dir(), browse.PartName(number)), body)
		for {
			select {
			case o := <-w.orders:
				if o.Do == browse.Told && o.Number == number {
					return o.Notice
				}
			case <-time.After(10 * time.Second):
				t.Fatal("nobody says what has become of it")
			}
		}
	}

	// Nobody checks files yet. The first scanner comes while the window is open, and from then on it checks here, too.
	if code := send(parts, form("a.txt", "virus")); code != 200 || <-uploads != "note=hello" || <-uploads != "file=virus" {
		t.Error("without a scanner:", code)
	}
	if said := save(9, "before.cfg", "virus"); said != "kept before.cfg" || readFile(filepath.Join(place, "before.cfg")) != "virus" {
		t.Error("without a scanner:", said)
	}
	os.Remove(filepath.Join(place, "before.cfg"))
	s.addScanner("SCAN-1").Threat = map[string]string{"virus": "Eicar"}
	a.devices(t)

	if code := send(parts, form("a.txt", "clean")); code != 200 || <-uploads != "note=hello" || <-uploads != "file=clean" {
		t.Error("a clean one:", code)
	}
	if code := send(parts, form("bad.exe", "virus")); code != http.StatusForbidden || len(uploads) > 0 {
		t.Error("a threat:", code, len(uploads))
	}
	if code := send("application/octet-stream", "virus"); code != http.StatusForbidden || len(uploads) > 0 {
		t.Error("a threat without a form:", code, len(uploads))
	}
	if code := send("application/json", `{"a": 1}`); code != 200 || <-uploads != `{"a": 1}` {
		t.Error("what isn't a file:", code)
	}

	if said := save(1, "switch.cfg", "clean"); said != "saved switch.cfg" || readFile(filepath.Join(place, "switch.cfg")) != "clean" {
		t.Error(said)
	}
	if said := save(2, "evil.cfg", "virus"); said != "refused evil.cfg" {
		t.Error(said)
	}
	if l := must(os.ReadDir(place)); len(l) != 1 {
		t.Error("something else lies there:", l)
	}
	a.line(t, page, copyStopped)
	for end := time.Now().Add(5 * time.Second); len(a.lines(page)) < 6 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if l := a.lines(page); len(l) != 6 || l[2].Found[0].Word != "Eicar" || !l[2].To || l[5].State != copyStopped || l[5].Why != files.WhyThreat {
		t.Errorf("%+v", l)
	}
	for end := time.Now().Add(5 * time.Second); len(srv.checked()) < 5; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			break
		}
	}
	if got := srv.checked(); !slices.Equal(got, []string{"a.txt clean", "bad.exe threat Eicar", "report.bin threat Eicar", "switch.cfg clean", "evil.cfg threat Eicar"}) {
		t.Errorf("the recording says %q", got)
	}
	_ = a.Close(page)
}

// The folders beside the screen of a PC, and its recycle bin.
func TestFoldersBesideAScreen(t *testing.T) {
	s := newStandIn(t)
	pc := &fakedesk.Screen{Drive: t.TempDir(), Folder: t.TempDir()}
	d := s.addPC("PC-01", pc)
	s.may("anna", mayCopyAll...)
	writeFile(t, filepath.Join(pc.Drive, "Users", "anna", "report.txt"), "there")
	a := s.app(t, "anna")
	id, err := a.Screen(a.idOf(d), true, false, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			st := a.Next(id)
			if st.Do == doEnd {
				if st.Why != terminal.WhyClosed {
					t.Errorf("%+v", st)
				}
				return
			}
			for _, p := range st.Pictures {
				_ = a.Seen(id, p.Number)
			}
		}
	}()
	for end := time.Now().Add(10 * time.Second); a.session(id).copies.Load() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it doesn't open")
		}
	}
	var own Folder
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if own, err = a.Folder(id, At{Entry: -1}); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	if !slices.Equal(own.Parts, []string{"C:", "Users", "anna"}) || len(own.Entries) != 1 {
		t.Fatalf("%+v", own)
	}
	if f := a.look(t, id, At{List: own.Number, Path: `c:\Users`}); len(f.Entries) != 1 || f.Entries[0].Name != "anna" {
		t.Errorf("%+v", f)
	}
	if err := a.NewFolder(id, own.Number, "new"); err != nil {
		t.Error(err)
	}
	here := t.TempDir()
	writeFile(t, filepath.Join(here, "a.txt"), "a")
	a.chosen = []string{filepath.Join(here, "a.txt")}
	if _, err := a.Put(id, "files", Where{At: At{List: own.Number, Entry: -1}}); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyDone, copyStopped); c.State != copyDone || readFile(filepath.Join(pc.Drive, "Users", "anna", "a.txt")) != "a" || len(pc.Pasted()) > 0 {
		t.Errorf("%+v, pasted %v", c, pc.Pasted())
	}
	own = a.look(t, id, At{Entry: -1})
	pc.NoBin = true
	if err := a.Delete(id, own.Number, []int{own.number("a.txt")}, false); code(err) != "file-no-bin" {
		t.Error(err)
	}
	if err := a.Delete(id, own.Number, []int{own.number("a.txt")}, true); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(pc.Drive, "Users", "anna", "a.txt")); err == nil {
		t.Error("it is still there")
	}
	_ = a.Close(id)
}
