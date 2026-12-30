//go:build linux && lab

package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/agent"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/scan/scanner/scannertest"
	"proidentity/remote/sign"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// scanner is a real one with boxes that know only the test virus. Two people have let it in.
func (m *machine) scanner(name string, made func() time.Time) (stop func()) {
	m.t.Helper()
	s := m.line()
	s.Address = strings.TrimSuffix(m.web(bernd), "/api/v1/remote")
	a, err := agent.Join(m.t.Context(), agent.Folder(m.t.TempDir()), s, true)
	check(m.t, err)
	x, err := a.Status()
	check(m.t, err)
	a.Policy, a.Scanner = m.maker.Policy(), scannertest.New(made)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	m.t.Cleanup(func() { cancel(); <-done })
	m.until("it says that it is a scanner", func() bool {
		return m.c.device(func(d *device) bool {
			if d.Question == nil {
				return false
			}
			q, err := text.Read[text.QuestionJoin](d.Question.Text)
			return err == nil && q.Scanner
		}) != nil
	})
	check(m.t, m.boss().AddScanner(m.t.Context(), x.DeviceCode, name, m.first.List.Groups[0].ID))
	m.isThere(name)
	return func() { cancel(); <-done }
}

// looks has files checked for a session, as the app does it.
func looks(t *testing.T, a *client.App, session text.ID, password string, files ...string) (all []scan.Verdict) {
	t.Helper()
	check(t, a.Load())
	c := scan.Copy{MainKey: a.List.MainKey, Random: text.Random(bytes.Repeat([]byte{7}, 32)), Scanner: a.List.Scanner}
	var mu sync.Mutex
	x := &scan.Carrier{Patience: 5 * time.Second, Secret: func(context.Context, string, uint32) string { return password },
		Link: func(ctx context.Context, not []text.ID) (*link.Conn, text.ID, error) {
			return a.Scanner(ctx, session, not)
		}}
	known := func(sum text.Hash, size uint64) (scan.Verdict, bool) {
		mu.Lock()
		defer mu.Unlock()
		return c.Known(sum, size)
	}
	x.Begin(t.Context(), c.Random, func(b []byte) error {
		s, err := scan.Unpack(b)
		mu.Lock()
		defer mu.Unlock()
		return errors.Join(err, c.Take(s))
	}, known)
	for _, f := range files {
		x.Add(scan.Carried{Name: "file", Size: uint64(len(f)), Whole: true, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(f)), nil }})
	}
	check(t, x.Wait())
	for _, f := range files {
		v, _ := known(text.Hash(sha256.Sum256([]byte(f))), uint64(len(f)))
		all = append(all, v)
	}
	return all
}

func (m *machine) opens(a *client.App, name string) (*terminal.Session, text.ID) {
	m.t.Helper()
	s, _, _ := m.work(a, name)
	for _, r := range m.runs(a, 1) {
		return s, r.Session
	}
	return nil, text.ID{}
}

// A copy with the real agent as a scanner: it is let in by two people, checks for whoever may copy, and everybody hears of a threat. With this
// server in the middle nobody learns a name.
func TestScanner(t *testing.T) {
	m := startAll(t)
	m.agent("SRV-ONE", faketarget.NewKey())
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal, text.AbilityCopyTo)
	s, session := m.opens(carla, "SRV-ONE")
	defer s.Close()

	_, _, err := carla.Scanner(t.Context(), session, nil)
	refused(t, papers.CodeNoScanner, err)
	m.scanner("SCAN-1", func() time.Time { return time.Now().Add(-time.Hour) })
	check(t, boss.Load())
	if len(boss.List.Scanners) != 1 || !boss.List.Settings.Checked {
		t.Fatalf("%+v", boss.List)
	}
	samples := scan.Samples()
	virus, locked := string(samples[2].Body), string(samples[5].Body)
	got := looks(t, carla, session, "harmless", "a harmless file", virus, locked)
	if want := []scan.Verdict{{Result: scan.Clean}, samples[2].Want, samples[2].Want}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%v instead of %v", got, want)
	}
	if l := m.logs(papers.AlertThreat); !strings.HasPrefix(l, "carla|PC-CARLA|SRV-ONE|") || !strings.Contains(l, "Eicar-Test-Signature") { // one alert for both, or one each
		t.Error(l)
	}
	// Nobody sees the check as a connection, and it leaves no line of its own.
	if n := len(m.runs(boss, 1)); n != 1 {
		t.Error(n)
	}
	var list []papers.Scanner
	check(t, boss.Call("GET", "/v1/app/scanners", nil, &list))
	if len(list) != 1 || list[0].Device != "SCAN-1" || !list[0].Connected || list[0].Report == nil {
		t.Fatalf("%+v", list)
	}
	r, err := sign.Open[text.ScanReport](boss.List.Scanners[0].Keys, *list[0].Report)
	if err != nil || !r.Works || r.Engine != "1.4.6" || len(r.Threats) == 0 || r.Threats[0].Username != "carla" || r.Threats[0].Session != session {
		t.Errorf("%+v, %v", r, err)
	}

	// Who may have a file checked: only the app of this session, while it runs, and with the right to copy.
	_, _, err = boss.Scanner(t.Context(), session, nil)
	refused(t, papers.CodeNotFound, err)
	refused(t, papers.CodeNotAllowed, carla.Call("GET", "/v1/app/scanners", nil, nil))
	d := m.find(boss, "SCAN-1")
	if _, err := boss.Ticket(t.Context(), d, nil); err == nil {
		t.Error("a scanner opens a terminal")
	}
	c, _, err := carla.Scanner(t.Context(), session, nil)
	check(t, err)
	m.until("the check runs", func() bool {
		for _, s := range m.c.sessions {
			if s.scans != nil && s.runs {
				return true
			}
		}
		return false
	})
	check(t, boss.Call("POST", "/v1/app/sessions/"+session.String()+"/end", nil, nil))
	ends(t, c, 5*time.Second) // with the session
	_, _, err = carla.Scanner(t.Context(), session, nil)
	refused(t, papers.CodeNotFound, err)
}

// Without the right to copy nobody reaches a scanner, except for the files of a web page, which need no right of their own.
func TestScannerNoRight(t *testing.T) {
	m := startAll(t)
	m.between("SRV-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionTerminal, text.SessionWeb)
	_, _, err := boss.Reach(t.Context(), m.find(boss, "SRV-ONE"), aSwitch(boss.List.Groups[0].ID), true)
	check(t, err)
	m.scanner("SCAN-1", time.Now)
	s, session := m.opens(carla, "SRV-ONE")
	_, _, err = carla.Scanner(t.Context(), session, nil)
	refused(t, papers.CodeNotAllowed, err)
	s.Close()
	m.runs(boss, 0)

	page, err := m.page(carla, "SWITCH-3")
	check(t, err)
	defer page.close()
	if got := looks(t, carla, m.runs(boss, 1)[0].Session, "", "a saved file"); got[0].Result != scan.Clean {
		t.Error(got)
	}
}

// Reports: only of a scanner, signed by it, and never an older one. Trouble and silence are alerts, each once.
func TestScanReport(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	other := m.connected("SRV-ONE")
	line := m.line()
	d, err := client.NewDevice(line, "scanner", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	d.Scanner = true
	if said, err := d.Join(); err != nil || said != "waiting" {
		t.Fatal(said, err)
	}
	if plain := m.joined("plain"); boss.AddScanner(t.Context(), plain.Code(), "PLAIN", boss.List.Groups[0].ID) == nil {
		t.Error("a device that doesn't want to be one")
	}
	check(t, boss.AddScanner(t.Context(), d.Code(), "SCAN-1", boss.List.Groups[0].ID))
	here := m.c.device(func(o *device) bool { return o.Name == "SCAN-1" })
	one := m.c.device(func(o *device) bool { return o.Name == "SRV-ONE" })
	report := func(from *device, by *client.Device, change func(*text.ScanReport)) int {
		r := text.ScanReport{MainKey: m.c.keys.MainKey, Scanner: here.sum, Number: 1, Made: uint64(time.Now().Unix()), Works: true, Engine: "1.4.6"}
		change(&r)
		s, err := by.Sign(r)
		check(t, err)
		b, err := json.Marshal(s)
		check(t, err)
		return m.says(from, "POST", "/v1/agent/scan/report", b)
	}
	why := scan.WhyOld
	for what, x := range map[string]struct {
		from   *device
		by     *client.Device
		change func(*text.ScanReport)
		code   int
	}{
		"another device":        {one, other, func(*text.ScanReport) {}, http.StatusForbidden},
		"signed by another one": {here, other, func(*text.ScanReport) {}, http.StatusBadRequest},
		"about another one":     {here, d, func(r *text.ScanReport) { r.Scanner = one.sum }, http.StatusBadRequest},
		"of another server":     {here, d, func(r *text.ScanReport) { r.MainKey[0]++ }, http.StatusBadRequest},
	} {
		if code := report(x.from, x.by, x.change); code != x.code {
			t.Errorf("%s: %d", what, code)
		}
	}
	if code := report(here, d, func(r *text.ScanReport) { r.Number = 5 }); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if code := report(here, d, func(r *text.ScanReport) { r.Number = 5 }); code != http.StatusBadRequest {
		t.Error("the same report again:", code)
	}
	report(here, d, func(r *text.ScanReport) { r.Number, r.Works, r.Why = 6, false, &why })
	if l := m.logs(papers.AlertScanner); !strings.HasPrefix(l, "||SCAN-1|the scanner's signatures are older than three days") {
		t.Error(l)
	}
	report(here, d, func(r *text.ScanReport) { r.Number, r.Works, r.Why = 7, false, &why })
	m.c.scannersSilent(time.Now().Add(23 * time.Hour))
	m.c.scannersSilent(time.Now().Add(25 * time.Hour))
	m.c.scannersSilent(time.Now().Add(26 * time.Hour))
	m.until("everybody has heard it", func() bool { return len(m.c.notes) == 0 })
	time.Sleep(100 * time.Millisecond)
	kinds, last := m.people.lines()
	n := 0
	for _, k := range kinds {
		if k == papers.AlertScanner {
			n++
		}
	}
	if n != 2 || last != "the scanner has said nothing for a day" {
		t.Error(n, last)
	}

	// Signatures: those that this server has, only for a scanner, and nothing else from that folder.
	systemSignatures = t.TempDir()
	folder := filepath.Join(m.folder, "state", "signatures")
	check(t, os.Mkdir(folder, 0o755))
	head := "ClamAV-VDB:27 Dec 2026 06-25 +0000:28223:355842:90:X:X:x:1798352728"
	check(t, os.WriteFile(filepath.Join(folder, "daily.cvd"), []byte(head+strings.Repeat(" ", 600)), 0o644))
	check(t, os.WriteFile(filepath.Join(folder, "secret"), []byte("x"), 0o644))
	for path, code := range map[string]int{"": 200, "/daily.cvd": 200, "/main.cvd": 404, "/secret": 403} {
		if got := m.says(here, "GET", "/v1/agent/signatures"+path, nil); got != code {
			t.Errorf("%q: %d", path, got)
		}
		if got := m.says(one, "GET", "/v1/agent/signatures"+path, nil); got != http.StatusForbidden {
			t.Errorf("another device, %q: %d", path, got)
		}
	}
}

// The scanner on this machine: only a full admin with a second factor, the released script, and two people as always.
// ESET beside ClamAV doesn't answer: that has a sentence of its own, and copies go to another scanner first (choose looks at Trouble).
func TestTroubleWithEset(t *testing.T) {
	why := scan.WhyEset
	if s := troubleOf(text.ScanReport{Why: &why, Engine: "1.4.6, ESET 13.2.58.0"}); !strings.HasPrefix(s, "ESET doesn't answer on the scanner") {
		t.Error(s)
	}
}

func TestScannerHere(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	ask := m.panel(petra)
	var x papers.ScannerHere
	check(t, ask("GET", "/scanner", nil, &x))
	if x.State != papers.ScannerNone || x.Memory == 0 {
		t.Errorf("%+v", x)
	}
	refused(t, papers.CodeNotAllowed, m.panel(bernd)("POST", "/scanner", nil, nil))
	refused(t, papers.CodeNotReady, m.panel(anna)("POST", "/scanner", nil, nil)) // she has no second factor
	needs := scannerNeeds
	t.Cleanup(func() { scannerNeeds = needs })
	scannerNeeds = 1 << 30
	refused(t, papers.CodeNotReady, ask("POST", "/scanner", nil, nil)) // too little memory
	scannerNeeds = 0
	refused(t, papers.CodeNoAgents, ask("POST", "/scanner", nil, nil))
	m.gives("0.9.3", map[string][]byte{"unix-setup": []byte("the script")})
	run := make(chan func() (string, error))
	var code string
	before := runSetup
	t.Cleanup(func() { runSetup = before })
	runSetup = func(_, script, address, c string) (string, error) {
		b, err := os.ReadFile(script)
		if code = c; err != nil || string(b) != "the script" || !strings.HasPrefix(address, "https://") {
			t.Errorf("%q %q %v", b, address, err)
		}
		return (<-run)()
	}
	state := func(want, why string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); x.State != want && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			x = papers.ScannerHere{}
			check(t, ask("GET", "/scanner", nil, &x))
		}
		if x.State != want || !strings.Contains(x.Why, why) {
			t.Errorf("%+v, expected %s", x, want)
		}
	}
	check(t, ask("POST", "/scanner", nil, &x))
	state(papers.ScannerInstall, "")
	refused(t, papers.CodeNotReady, ask("POST", "/scanner", nil, nil))
	run <- func() (string, error) { return "one\nThis system has no systemd\n", errors.New("exit status 1") }
	state(papers.ScannerFailed, "This system has no systemd")

	check(t, ask("POST", "/scanner", nil, &x))
	var d *client.Device
	run <- func() (string, error) {
		s, err := papers.JoinSettings("https://vpn.example.com", code, m.c.keys.server)
		check(t, err)
		d, err = client.NewDevice(s, "server", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
		check(t, err)
		d.Scanner = true
		_, err = d.Join()
		return "", err
	}
	state(papers.ScannerWaits, "")
	check(t, boss.AddScanner(t.Context(), d.Code(), "SERVER", boss.List.Groups[0].ID))
	m.serve(d)
	state(papers.ScannerRuns, "")
}

// With Docker the scanner's container waits beside this one. It gets a line by itself, once, and with a click another one.
func TestScannerBesideInDocker(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	m.gives("0.9.3", map[string][]byte{"unix-setup": []byte("the script")})
	needs, folder := scannerNeeds, besideFolder
	t.Cleanup(func() { scannerNeeds, besideFolder = needs, folder })
	scannerNeeds, besideFolder = 0, t.TempDir()
	m.c.mu.Lock()
	m.c.host.Containers, m.c.installers.Address = true, "https://192.168.1.10"
	m.c.mu.Unlock()
	file := filepath.Join(besideFolder, "new")
	line := func() (address, code string) {
		t.Helper()
		var b []byte
		for end := time.Now().Add(5 * time.Second); len(b) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			b, _ = os.ReadFile(file)
		}
		address, code, _ = strings.Cut(strings.TrimSpace(string(b)), " ")
		check(t, os.Remove(file))
		return address, code
	}

	m.c.scannerBeside()
	address, code := line()
	s, err := papers.JoinSettings("https://vpn.example.com", code, m.c.keys.server)
	check(t, err)
	if address != "https://192.168.1.10" {
		t.Errorf("%q", address)
	}
	d, err := client.NewDevice(s, "server", client.Post(http.DefaultClient, m.web(bernd)+"/agent/ask"))
	check(t, err)
	d.Scanner = true
	_, err = d.Join()
	check(t, err)
	if x := m.c.scannerHere(); x.State != papers.ScannerWaits && x.State != papers.ScannerInstall || x.Docker {
		t.Errorf("%+v", x)
	}
	check(t, boss.AddScanner(t.Context(), d.Code(), "SERVER", boss.List.Groups[0].ID))

	// Taken out: it doesn't come back by itself, only when somebody clicks.
	m.c.mu.Lock()
	m.c.installing = installing{}
	m.c.mu.Unlock()
	m.c.scannerBeside()
	m.c.scannerAgain()
	time.Sleep(200 * time.Millisecond)
	if _, err := os.Stat(file); err == nil {
		t.Error("it got a second line by itself")
	}
	var x papers.ScannerHere
	check(t, m.panel(remotehook.Caller{Person: "u9", Username: "petra", Admin: true})("POST", "/scanner", nil, &x))
	if _, code = line(); code == "" || x.Line != "" {
		t.Errorf("no new line, or one for root: %+v", x)
	}
}
