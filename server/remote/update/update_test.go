package update_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/text"
	"proidentity/remote/update"
	"proidentity/remote/update/updatetest"
)

var now = time.Date(2027, 6, 10, 12, 0, 0, 0, time.UTC)

func release(version, oldest string) *relsig.AgentRelease {
	return &relsig.AgentRelease{Version: version, Oldest: oldest, MinWindows: "10.0.17763", Date: now.Add(-24 * time.Hour)}
}

// installed is a device that has begun with 0.9.1 and has proven 0.9.2.
func installed(t *testing.T) *update.State {
	s := &update.State{}
	s.Install("0.9.1", nil)
	change(t, s, release("0.9.2", "0.0.0"))
	s.Connected(now)
	s.Ran(25*time.Hour, true)
	if s.Current != "0.9.2" || s.Previous != "0.9.1" || s.Trying != nil {
		t.Fatalf("%+v", s)
	}
	return s
}

func change(t *testing.T, s *update.State, r *relsig.AgentRelease) {
	t.Helper()
	if err := s.Takes(r, "", "", now); err != nil {
		t.Fatal(err)
	}
	s.Take(r, nil)
	if err := s.Switch(r.Version); err != nil {
		t.Fatal(err)
	}
}

func whole(string) bool { return true }

func runs(t *testing.T, s *update.State, broken ...string) update.Run {
	t.Helper()
	r, err := s.Start(func(v string) bool { return !slices.Contains(broken, v) })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTakes(t *testing.T) {
	s := installed(t)
	s.Lowest = "0.9.0"
	bad := *s
	bad.Bad = &text.WentBack{Version: "0.9.3", Why: update.WhyCrashed, At: uint64(now.Add(-23 * time.Hour).Unix())}
	trying := *s
	trying.Trying = &update.Trying{Version: "0.9.3"}
	for name, c := range map[string]struct {
		s                *update.State
		version          string
		damaged, windows string
		at               time.Duration
		want             error
	}{
		"a newer one":                          {s, "0.9.3", "", "10.0.17763", 0, nil},
		"much newer":                           {s, "1.10.0", "", "", 0, nil},
		"the same":                             {s, "0.9.2", "", "", 0, update.ErrNotNewer},
		"the same, its files are damaged":      {s, "0.9.2", "0.9.2", "", 0, nil},
		"an older one":                         {s, "0.9.1", "", "", 0, update.ErrNotNewer},
		"an older one, others are damaged":     {s, "0.9.1", "0.9.2", "", 0, update.ErrNotNewer},
		"below the lowest, also as a repair":   {s, "0.8.9", "0.8.9", "", 0, update.ErrLowest},
		"for a newer Windows":                  {s, "0.9.3", "", "10.0.14393", 0, update.ErrWindows},
		"it has just failed":                   {&bad, "0.9.3", "", "", 0, update.ErrBad},
		"it failed a day ago":                  {&bad, "0.9.3", "", "", 2 * time.Hour, nil},
		"the one after it":                     {&bad, "0.9.4", "", "", 0, nil},
		"the one that is tried just now":       {&trying, "0.9.3", "", "", 0, update.ErrNotNewer},
		"a newer one than the one being tried": {&trying, "0.9.4", "", "", 0, nil},
	} {
		if err := c.s.Takes(release(c.version, "0.0.0"), c.damaged, c.windows, now.Add(c.at)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.Switch("0.9.3"); err == nil {
		t.Error("a version starts that nobody has checked")
	}
}

func TestCrashes(t *testing.T) {
	s := installed(t)
	change(t, s, release("0.9.3", "0.9.2"))
	if r := runs(t, s); r.Version != "0.9.3" {
		t.Fatal(r)
	}
	s.Connected(now) // a version that ends right after connecting goes back, too
	if s.Crashed(now) || s.Crashed(now) || !s.Crashed(now) {
		t.Fatal("it doesn't go back after the third crash")
	}
	if r := runs(t, s); r.Version != "0.9.2" || s.Bad.Version != "0.9.3" || s.Bad.Why != update.WhyCrashed || s.Lowest != "0.9.2" {
		t.Errorf("%+v %+v", r, s)
	}
	for range 10 {
		if s.Crashed(now) {
			t.Error("a proven version goes back")
		}
	}
}

// The way back is no way to a version with a known hole.
func TestNeverBelowTheLowest(t *testing.T) {
	s := installed(t)
	change(t, s, release("0.9.5", "0.9.4"))
	for range 3 {
		if s.Ran(time.Hour, true) || s.Crashed(now) || s.Crashed(now) || !s.Crashed(now) || s.Bad.Version != "0.9.5" {
			t.Fatal("it doesn't look for a newer one after the third crash")
		}
		if r := runs(t, s); r != (update.Run{Version: "0.9.2", OnlyRepair: true}) {
			t.Fatalf("it goes back below the oldest one that may run: %+v", r)
		}
		s.Connected(now) // whatever that one says
		if s.Ran(9*time.Minute, true) || !s.Ran(time.Minute, true) {
			t.Fatal("the new one doesn't get another try after ten minutes")
		}
		if r := runs(t, s); r != (update.Run{Version: "0.9.5"}) || s.Trying.Connected {
			t.Fatalf("%+v", r)
		}
	}
	// If the new one is damaged, an old one runs only to load it again.
	if r := runs(t, s, "0.9.5"); !r.OnlyRepair || r.Damaged != "0.9.5" || r.Version != "0.9.2" {
		t.Errorf("%+v", r)
	}
	// A later release can't lower it.
	s.Take(release("0.9.6", "0.0.0"), nil)
	if err := s.Switch("0.9.6"); err != nil || s.Lowest != "0.9.4" {
		t.Error(s.Lowest, err)
	}
}

func TestNeverConnected(t *testing.T) {
	begin := func() *update.State {
		s := installed(t)
		change(t, s, release("0.9.3", "0.0.0"))
		return s
	}
	s := begin()
	if s.Ran(10*time.Hour, false) {
		t.Fatal("it goes back although nobody knows whether the server works")
	}
	if s.Ran(14*time.Minute, true) || !s.Ran(time.Minute, true) || runs(t, s).Version != "0.9.2" {
		t.Fatalf("after 15 minutes the one before doesn't run: %+v", s.Trying)
	}
	if s.Current != "0.9.2" || s.Previous != "0.9.1" {
		t.Error("the test has changed the versions that are there")
	}
	s.Connected(now)
	if s.Trying != nil || s.Bad == nil || s.Bad.Why != update.WhyNoLink || runs(t, s).Version != "0.9.2" {
		t.Errorf("the one before connects, and doesn't stay: %+v", s)
	}

	// Neither of them connects, so it is the network. The new one stays, and isn't tried like that again.
	s = begin()
	s.Ran(15*time.Minute, true)
	if s.Ran(9*time.Minute, true) || !s.Ran(time.Minute, true) || runs(t, s).Version != "0.9.3" || s.Bad != nil {
		t.Fatalf("%+v", s)
	}
	if s.Ran(100*time.Hour, true) {
		t.Error("the network is asked twice")
	}
	// Once it has been connected, a lost connection is never a reason.
	s = begin()
	s.Connected(now)
	if s.Ran(23*time.Hour, true) || s.Trying == nil {
		t.Error("it counts as proven too early, or goes back without a reason")
	}
	if s.Ran(time.Hour, true); s.Current != "0.9.3" || s.Previous != "0.9.2" {
		t.Errorf("not proven: %+v", s)
	}
	if want := []string{"0.9.1", "0.9.2", "0.9.3"}; !slices.Equal(s.Keeps(), want) { // the first one is the installed one
		t.Error(s.Keeps())
	}
}

func TestDamaged(t *testing.T) {
	s := installed(t)
	if r := runs(t, s); r != (update.Run{Version: "0.9.2"}) {
		t.Errorf("%+v", r)
	}
	if r := runs(t, s, "0.9.2"); r != (update.Run{Version: "0.9.1", Damaged: "0.9.2"}) {
		t.Errorf("%+v", r)
	}
	// It came once more: nothing else changes.
	s.Take(release("0.9.2", "0.0.0"), []update.Sum{{File: "agent", SHA256: "x"}})
	if s.Taken != nil || s.Trying != nil || len(s.Sums["0.9.2"]) != 1 {
		t.Errorf("%+v", s)
	}
	if _, err := s.Start(func(string) bool { return false }); err == nil {
		t.Error("a damaged version runs")
	}
}

func TestInstallAgain(t *testing.T) {
	s := installed(t)
	s.Install("0.9.0", nil)
	if s.Trying != nil || runs(t, s).Version != "0.9.2" {
		t.Error("an older installer puts the device back")
	}
	s.Install("0.9.7", nil)
	if s.Trying == nil || runs(t, s).Version != "0.9.7" || s.Crashed(now) || s.Crashed(now) || !s.Crashed(now) || runs(t, s).Version != "0.9.2" {
		t.Errorf("a newer one isn't tried like every update: %+v", s)
	}
	// An update waits, and meanwhile somebody installs a newer version by hand.
	s = installed(t)
	s.Take(release("0.9.4", "0.0.0"), nil)
	s.Install("0.9.5", nil)
	if err := s.Switch("0.9.4"); !errors.Is(err, update.ErrNotNewer) || s.Taken != nil || runs(t, s).Version != "0.9.5" {
		t.Errorf("the older one that has waited is started: %v, %+v", err, s)
	}
	// Without any update until now, the installer has replaced the only program that was there.
	s = &update.State{}
	s.Install("0.9.1", nil)
	s.Install("0.9.2", nil)
	if s.Current != "0.9.2" || s.Trying != nil || s.Lowest != "0.0.0" {
		t.Errorf("it waits for a way back that isn't there: %+v", s)
	}
}

func TestDue(t *testing.T) {
	at := func(hour int) time.Time { return time.Date(2027, 6, 10, hour, 30, 0, 0, time.Local) }
	night, day := &text.Hours{From: 22, To: 5}, &text.Hours{From: 12, To: 13}
	for _, c := range []struct {
		o    text.Offer
		hour int
		days int
		want bool
	}{
		{text.Offer{}, 9, 0, true}, {text.Offer{Hours: night}, 9, 0, false}, {text.Offer{Hours: night}, 22, 0, true}, {text.Offer{Hours: night}, 4, 0, true}, {text.Offer{Hours: night}, 5, 0, false},
		{text.Offer{Hours: day}, 12, 0, true}, {text.Offer{Hours: day}, 13, 0, false}, {text.Offer{Hours: night, Now: true}, 9, 0, true}, {text.Offer{Hours: night}, 9, 8, true},
	} {
		if got := update.Due(c.o, at(c.hour).AddDate(0, 0, -c.days), at(c.hour)); got != c.want {
			t.Errorf("%+v at %d after %d days: %v", c.o, c.hour, c.days, got)
		}
	}
}

// What a hacked server can't hide: the app goes by what the device has signed and by releases that it has checked itself.
func TestLate(t *testing.T) {
	r := release("0.9.3", "0.0.0")
	on := func(day int) time.Time { return now.AddDate(0, 0, day) }
	l, held := (update.Late{}).Look("0.9.2", r, on(0))
	for day := range 14 { // whatever the server shows meanwhile: always the same list, or that the device goes from one old version to another
		if l, held = l.Look([]string{"0.9.2", "0.9.1", "0.9.2"}[day%3], r, on(day)); held || l.Since != now.Unix() {
			t.Fatalf("day %d: %v %+v", day, held, l)
		}
	}
	if _, held = l.Look("0.9.1", r, on(14)); !held {
		t.Error("nobody hears that a device gets no updates")
	}
	if _, held = l.Look("0.9.2", release("0.9.4", "0.0.0"), on(14)); !held {
		t.Error("a further release begins the time anew")
	}
	if next, held := l.Look("0.9.3", r, on(14)); held || next != (update.Late{}) {
		t.Error("it has its update, and counts as late")
	}
	if next, held := l.Look("0.9.3", release("0.9.4", "0.0.0"), on(14)); held || next != (update.Late{Since: on(14).Unix(), Version: "0.9.4"}) {
		t.Errorf("it had its update, and now there is a newer one: %+v", next)
	}
	if next, held := l.Look("0.9.2", r, on(-365)); held || next.Since != on(-365).Unix() {
		t.Errorf("this clock was set back by a year: %+v", next)
	}
	if next, held := (update.Late{}).Look("0.9.2", nil, now); held || next != (update.Late{}) {
		t.Error("late behind nothing")
	}
	if update.NoNews(r, now) || !update.NoNews(r, now.AddDate(0, 0, 60)) {
		t.Error("NoNews")
	}
}

func TestRollout(t *testing.T) {
	devices := make([]update.Device, 30)
	for i := range devices {
		devices[i] = update.Device{Name: "PC", Version: "0.9.2", Lowest: "0.0.0", Connected: true}
	}
	gets := func(r *update.Rollout) (n int) {
		for i := range devices {
			if r.Offers(devices[i], devices) {
				devices[i].Offered = true
				n++
			}
		}
		return n
	}
	r := &update.Rollout{Version: "0.9.3"}
	if r.Look(devices, now); r.State != update.Testing || gets(r) != 2 { // one of 20
		t.Fatalf("%+v", r)
	}
	devices[0].Version, devices[0].Since = "0.9.3", now
	if r.Look(devices, now.Add(23*time.Hour)); r.State != update.Testing || gets(r) != 1 { // the other one of the two
		t.Error("to all before a day is over")
	}
	devices[0].Connected = false
	if r.Look(devices, now.Add(25*time.Hour)); r.State != update.Testing {
		t.Error("to all although nobody has come back")
	}
	devices[0].Connected = true
	if r.Look(devices, now.Add(25*time.Hour)); r.State != update.Wide || gets(r) != 29 {
		t.Errorf("not to all: %+v", r)
	}

	// With a test group only that one, and a device that went back stops it.
	for i := range devices {
		devices[i] = update.Device{Name: "PC", Version: "0.9.2", Lowest: "0.0.0", Test: i < 5}
	}
	r = &update.Rollout{Version: "0.9.3"}
	if r.Look(devices, now); gets(r) != 5 {
		t.Error("not exactly the test group")
	}
	devices[3].Back = &text.WentBack{Version: "0.9.3"}
	if !r.Look(devices, now) || r.State != update.Stopped || r.Look(devices, now) || r.Offers(devices[9], devices) {
		t.Errorf("it goes on, or tells it twice: %+v", r)
	}
	devices[9].Lowest = "0.9.3"
	if !r.Offers(devices[9], devices) {
		t.Error("a device that can do nothing but repair itself gets nothing")
	}
	if r.GoOn(false); r.Look(devices, now) || gets(r) != 30 || r.Now {
		t.Errorf("a person's word doesn't count: %+v", r)
	}
	if (&update.Rollout{Version: "0.9.2", State: update.Wide}).Offers(devices[9], devices) {
		t.Error("the same version is offered")
	}
}

func TestPackage(t *testing.T) {
	folder := updatetest.Folder(t, "0.9.3", "0.9.1", nil)
	open := func() error { _, err := update.Open(folder, updatetest.Keys(t)); return err }
	p, err := update.Open(folder, updatetest.Keys(t))
	if err != nil || p.Version != "0.9.3" {
		t.Fatal(err)
	}
	f, err := p.Open("linux-arm64")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	want, _ := p.File("linux-arm64")
	if err := errors.Join(update.Copy(&b, f, want), f.Close()); err != nil || b.String() != "agent 0.9.3 for linux-arm64" {
		t.Error(b.String(), err)
	}
	if err := update.Copy(&b, strings.NewReader("agent 0.9.3 for linux-arm64 and more"), want); err == nil {
		t.Error("a longer file is taken")
	}
	path := filepath.Join(folder, want.File)
	good, _ := os.ReadFile(path)
	put := func(path string, b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(path, bytes.Replace(good, []byte("9"), []byte("8"), 1))
	if err := open(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Error("a changed file:", err)
	}
	os.Remove(path)
	if err := open(); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a missing file:", err)
	}
	put(path, good)
	put(filepath.Join(folder, "other"), nil)
	if err := open(); err == nil || !strings.Contains(err.Error(), "doesn't name") {
		t.Error("a file that nobody has signed:", err)
	}
	os.Remove(filepath.Join(folder, "other"))
	put(filepath.Join(folder, update.FileSignatures), []byte(updatetest.Private(t)["next-release"].Sign(t, p.Text)))
	if err := open(); !errors.Is(err, relsig.ErrUnknownKey) {
		t.Error("another key:", err)
	}
	put(filepath.Join(folder, update.FileSignatures), []byte(p.Signatures))
	if _, err := update.Open(folder, &relsig.Keys{}); !errors.Is(err, relsig.ErrNoKeys) {
		t.Error("a program without keys takes it:", err)
	}
}

// relsig is changed in the client and copied to the server and from there to here. Only the text of the agent (agent.go) is here alone:
// with it a normal build of the server would be another one than that of the public source.
func TestRelsigIsTheSame(t *testing.T) {
	files := func(root string) map[string]string {
		found := map[string]string{}
		if err := fs.WalkDir(os.DirFS(root), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(filepath.Join(root, path))
			found[path] = strings.ReplaceAll(string(b), "\r\n", "\n")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	here, server := files("../relsig"), files("../../relsig")
	delete(here, "agent.go")
	delete(here, "agent_test.go")
	if len(here) < 10 || len(here) != len(server) {
		t.Errorf("%d files here and %d in the server", len(here), len(server))
	}
	for path, b := range server {
		if here[path] != b {
			t.Errorf("relsig/%s differs", path)
		}
	}
}

func TestSaid(t *testing.T) {
	for _, line := range []string{update.SayAlive, update.SayWorks, update.SayConnected, update.SayTake, update.SayRemoved} {
		if word, _, err := update.Said(line); err != nil || word != line {
			t.Errorf("%s: %v", line, err)
		}
	}
	if word, version, err := update.Said("switch 0.9.10"); err != nil || word != update.SaySwitch || version != "0.9.10" {
		t.Error(word, version, err)
	}
	for _, line := range []string{"", "ALIVE", "alive ", "switch", "switch 0.9", "switch ../0.9.1", "switch 0.9.1 x", "switch 0.9.01", "switch 0.9.1\n", "remove", strings.Repeat("x", 1000)} {
		if _, _, err := update.Said(line); err == nil {
			t.Errorf("%.40q is taken", line)
		}
	}
	if update.Pause(1) != time.Second || update.Pause(3) != 30*time.Second || update.Pause(99) != time.Minute {
		t.Error("the pauses")
	}
}
