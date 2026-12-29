package daemon

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/testrelease"
	"wg-client/internal/update"
	"wg-client/relsig"
)

// testKeys returns the public test keys of relsig: "release", "offline",
// "next-release" and "next-offline".
var testKeys = sync.OnceValue(func() map[string]testrelease.Key {
	keys, err := testrelease.Keys()
	if err != nil {
		panic(err)
	}
	return keys
})

// feed is what a management server has: releases, and their packages by file name.
type feed struct {
	old      map[string]any // the part for apps before 0.7.40
	releases []relsig.Entry
	files    map[string][]byte
}

// newFeed returns a feed with one release, signed with this test key, or not at all.
func newFeed(t *testing.T, version string, pkg []byte, key string) *feed {
	t.Helper()
	f := &feed{files: map[string][]byte{}}
	f.add(t, key, version, pkg, nil)
	return f
}

// add puts one more release at the end. change may change its text before it's signed.
func (f *feed) add(t *testing.T, key, version string, pkg []byte, change func(*relsig.Release)) *relsig.Entry {
	t.Helper()
	ext := map[string]string{"windows": ".msi", "darwin": ".pkg"}[runtime.GOOS]
	if ext == "" {
		t.Skip("updates are not supported on this platform")
	}
	r := testrelease.Describe(relsig.AppRelease, update.CurrentPlatform(), version, "ProIdentity-Access-"+version+ext, pkg, feedDate)
	if change != nil {
		change(&r)
	}
	text, err := r.Text()
	e := relsig.Entry{Text: text, URL: "/api/v1/client-updates/" + r.System + "/" + r.File}
	if key != "" {
		e, err = testKeys()[key].Entry(r)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.files[r.File] = pkg
	f.releases = append(f.releases, e)
	return &f.releases[len(f.releases)-1]
}

// feedDate is the date of the releases that tests make.
var feedDate = time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.URL.Path)
	if name == "latest" {
		all := map[string]any{"releases": f.releases}
		maps.Copy(all, f.old)
		json.NewEncoder(w).Encode(all)
	} else if pkg, ok := f.files[name]; ok {
		w.Write(pkg)
	} else {
		http.NotFound(w, r)
	}
}

func (f *feed) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}

type harness struct {
	u       *Updater
	mu      sync.Mutex
	ran     []string
	states  []ipc.UpdateState
	events  []ipc.Event
	done    chan struct{}
	doneOne sync.Once
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	old := update.Version
	update.Version = "0.7.2"
	t.Cleanup(func() { update.Version = old })

	h := &harness{done: make(chan struct{})}
	h.u = NewUpdater(filepath.Join(t.TempDir(), "updates"), func(evt ipc.Event) {
		var st ipc.UpdateState
		json.Unmarshal(evt.Payload, &st)
		h.mu.Lock()
		h.states = append(h.states, st)
		h.events = append(h.events, evt)
		h.mu.Unlock()
		if st.State == "failed" || st.State == "installing" {
			h.doneOne.Do(func() { close(h.done) })
		}
	}, func() []ipc.Principal { return []ipc.Principal{{UserID: "S-1-5-21-test"}} })
	h.u.keys = func() *relsig.Keys {
		return &relsig.Keys{Release: testKeys()["release"].Public(), Offline: testKeys()["offline"].Public()}
	}
	h.u.now = func() time.Time { return feedDate.AddDate(0, 0, 1) }
	h.u.prepare = func(dir string) error { return os.MkdirAll(dir, 0o700) }
	h.u.onServer = func() bool { return false }
	h.u.pause = 0
	h.u.run = func(pkg *heldPackage, version, dir string, _ []ipc.Principal, _ func(error)) error {
		defer pkg.release()
		h.mu.Lock()
		h.ran = append(h.ran, pkg.path)
		h.mu.Unlock()
		return nil
	}
	return h
}

func (h *harness) wait(t *testing.T) ipc.UpdateState {
	t.Helper()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("update did not finish")
	}
	// Let the install goroutine publish its final state.
	time.Sleep(50 * time.Millisecond)
	return h.status()
}

func (h *harness) status() ipc.UpdateState { return h.u.UpdateStatus(ipc.Principal{}) }

func (h *harness) installs() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.ran)
}

func TestCheckReportsSignedNewerUpdate(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	h := newHarness(t)

	st, err := h.u.CheckUpdate(ipc.Principal{}, f.serve(t).URL)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "available" || st.LatestVersion != "0.7.3" {
		t.Fatalf("got %+v, want available 0.7.3", st)
	}
}

// Servers before 0.7.40 have no releases. Whatever version they name, with whatever
// signature: this app takes nothing that only the old key signed.
func TestOldPartOfTheFeedIsNeverLookedAt(t *testing.T) {
	r := testrelease.Describe(relsig.AppRelease, update.CurrentPlatform(), "9.9.9", "ProIdentity-Access-9.9.9.msi", []byte("installer"), feedDate)
	data, err := testrelease.Feed(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &feed{files: map[string][]byte{r.File: []byte("installer")}}
	if err := json.Unmarshal(data, &f.old); err != nil || f.old["signature"] == "" {
		t.Fatalf("%v %v", f.old, err)
	}
	h := newHarness(t)
	st, err := h.u.CheckUpdate(ipc.Principal{}, f.serve(t).URL)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "up_to_date" {
		t.Fatalf("got %q, want up_to_date", st.State)
	}
}

func TestCheckRejectsUnsignedNewerUpdate(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "")
	h := newHarness(t)
	if _, err := h.u.CheckUpdate(ipc.Principal{}, f.serve(t).URL); err == nil {
		t.Fatal("unsigned update accepted")
	}
}

func TestInstallRunsVerifiedPackage(t *testing.T) {
	pkg := []byte(strings.Repeat("genuine installer ", 1000))
	f := newFeed(t, "0.7.3", pkg, "release")
	h := newHarness(t)

	if err := h.u.InstallUpdate(ipc.Principal{Username: "alice"}, f.serve(t).URL); err != nil {
		t.Fatal(err)
	}
	if st := h.wait(t); st.State != "installing" {
		t.Fatalf("state %q (%s), want installing", st.State, st.Error)
	}
	if len(h.ran) != 1 {
		t.Fatalf("installer ran %d times", len(h.ran))
	}
	got, err := os.ReadFile(h.ran[0])
	if err != nil || string(got) != string(pkg) {
		t.Fatal("installer was not handed the downloaded package")
	}
	stage := filepath.Dir(h.ran[0])
	if filepath.Dir(stage) != h.u.dir {
		t.Fatalf("package outside the protected folder: %s", h.ran[0])
	}
	// Its folder is new for this update, and goes with the next one.
	if !strings.HasPrefix(filepath.Base(stage), stagePrefix) {
		t.Fatalf("package not in a folder of its own: %s", h.ran[0])
	}
	cleanUpdateDir(h.u.dir)
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("old package folder kept: %v", err)
	}
}

// Whoever answers the request is untrusted: nothing it says reaches users
// unless the release key signed it.
func TestUnsignedStringsAreNeverRepeated(t *testing.T) {
	const hostile = "Call 555-0100 to renew your licence"
	old := map[string]any{"version": "9.0.0", "notes": hostile, "filename": hostile, "platform": update.CurrentPlatform()}
	text := func(version, notes string) []byte {
		return []byte("proidentity-app-release-v1\nversion:" + fmt.Sprint(len(version)) + ":" + version + "\nnotes:" + fmt.Sprint(len(notes)) + ":" + notes + "\n")
	}
	for name, releases := range map[string]any{
		"only the old part": nil,
		"not a list":        hostile,
		"not an entry":      []any{hostile},
		"no signature":      []any{relsig.Entry{Text: text("9.0.0", hostile), Sigs: hostile, URL: hostile}},
		"another key":       []any{relsig.Entry{Text: text("9.0.0", hostile), Sigs: testKeys()["next-release"].Sign(text("9.0.0", hostile)), URL: "/x"}},
		"strange key name":  []any{relsig.Entry{Text: text("9.0.0", hostile), Sigs: "key " + hostile + "\n", URL: "/x"}},
	} {
		h := newHarness(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			feed := maps.Clone(old)
			feed["releases"] = releases
			json.NewEncoder(w).Encode(feed)
		}))
		st, err := h.u.CheckUpdate(ipc.Principal{}, srv.URL)
		srv.Close()
		got := fmt.Sprintf("%+v %v", st, err)
		if strings.Contains(got, "555-0100") {
			t.Errorf("%s: repeated to the user: %s", name, got)
		}
		if st != nil && (st.State != "up_to_date" || st.LatestVersion != "") {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestSignedOlderReleaseStillReportsItsVersion(t *testing.T) {
	f := newFeed(t, "0.7.1", []byte("installer"), "release")
	h := newHarness(t)
	st, err := h.u.CheckUpdate(ipc.Principal{}, f.serve(t).URL)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "up_to_date" || st.LatestVersion != "0.7.1" {
		t.Fatalf("got %+v", st)
	}
}

func TestReleaseBuildsRefusePlainHTTP(t *testing.T) {
	devBuild = false
	defer func() { devBuild = true }()
	for _, bad := range []string{"http://127.0.0.1:8080", "http://localhost:8080"} {
		if _, err := parseServerURL(bad); err == nil {
			t.Errorf("%q accepted by a release build", bad)
		}
	}
	if _, err := parseServerURL("https://vpn.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestInstallRejectsTamperedPackage(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("genuine installer"), "release")
	for name := range f.files {
		f.files[name] = []byte("evil installer!!!") // same length, different bytes
	}
	h := newHarness(t)

	if err := h.u.InstallUpdate(ipc.Principal{}, f.serve(t).URL); err != nil {
		t.Fatal(err)
	}
	st := h.wait(t)
	if st.State != "failed" || !strings.Contains(st.Error, "checksum") {
		t.Fatalf("got %q %q, want checksum failure", st.State, st.Error)
	}
	if len(h.ran) != 0 {
		t.Fatal("installer ran for a tampered package")
	}
	entries, _ := os.ReadDir(h.u.dir)
	for _, e := range entries {
		if e.Name() != prefsFile {
			t.Fatalf("tampered download left behind: %v", entries)
		}
	}
}

func TestInstallRejectsForeignKey(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "next-release")
	h := newHarness(t)

	if err := h.u.InstallUpdate(ipc.Principal{}, f.serve(t).URL); err != nil {
		t.Fatal(err)
	}
	if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
		t.Fatalf("package signed with another key was installed (%q)", st.State)
	}
}

func TestInstallRejectsOtherPlatform(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	f.releases = nil
	f.add(t, "release", "0.7.3", []byte("installer"), func(r *relsig.Release) {
		if r.System == "windows-amd64" {
			r.System, r.File = "darwin-arm64", "ProIdentity-Access-0.7.3.pkg"
		} else {
			r.System, r.File = "windows-amd64", "ProIdentity-Access-0.7.3.msi"
		}
	})
	h := newHarness(t)

	if err := h.u.InstallUpdate(ipc.Principal{}, f.serve(t).URL); err != nil {
		t.Fatal(err)
	}
	if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
		t.Fatalf("package for another platform was installed (%q)", st.State)
	}
}

func TestServerURLMustBeHTTPS(t *testing.T) {
	for _, bad := range []string{"http://vpn.example.com", "ftp://x", "file:///c:/x", "", "not a url"} {
		if _, err := parseServerURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"https://vpn.example.com", "https://vpn.example.com/", "http://127.0.0.1:8080", "http://localhost:8080"} {
		if _, err := parseServerURL(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
}

// Regression: the app quits when "installing" is announced, so the users to
// reopen it for must be captured before that, or nothing gets relaunched.
func TestInstallReopensAppForRequesterEvenAfterAppsQuit(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	h := newHarness(t)
	h.u.principals = func() []ipc.Principal { return nil } // every app already quit
	var got []ipc.Principal
	h.u.run = func(pkg *heldPackage, version, dir string, users []ipc.Principal, _ func(error)) error {
		pkg.release()
		got = users
		return nil
	}

	if err := h.u.InstallUpdate(ipc.Principal{UserID: "S-1-5-21-alice", Username: "alice"}, f.serve(t).URL); err != nil {
		t.Fatal(err)
	}
	h.wait(t)
	if len(got) != 1 || got[0].UserID != "S-1-5-21-alice" {
		t.Fatalf("app would be reopened for %v, want alice", got)
	}
}

func TestPeriodicCheckOpensAppForUsersWithoutIt(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	h := newHarness(t)
	h.u.principals = func() []ipc.Principal { return []ipc.Principal{{UserID: "running"}} }
	h.u.activeUsers = func() []string { return []string{"running", "idle", "snoozed"} }
	opened := make(chan string, 8)
	h.u.openApp = func(ids []string) { opened <- ids[0] }

	if _, err := h.u.CheckUpdate(ipc.Principal{UserID: "running"}, f.serve(t).URL); err != nil { // remembers the server
		t.Fatal(err)
	}
	h.u.SnoozeUpdate(ipc.Principal{UserID: "snoozed"}, "0.7.3")

	h.u.periodicCheck()
	h.u.periodicCheck() // the same version is offered only once per boot
	time.Sleep(50 * time.Millisecond)
	close(opened)
	var got []string
	for id := range opened {
		got = append(got, id)
	}
	if len(got) != 1 || got[0] != "idle" {
		t.Fatalf("opened the app for %v, want only [idle]", got)
	}
}

func TestMandatoryUpdateIgnoresLater(t *testing.T) {
	f := &feed{files: map[string][]byte{}}
	f.add(t, "release", "0.7.3", []byte("installer"), func(r *relsig.Release) { r.Mandatory = true })
	h := newHarness(t)
	h.u.principals = func() []ipc.Principal { return nil }
	h.u.activeUsers = func() []string { return []string{"bob"} }
	opened := make(chan string, 2)
	h.u.openApp = func(ids []string) { opened <- ids[0] }

	h.u.CheckUpdate(ipc.Principal{UserID: "bob"}, f.serve(t).URL)
	h.u.SnoozeUpdate(ipc.Principal{UserID: "bob"}, "0.7.3")
	h.u.periodicCheck()
	select {
	case id := <-opened:
		if id != "bob" {
			t.Fatalf("opened for %q", id)
		}
	case <-time.After(time.Second):
		t.Fatal("mandatory update was not offered after Later")
	}
}

func TestUpdatePrefsSurviveRestart(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	h := newHarness(t)
	srv := f.serve(t)
	h.u.CheckUpdate(ipc.Principal{UserID: "carol"}, srv.URL)
	h.u.SnoozeUpdate(ipc.Principal{UserID: "carol"}, "0.7.3")

	again := NewUpdater(h.u.dir, nil, func() []ipc.Principal { return nil })
	if again.sources["carol"].URL != srv.URL {
		t.Fatalf("server not remembered: %v", again.sources)
	}
	if !again.snoozed("carol", "0.7.3") || again.snoozed("carol", "0.7.4") {
		t.Fatal("Later not remembered per version")
	}
}

// An update installed by an older service may leave an empty reopen list;
// the new service then reopens the app for the signed-in users.
func TestResumeAfterUpdateFallsBackToSignedInUsers(t *testing.T) {
	h := newHarness(t)
	os.MkdirAll(h.u.dir, 0o700)
	writeRelaunchMarker(h.u.dir, update.Version, nil)
	h.u.activeUsers = func() []string { return []string{"S-1-5-21-dave"} }
	opened := make(chan []string, 1)
	h.u.openApp = func(ids []string) { opened <- ids }

	h.u.ResumeAfterUpdate()
	select {
	case ids := <-opened:
		if len(ids) != 1 || ids[0] != "S-1-5-21-dave" {
			t.Fatalf("reopened for %v", ids)
		}
	case <-time.After(time.Second):
		t.Fatal("app not reopened after update")
	}
}

// Background checks go to the remembered servers, so one mustn't get there just
// by answering.
func TestOnlyASignedFeedBecomesTheRememberedSource(t *testing.T) {
	h := newHarness(t)
	alice := ipc.Principal{UserID: "alice"}
	good := newFeed(t, "0.7.3", []byte("installer"), "release").serve(t)
	if _, err := h.u.CheckUpdate(alice, good.URL); err != nil {
		t.Fatal(err)
	}
	if h.u.sources["alice"].URL != good.URL {
		t.Fatalf("signed feed not remembered: %v", h.u.sources)
	}

	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	for name, url := range map[string]string{
		"unsigned":              newFeed(t, "0.7.3", []byte("x"), "").serve(t).URL,
		"signed by another key": newFeed(t, "0.7.3", []byte("x"), "next-release").serve(t).URL,
		"before 0.7.40":         (&feed{old: map[string]any{"version": "0.7.39"}}).serve(t).URL,
		"nothing published":     missing.URL,
	} {
		h.u.CheckUpdate(alice, url)
		if h.u.sources["alice"].URL != good.URL {
			t.Fatalf("%s replaced the source: %v", name, h.u.sources)
		}
	}
}

// Anyone can copy the feed that's current today, signature included, and
// serve it for good. That must not stop this computer finding later updates.
func TestAnotherUsersServerDoesNotHideUpdates(t *testing.T) {
	h := newHarness(t)
	h.u.principals = func() []ipc.Principal { return nil }
	h.u.activeUsers = func() []string { return nil }

	real := newFeed(t, "0.7.2", []byte("installer"), "release") // what's installed
	srv := real.serve(t)
	copied := newFeed(t, "0.7.2", []byte("installer"), "release").serve(t)
	silent := httptest.NewServer(http.NotFoundHandler())
	silent.Close()
	h.u.sources["carol"] = updateSource{URL: silent.URL, Used: time.Now()} // doesn't answer any more
	h.u.CheckUpdate(ipc.Principal{UserID: "alice"}, srv.URL)
	h.u.CheckUpdate(ipc.Principal{UserID: "mallory"}, copied.URL)

	h.u.periodicCheck()
	if st := h.status(); st.State != "up_to_date" || st.LatestVersion != "0.7.2" {
		t.Fatalf("before the release: %+v", st)
	}
	*real = *newFeed(t, "0.7.4", []byte("installer"), "release")
	h.u.periodicCheck()
	if st := h.status(); st.State != "available" || st.LatestVersion != "0.7.4" {
		t.Fatalf("the update isn't found: %+v", st)
	}

	// Of several updates, the newest.
	h.u.CheckUpdate(ipc.Principal{UserID: "mallory"}, newFeed(t, "0.7.3", []byte("installer"), "release").serve(t).URL)
	h.u.periodicCheck()
	if st := h.status(); st.LatestVersion != "0.7.4" {
		t.Fatalf("offered %s, want the newest", st.LatestVersion)
	}
}

// The state is one for all users, but only what all their servers say may take an
// update off it: one user's server must not hide it from the others.
func TestAnotherUsersCheckDoesNotHideAnUpdate(t *testing.T) {
	h := newHarness(t)
	h.u.principals = func() []ipc.Principal { return nil }
	h.u.activeUsers = func() []string { return nil }
	alice, bob := ipc.Principal{UserID: "alice"}, ipc.Principal{UserID: "bob"}
	fresh := func(version string) *feed {
		f := &feed{files: map[string][]byte{}}
		f.add(t, "release", version, []byte("installer"), func(r *relsig.Release) { r.Mandatory = version == "0.7.4" })
		return f
	}
	hers, his := fresh("0.7.4"), fresh("0.7.2")
	aliceURL, bobURL := hers.serve(t).URL, his.serve(t).URL
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	offered := func(when string) {
		t.Helper()
		h.mu.Lock()
		defer h.mu.Unlock()
		if st := h.status(); st.State != "available" || st.LatestVersion != "0.7.4" || !st.Mandatory {
			t.Errorf("%s: the state is %+v", when, st)
		}
		for _, st := range h.states {
			if st.State != "available" || st.LatestVersion != "0.7.4" {
				t.Errorf("%s: sent to everyone: %+v", when, st)
			}
		}
		h.states = nil
	}
	check := func(p ipc.Principal, url string) *ipc.UpdateState {
		t.Helper()
		st, err := h.u.CheckUpdate(p, url)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	check(alice, aliceURL)
	for when, url := range map[string]string{
		"nothing published": missing.URL,
		"the installed one": bobURL,
		"an older update":   fresh("0.7.3").serve(t).URL,
		"an older server":   (&feed{}).serve(t).URL,
	} {
		// Bob can install it as well, so that's what his app gets.
		if st := check(bob, url); st.State != "available" || st.LatestVersion != "0.7.4" {
			t.Errorf("%s: bob gets %+v", when, st)
		}
		offered(when)
	}

	// Found on Bob's server too, which then takes it back.
	*his = *fresh("0.7.4")
	check(bob, bobURL)
	h.u.periodicCheck()
	*his = *fresh("0.7.2")
	check(bob, bobURL)
	offered("taken back by bob's server")

	h.u.periodicCheck()
	offered("periodic check")

	// Alice's server gives no valid answer for a moment.
	*hers = *newFeed(t, "9.9.9", []byte("x"), "")
	h.u.periodicCheck()
	offered("no valid answer from alice's server")

	// A failed install stays on record too.
	h.u.set(ipc.UpdateState{State: "failed", LatestVersion: "0.7.4"})
	check(bob, bobURL)
	if st := h.status(); st.State != "failed" {
		t.Errorf("after a failed install: %+v", st)
	}

	// Taken back by all of them.
	*hers = *fresh("0.7.2")
	h.u.periodicCheck()
	if st := h.status(); st.State != "up_to_date" {
		t.Errorf("still offered: %+v", st)
	}
}

// With one server for everyone here, a check says what it has right away.
func TestCheckTakesAnUpdateBackIfThereIsOnlyOneServer(t *testing.T) {
	h := newHarness(t)
	f := newFeed(t, "0.7.4", []byte("installer"), "release")
	srv := f.serve(t)
	h.u.CheckUpdate(ipc.Principal{UserID: "alice"}, srv.URL)
	h.u.CheckUpdate(ipc.Principal{UserID: "bob"}, srv.URL+"/")
	*f = *newFeed(t, "0.7.2", []byte("installer"), "release")
	if st, err := h.u.CheckUpdate(ipc.Principal{UserID: "alice"}, srv.URL); err != nil || st.State != "up_to_date" {
		t.Fatalf("got %+v %v", st, err)
	}
	if st := h.status(); st.State != "up_to_date" {
		t.Fatalf("still offered: %+v", st)
	}
}

// A slow answer to a check must not replace the progress of an install that has
// started since.
func TestLateCheckLeavesAnInstallAlone(t *testing.T) {
	if !updatesSupported {
		t.Skip("updates are not supported on this platform")
	}
	h := newHarness(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		<-answer
		http.NotFound(w, r)
	}))
	defer slow.Close()
	done := make(chan *ipc.UpdateState, 1)
	go func() {
		st, _ := h.u.CheckUpdate(ipc.Principal{UserID: "bob"}, slow.URL)
		done <- st
	}()
	<-asked
	h.u.mu.Lock()
	h.u.busy = true
	h.u.mu.Unlock()
	h.u.set(ipc.UpdateState{State: "downloading", LatestVersion: "0.7.4", Progress: 40})
	close(answer)
	if st := <-done; st == nil || st.State != "downloading" {
		t.Errorf("bob gets %+v", st)
	}
	if st := h.status(); st.State != "downloading" || st.Progress != 40 {
		t.Errorf("progress lost: %+v", st)
	}
}

// Whoever accepts an update gets it, also when it was found on the server of
// somebody else on this computer.
func TestInstallUsesTheServerTheUpdateWasFoundOn(t *testing.T) {
	h := newHarness(t)
	old := newFeed(t, "0.7.2", []byte("installer"), "release").serve(t)
	h.u.CheckUpdate(ipc.Principal{UserID: "alice"}, newFeed(t, "0.7.3", []byte("installer"), "release").serve(t).URL)
	if err := h.u.InstallUpdate(ipc.Principal{UserID: "bob"}, old.URL); err != nil {
		t.Fatal(err)
	}
	if st := h.wait(t); st.State != "installing" || len(h.ran) != 1 {
		t.Fatalf("state %q (%s), installer ran %d times", st.State, st.Error, len(h.ran))
	}
}

// If that fails, the server is still only its own user's business.
func TestRequesterDoesNotSeeAnotherUsersServerInAnError(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	bobs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/latest") {
			f.ServeHTTP(w, r)
			return
		}
		panic(http.ErrAbortHandler) // breaks off the download
	}))
	defer bobs.Close()
	alices := httptest.NewServer(http.NotFoundHandler())
	alices.Close()

	h := newHarness(t)
	h.u.CheckUpdate(ipc.Principal{UserID: "bob"}, bobs.URL)
	if err := h.u.InstallUpdate(ipc.Principal{UserID: "alice"}, alices.URL); err != nil {
		t.Fatal(err)
	}
	if st := h.wait(t); st.State != "failed" || !strings.Contains(st.Error, "could not be downloaded") {
		t.Fatalf("got %+v", st)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, evt := range h.events {
		if strings.Contains(string(evt.Payload), "127.0.0.1") {
			t.Errorf("sent to %q: %s", evt.Only, evt.Payload)
		}
	}
}

func TestPeriodicCheckAsksALimitedNumberOfServers(t *testing.T) {
	h := newHarness(t)
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[strings.Split(r.URL.Path, "/")[1]]++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()
	for i := 0; i < 3*maxAskSources; i++ {
		for _, user := range []string{"a", "b"} { // two users of each server
			h.u.sources[fmt.Sprint(user, i)] = updateSource{URL: fmt.Sprintf("%s/s%d", srv.URL, i), Used: time.Unix(int64(i), 0)}
		}
	}
	h.u.periodicCheck()
	if len(asked) != maxAskSources || asked[fmt.Sprintf("s%d", 3*maxAskSources-1)] != 1 {
		t.Fatalf("asked %v", asked)
	}
	for i := 0; i < 2*maxSources; i++ {
		h.u.rememberSource(ipc.Principal{UserID: fmt.Sprint("user", i)}, srv.URL)
	}
	if len(h.u.sources) != maxSources {
		t.Fatalf("remembers %d servers", len(h.u.sources))
	}
}

// Up to 0.7.36 there was one server for all users.
func TestSourceOfAnEarlierVersionIsKept(t *testing.T) {
	h := newHarness(t)
	srv := newFeed(t, "0.7.3", []byte("installer"), "release").serve(t)
	os.MkdirAll(h.u.dir, 0o700)
	until, _ := json.Marshal(time.Now().Add(time.Hour))
	os.WriteFile(filepath.Join(h.u.dir, prefsFile), []byte(`{"source":"`+srv.URL+`","snoozes":{"carol":{"version":"0.7.3","until":`+string(until)+`}}}`), 0o600)

	h.u.loadPrefs()
	h.u.principals = func() []ipc.Principal { return nil }
	h.u.activeUsers = func() []string { return nil }
	h.u.periodicCheck()
	if st := h.status(); st.State != "available" {
		t.Fatalf("the earlier server isn't asked: %+v", st)
	}
	if !h.u.snoozed("carol", "0.7.3") {
		t.Fatal("Later was forgotten")
	}
	h.u.CheckUpdate(ipc.Principal{UserID: "alice"}, srv.URL)
	again := NewUpdater(h.u.dir, nil, nil)
	if len(again.sources) != 1 || again.sources["alice"].URL != srv.URL {
		t.Fatalf("after alice's app used it: %v", again.sources)
	}
}

// update.state goes to every user of this computer; which server somebody uses
// is only for them.
func TestOtherUsersDoNotSeeTheServerInAnError(t *testing.T) {
	if !updatesSupported {
		t.Skip("updates are not supported on this platform")
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("{"))
	}))
	defer cut.Close()
	for name, addr := range map[string]string{"unreachable": gone.URL, "cut off": cut.URL} {
		h := newHarness(t)
		if err := h.u.InstallUpdate(ipc.Principal{UserID: "alice"}, addr); err != nil {
			t.Fatal(err)
		}
		if st := h.wait(t); st.State != "failed" || st.Error == "" || strings.Contains(st.Error, "127.0.0.1") {
			t.Errorf("%s: for everyone: %+v", name, st)
		}
		h.mu.Lock()
		last := h.events[len(h.events)-1]
		for _, evt := range h.events {
			if evt.Only == "" && strings.Contains(string(evt.Payload), "127.0.0.1") {
				t.Errorf("%s: sent to everyone: %s", name, evt.Payload)
			}
		}
		h.mu.Unlock()
		if last.Only != "alice" || !strings.Contains(string(last.Payload), "failed") {
			t.Errorf("%s: alice gets no details: %+v", name, last)
		}
	}
}

// On macOS nobody told the service that the installer had failed: the app had
// closed itself for the update and didn't come back.
func TestFailedInstallerIsReportedAndTheAppReopened(t *testing.T) {
	if !updatesSupported {
		t.Skip("updates are not supported on this platform")
	}
	for name, timeout := range map[string]time.Duration{"it says so": time.Minute, "it never ends": 100 * time.Millisecond} {
		h := newHarness(t)
		opened := make(chan []string, 1)
		h.u.openApp = func(ids []string) { opened <- ids }
		h.u.run = func(pkg *heldPackage, version, dir string, users []ipc.Principal, onFail func(error)) error {
			pkg.release()
			writeRelaunchMarker(dir, version, users)
			failed := filepath.Join(filepath.Dir(pkg.path), "failed")
			go watchInstaller(failed, 5*time.Millisecond, timeout, onFail)
			if timeout == time.Minute {
				return os.WriteFile(failed, nil, 0o600)
			}
			return nil
		}
		if err := h.u.InstallUpdate(ipc.Principal{UserID: "alice"}, newFeed(t, "0.7.3", []byte("installer"), "release").serve(t).URL); err != nil {
			t.Fatal(err)
		}
		select {
		case ids := <-opened:
			if len(ids) == 0 || ids[0] != "alice" {
				t.Errorf("%s: reopened for %v", name, ids)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the app wasn't reopened", name)
		}
		if st := h.status(); st.State != "failed" || st.Error == "" {
			t.Errorf("%s: state %+v", name, st)
		}
	}
}

func TestInstallerIsNotReportedAfterAnotherUpdateTookOver(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg-1")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Millisecond, func() { os.Remove(dir) })
	watchInstaller(filepath.Join(dir, "failed"), 5*time.Millisecond, 10*time.Second, func(err error) { t.Errorf("reported: %v", err) })
}
