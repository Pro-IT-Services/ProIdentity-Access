package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wg-client/internal/ipc"
	"wg-client/internal/testrelease"
	"wg-client/internal/update"
	v0_7_2 "wg-client/internal/update/released/v0_7_2"
	v0_7_38 "wg-client/internal/update/released/v0_7_38"
	"wg-client/relsig"
)

var alice, bob = ipc.Principal{UserID: "alice"}, ipc.Principal{UserID: "bob"}

func emptyFeed() *feed { return &feed{files: map[string][]byte{}} }

func needs(minOS string) func(*relsig.Release) {
	return func(r *relsig.Release) { r.MinOS = minOS }
}

func mustCheck(t *testing.T, h *harness, p ipc.Principal, url string) *ipc.UpdateState {
	t.Helper()
	st, err := h.u.CheckUpdate(p, url)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// counter is a server that no app should ever ask.
func counter(t *testing.T, next http.Handler) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

// The address of a package isn't signed. A changed one must not tell a foreign server
// who asks for updates.
func TestPackageAddressMustBeAPathOnTheSameServer(t *testing.T) {
	good := newFeed(t, "0.7.3", []byte("installer"), "release")
	other, asked := counter(t, good)
	path := good.releases[0].URL
	host := strings.TrimPrefix(other.URL, "http://")
	for _, address := range []string{
		other.URL + path, "https://" + host + path, "//" + host + path, "///" + host + path, "http:" + path, "http:/" + path,
		strings.TrimPrefix(path, "/"), "", "//", "?x", "user@" + host + path, "\t" + path,
	} {
		f := newFeed(t, "0.7.3", []byte("installer"), "release")
		f.releases[0].URL = address
		h := newHarness(t)
		if st, err := h.u.CheckUpdate(alice, f.serve(t).URL); err == nil {
			t.Errorf("%q accepted: %+v", address, st)
		}
		h.u.InstallUpdate(alice, f.serve(t).URL)
		if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
			t.Errorf("%q installed: %+v", address, st)
		}
		// Only this entry is left out.
		f.add(t, "release", "0.7.4", []byte("installer"), nil)
		if st := mustCheck(t, newHarness(t), alice, f.serve(t).URL); st.LatestVersion != "0.7.4" {
			t.Errorf("%q hides the next entry: %+v", address, st)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the other server was asked %d times", n)
	}

	server, _ := url.Parse("https://vpn.example.com")
	u, err := packageURL(server, "/api/v1/client-updates/windows-amd64/x.msi")
	if err != nil || u.String() != "https://vpn.example.com/api/v1/client-updates/windows-amd64/x.msi" {
		t.Fatalf("a path became %v (%v)", u, err)
	}
	// What a browser would take for another host stays on this one.
	for _, ref := range []string{`/\evil.example.com/x`, "/../../x", "/%2F/evil.example.com/x"} {
		if u, err := packageURL(server, ref); err == nil && u.Host != "vpn.example.com" {
			t.Errorf("%s leads to %s", ref, u)
		}
	}
}

func TestRedirectsStayOnTheSameServer(t *testing.T) {
	good := newFeed(t, "0.7.3", []byte("installer"), "release")
	other, asked := counter(t, good) // the same host, another port
	for _, what := range []string{"/latest", ".msi", ".pkg"} {
		if strings.HasPrefix(what, ".") && !strings.HasSuffix(good.releases[0].URL, what) {
			continue
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, what) {
				http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
				return
			}
			good.ServeHTTP(w, r)
		}))
		h := newHarness(t)
		h.u.InstallUpdate(alice, srv.URL)
		if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
			t.Errorf("redirect of %s followed: %+v", what, st)
		}
		srv.Close()
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the other server was asked %d times", n)
	}

	// On the server itself they are fine.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/moved"); ok {
			r.URL.Path = rest
			good.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "/moved"+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	h := newHarness(t)
	h.u.InstallUpdate(alice, srv.URL)
	if st := h.wait(t); st.State != "installing" || len(h.ran) != 1 {
		t.Errorf("redirect on the same server: %+v", st)
	}

	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"https://vpn.example.com/a", "https://VPN.example.com:443/b", true},
		{"https://vpn.example.com/a", "https://vpn.example.com:8443/a", false},
		{"https://vpn.example.com/a", "http://vpn.example.com/a", false},
		{"https://vpn.example.com:80/a", "http://vpn.example.com/a", false},
		{"https://vpn.example.com/a", "https://vpn.example.com.evil.example/a", false},
		{"https://vpn.example.com/a", "https://vpn.example.com@evil.example/a", false},
	} {
		a, _ := url.Parse(c.a)
		b, _ := url.Parse(c.b)
		if sameServer(a, b) != c.same {
			t.Errorf("%s and %s: the same is not %v", c.a, c.b, c.same)
		}
	}
}

func TestPackageMustFitTheSystem(t *testing.T) {
	for name, change := range map[string]func(*relsig.Release){
		"another kind of file": func(r *relsig.Release) { r.File = "ProIdentity-Access-0.7.3.exe" },
		"too large":            func(r *relsig.Release) { r.Size = update.MaxPackageSize + 1 },
		"label of the server":  func(r *relsig.Release) { r.Label = relsig.ServerRelease },
	} {
		f := emptyFeed()
		f.add(t, "release", "0.7.3", []byte("installer"), change)
		if st, err := newHarness(t).u.CheckUpdate(alice, f.serve(t).URL); err == nil {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// A real older version, newer than the installed one, is what a hacked server could
// still offer: for example one with a hole that was closed since.
func TestServerCannotGoBack(t *testing.T) {
	h := newHarness(t)
	var f feed
	srv := f.serve(t)
	offer := func(version string) { f = *newFeed(t, version, []byte("installer"), "release") }
	offer("0.7.5")
	if st := mustCheck(t, h, alice, srv.URL); st.LatestVersion != "0.7.5" || st.State != "available" {
		t.Fatalf("%+v", st)
	}
	offer("0.7.4")
	back := func(when string) {
		t.Helper()
		if st := mustCheck(t, h, alice, srv.URL); st.State != "up_to_date" || st.LatestVersion != "" {
			t.Errorf("%s: %+v", when, st)
		}
		h.u.periodicCheck()
		if st := h.status(); st.State != "up_to_date" {
			t.Errorf("%s, periodic check: %+v", when, st)
		}
	}
	back("older one")

	// Bob has never seen a newer one there, and what his own server has doesn't count
	// for Alice's.
	bobs := newFeed(t, "0.7.9", []byte("installer"), "release").serve(t)
	mustCheck(t, h, bob, bobs.URL)
	offer("0.7.6")
	if st := h.u.sources["alice"]; st.URL != srv.URL {
		t.Fatal(st)
	}
	got, err := h.u.fetch(t.Context(), srv.URL, "alice")
	if err != nil || !got.newer() || got.chosen.Version != "0.7.6" {
		t.Errorf("bob's server hides what alice's has: %+v %v", got, err)
	}

	// Remembered over a restart.
	delete(h.u.sources, "bob")
	h.u.savePrefs()
	offer("0.7.4")
	h.restart()
	back("after a restart")

	// An install asks again, so it can't get an older one either.
	h.u.InstallUpdate(alice, srv.URL)
	time.Sleep(200 * time.Millisecond)
	if len(h.ran) != 0 || h.status().State != "failed" {
		t.Errorf("installed: %+v", h.status())
	}
	offer("0.7.6")
	if st := mustCheck(t, h, alice, srv.URL); st.State != "available" {
		t.Errorf("the same as before: %+v", st)
	}
}

// restart replaces the service with one that knows only what is stored.
func (h *harness) restart() {
	u := NewUpdater(h.u.dir, h.u.emit, h.u.principals)
	u.keys, u.osVersion, u.now, u.prepare = h.u.keys, h.u.osVersion, h.u.now, h.u.prepare
	u.onServer = h.u.onServer
	u.run, u.pause, u.activeUsers = h.u.run, h.u.pause, h.u.activeUsers
	u.loadList() // with these keys
	h.u = u
}

// Whoever steals the release key needs only one signed text, and no package, to name
// the highest version there is and a date far ahead. Once that key is withdrawn, both
// must count for nothing, or the computer gets no update of its own server any more.
func TestWithdrawnKeyLeavesNothingBehind(t *testing.T) {
	k := testKeys()
	const far = "999999999.0.0"
	in2099 := func(r *relsig.Release) { r.Date = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC) }
	savedDate := update.BuildDate
	defer func() { update.BuildDate = savedDate }()
	update.BuildDate = "2027-01-10T07:00:00Z"

	for _, by := range []string{"list", "update"} {
		for _, restart := range []bool{false, true} {
			name := fmt.Sprintf("new key by %s, restart %v", by, restart)
			h := newHarness(t)
			again := func() {
				if restart {
					h.restart()
				}
			}
			var f, bobsFeed feed // Bob's server never sends the list
			srv, bobs := f.serve(t), bobsFeed.serve(t)
			f = *emptyFeed()
			f.add(t, "release", far, []byte("x"), in2099)
			bobsFeed = f
			for user, url := range map[ipc.Principal]string{alice: srv.URL, bob: bobs.URL} {
				if st := mustCheck(t, h, user, url); st.LatestVersion != far {
					t.Fatalf("%s: %+v", name, st)
				}
			}
			again()

			list := ""
			if by == "list" {
				list = k["offline"].List(1, feedDate, k["next-release"])
			} else {
				h.u.keys = func() *relsig.Keys {
					return &relsig.Keys{Release: k["next-release"].Public(), Offline: k["offline"].Public(), Number: 1}
				}
				h.u.loadList() // as at the start of the new program
			}
			offer := func(version string) {
				f = *emptyFeed()
				f.add(t, "next-release", version, []byte("installer"), nil).Sigs += list
			}
			offer("0.7.60")
			for _, when := range []string{"first", "second"} {
				if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.LatestVersion != "0.7.60" {
					t.Errorf("%s, %s check: %+v", name, when, st)
				}
				again()
			}
			// With the new key it counts as before: the server can't go back.
			offer("0.7.55")
			if got, err := h.u.fetch(t.Context(), srv.URL, "alice"); err != nil || got.newer() {
				t.Errorf("%s, gone back: %+v %v", name, got, err)
			}
			offer("0.7.60")
			h.u.InstallUpdate(alice, srv.URL)
			for i := 0; i < 100 && h.installs() == 0; i++ {
				time.Sleep(20 * time.Millisecond)
			}
			if h.installs() != 1 {
				t.Errorf("%s: not installed: %+v", name, h.status())
			}

			// The false date is gone too.
			h.u.now = func() time.Time { return feedDate.AddDate(0, 0, 61) }
			if st := h.u.UpdateStatus(alice); st.OldInfo != "2027-01-15T10:00:00Z" {
				t.Errorf("%s: old information of alice: %q", name, st.OldInfo)
			}
			if st := h.u.UpdateStatus(bob); st.OldInfo != "2027-01-10T07:00:00Z" {
				t.Errorf("%s: old information of bob: %q", name, st.OldInfo)
			}
		}
	}
}

// The offer itself goes too, also if another user's server made it and says nothing
// new since: with it on display, nobody would see the real one.
func TestOfferOfAWithdrawnKeyGoes(t *testing.T) {
	k := testKeys()
	h := newHarness(t)
	false99 := newFeed(t, "999999999.0.0", []byte("x"), "release").serve(t)
	real := emptyFeed()
	real.add(t, "next-release", "0.7.60", []byte("installer"), nil).Sigs += k["offline"].List(1, feedDate, k["next-release"])
	mustCheck(t, h, bob, false99.URL)
	if st := mustCheck(t, h, alice, real.serve(t).URL); st.LatestVersion != "0.7.60" {
		t.Errorf("alice: %+v", st)
	}
	h.u.periodicCheck()
	if st := h.status(); st.State != "available" || st.LatestVersion != "0.7.60" {
		t.Errorf("periodic check: %+v", st)
	}

	// The same if the periodic check asks the false server first, and only then gets
	// the list from the other one.
	h = newHarness(t)
	h.u.sources["bob"] = updateSource{URL: false99.URL, Used: feedDate.Add(time.Hour)}
	h.u.sources["alice"] = updateSource{URL: real.serve(t).URL, Used: feedDate}
	for range 2 {
		h.u.periodicCheck()
	}
	if st := h.status(); st.State != "available" || st.LatestVersion != "0.7.60" {
		t.Errorf("list from the second server: %+v", st)
	}
}

// Only what an app could have taken counts, or one entry that is too new for this
// system would hide the one that fits.
func TestReleasesThatDontFitDontCountAsOffered(t *testing.T) {
	h := newHarness(t)
	h.u.osVersion = func() (string, error) { return "13.7", nil }
	f := emptyFeed()
	f.add(t, "release", "0.7.9", []byte("a"), needs("14.0"))
	f.add(t, "release", "0.7.8", []byte("a"), nil).URL = "https://other.example.com/x"
	f.add(t, "release", "0.7.5", []byte("a"), needs("13.0"))
	srv := f.serve(t)
	for range 2 {
		if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.LatestVersion != "0.7.5" {
			t.Fatalf("%+v", st)
		}
	}
}

// Now and then the system doesn't say what it is, for example when memory runs out. A
// release that is too new for it may be on offer then, but must not count for ever.
func TestUnknownSystemDoesntCountWhatItOffers(t *testing.T) {
	h := newHarnessOn(t, "13.6")
	known := h.u.osVersion
	f := emptyFeed()
	f.add(t, "release", "0.7.50", []byte("a"), needs("14.0"))
	f.add(t, "release", "0.7.45", []byte("a"), needs("13.0"))
	srv := f.serve(t)
	fits := func(when string) {
		t.Helper()
		if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.LatestVersion != "0.7.45" {
			t.Errorf("%s: %+v", when, st)
		}
	}
	for name, unknown := range map[string]func() (string, error){
		"an error": func() (string, error) { return "", errors.New("cannot allocate memory") },
		"nothing":  func() (string, error) { return "", nil },
	} {
		h.u.osVersion = unknown
		mustCheck(t, h, alice, srv.URL)
		h.u.osVersion = known
		fits("after " + name)
		h.restart()
		fits("after " + name + " and a restart")
	}

	// What counted before still does.
	h.u.osVersion = func() (string, error) { return "", errors.New("no answer") }
	f.releases = nil
	f.add(t, "release", "0.7.44", []byte("a"), nil)
	if st := mustCheck(t, h, alice, srv.URL); st.State != "up_to_date" || st.LatestVersion != "" {
		t.Errorf("gone back: %+v", st)
	}
}

func TestServersRememberedPerUserAreLimited(t *testing.T) {
	h := newHarness(t)
	now := feedDate
	h.u.now = func() time.Time { now = now.Add(time.Minute); return now }
	got := &published{chosen: &offering{Release: &relsig.Release{Version: "0.7.3"}}, date: feedDate}
	for i := range maxSources + 3 {
		h.u.wentBack("https://vpn.example.com", []string{fmt.Sprint("user", i)}, got)
	}
	if _, first := h.u.seen["user0"]; len(h.u.seen) != maxSources || first {
		t.Errorf("%d users", len(h.u.seen))
	}
	for i := range maxSeen + 3 {
		h.u.wentBack(fmt.Sprintf("https://s%d.example.com", i), []string{"alice"}, got)
	}
	_, first := h.u.seen["alice"]["https://s0.example.com"]
	_, last := h.u.seen["alice"][fmt.Sprintf("https://s%d.example.com", maxSeen+2)]
	if len(h.u.seen["alice"]) != maxSeen || first || !last {
		t.Errorf("%d servers: %v", len(h.u.seen["alice"]), h.u.seen["alice"])
	}
}

// The state for a computer that can't run the newest version.
func TestSystemTooOld(t *testing.T) {
	needed, system, name, enough := "13.0", "12.7.6", "macOS 13", []string{"13.0", "13.0.1", "26.1"}
	if runtime.GOOS == "windows" {
		needed, system, name, enough = "10.0.22000", "10.0.19045", "Windows 11", []string{"10.0.22000", "10.0.26100"}
	}
	old := system
	f := emptyFeed()
	f.add(t, "release", "0.7.41", []byte("installer"), needs(needed))
	srv := f.serve(t)
	h := newHarness(t)
	h.u.osVersion = func() (string, error) { return system, nil }
	is := func(when string, st ipc.UpdateState) {
		t.Helper()
		if st.State != "system_too_old" || st.LatestVersion != "0.7.41" || st.NeedsSystem != name || st.Error != "" {
			t.Errorf("%s: %+v", when, st)
		}
	}
	is("check", *mustCheck(t, h, alice, srv.URL))
	h.u.periodicCheck()
	is("periodic check", h.status())
	h.u.InstallUpdate(alice, srv.URL)
	if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
		t.Errorf("installed: %+v", st)
	}

	// Another user's server that has nothing new doesn't hide it.
	h = newHarness(t)
	h.u.osVersion = func() (string, error) { return system, nil }
	mustCheck(t, h, alice, srv.URL)
	mustCheck(t, h, bob, newFeed(t, "0.7.2", []byte("x"), "release").serve(t).URL)
	h.u.periodicCheck()
	is("two servers", h.status())

	for _, system = range enough {
		if st := mustCheck(t, newHarnessOn(t, system), alice, srv.URL); st.State != "available" {
			t.Errorf("%s: %+v", system, st)
		}
	}
	if runtime.GOOS == "windows" {
		system, name = "10.0.20348", "Windows Server 2025"
		h = newHarnessOn(t, system)
		h.u.onServer = func() bool { return true }
		is("on a server", *mustCheck(t, h, alice, srv.URL))
	}
	// If the system doesn't say what it is, the package itself still checks it.
	h = newHarness(t)
	h.u.osVersion = func() (string, error) { return "", errors.New("no answer") }
	if st := mustCheck(t, h, alice, srv.URL); st.State != "available" {
		t.Errorf("unknown system: %+v", st)
	}
	// Installed already, for example by hand: nothing to say.
	update.Version = "0.7.41"
	if st := mustCheck(t, newHarnessOn2(t, old, "0.7.41"), alice, srv.URL); st.State != "up_to_date" {
		t.Errorf("installed already: %+v", st)
	}
}

// Windows 11 also calls itself 10.0, so with the bare number people on Windows 10 would
// think that they have what the update needs.
func TestSystemsHaveTheirUsualNames(t *testing.T) {
	for _, c := range []struct{ system, version, name string }{
		{"server", "10.0.10240", "Windows Server 2016"},
		{"server", "10.0.14393", "Windows Server 2016"},
		{"server", "10.0.17763", "Windows Server 2019"},
		{"server", "10.0.19045", "Windows Server 2022"},
		{"server", "10.0.20348", "Windows Server 2022"},
		{"server", "10.0.22000", "Windows Server 2025"},
		{"server", "10.0.26100", "Windows Server 2025"},
		{"server", "10.0.30000", "Windows Server 2025 (30000)"},
		{"windows", "10.0.10240", "Windows 10"},
		{"windows", "10.0.17763", "Windows 10 (17763)"},
		{"windows", "10.0.19045", "Windows 10 (19045)"},
		{"windows", "10.0.22000", "Windows 11"},
		{"windows", "10.0.26100", "Windows 11 (26100)"},
		{"windows", "10.0", "Windows 10"},
		{"darwin", "12.0", "macOS 12"},
		{"darwin", "13.0", "macOS 13"},
		{"darwin", "13.5", "macOS 13.5"},
	} {
		if got := systemName(c.system, c.version, c.system == "server"); got != c.name {
			t.Errorf("%s %s is called %q, not %q", c.system, c.version, got, c.name)
		}
	}
}

func newHarnessOn(t *testing.T, system string) *harness {
	h := newHarness(t)
	h.u.osVersion = func() (string, error) { return system, nil }
	return h
}

func newHarnessOn2(t *testing.T, system, installed string) *harness {
	h := newHarnessOn(t, system)
	update.Version = installed
	return h
}

func TestThisSystemHasAVersion(t *testing.T) {
	if !updatesSupported {
		t.Skip("updates are not supported on this platform")
	}
	v, err := osVersion()
	r := testrelease.Describe(relsig.AppRelease, update.CurrentPlatform(), "0.7.40", "a.msi", []byte("x"), feedDate)
	r.MinOS = v // must have the form that the signed texts have
	if _, terr := r.Text(); err != nil || terr != nil || !relsig.Newer(v, "10.0") {
		t.Fatalf("%q: %v %v", v, err, terr)
	}
}

// A Mac on macOS 13 that skipped versions, when the newest one needs 14.
func TestOlderSystemGetsTheLastVersionForIt(t *testing.T) {
	f := emptyFeed()
	f.add(t, "release", "0.7.50", []byte("a"), needs("14.0"))
	f.add(t, "release", "0.7.45", []byte("a"), needs("13.0"))
	if st := mustCheck(t, newHarnessOn(t, "13.6"), alice, f.serve(t).URL); st.State != "available" || st.LatestVersion != "0.7.45" {
		t.Errorf("macOS 13: %+v", st)
	}
	if st := mustCheck(t, newHarnessOn(t, "14.0"), alice, f.serve(t).URL); st.LatestVersion != "0.7.50" {
		t.Errorf("macOS 14: %+v", st)
	}
	// With that one installed it says why there is nothing newer.
	if st := mustCheck(t, newHarnessOn2(t, "13.6", "0.7.45"), alice, f.serve(t).URL); st.State != "system_too_old" || st.LatestVersion != "0.7.50" {
		t.Errorf("macOS 13 afterwards: %+v", st)
	}
}

// After both keys were replaced one after the other, an app that skipped versions
// knows neither of them. The entry in between brings it the new offline key.
func TestAppThatSkippedANewOfflineKeyTakesTheStepInBetween(t *testing.T) {
	k := testKeys()
	f := emptyFeed()
	newest := f.add(t, "next-release", "0.7.60", []byte("newest"), nil)
	newest.Sigs += k["next-offline"].List(1, feedDate, k["next-release"])
	f.add(t, "release", "0.7.55", []byte("between"), nil)
	srv := f.serve(t)

	h := newHarness(t)
	if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.LatestVersion != "0.7.55" {
		t.Fatalf("old app: %+v", st)
	}
	// 0.7.55 has the new offline key built in.
	h.u.keys = func() *relsig.Keys {
		return &relsig.Keys{Release: k["release"].Public(), Offline: k["next-offline"].Public()}
	}
	update.Version = "0.7.55"
	if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.LatestVersion != "0.7.60" {
		t.Fatalf("app 0.7.55: %+v", st)
	}
	// Now the withdrawn key counts nowhere any more, also after a restart and when the
	// server holds the list back.
	forged := newFeed(t, "9.9.9", []byte("x"), "release").serve(t)
	restarted := newHarness(t)
	update.Version = "0.7.55"
	restarted.u = NewUpdater(h.u.dir, nil, h.u.principals)
	restarted.u.keys, restarted.u.prepare, restarted.u.now = h.u.keys, h.u.prepare, h.u.now
	restarted.u.loadList()
	for name, u := range map[string]*Updater{"running": h.u, "restarted": restarted.u} {
		if st, err := u.CheckUpdate(alice, forged.URL); err == nil || !strings.Contains(err.Error(), "withdrawn") {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}
}

// The list in one entry withdraws the key of another, wherever it stands.
func TestListOfKeysCountsForAllEntries(t *testing.T) {
	k := testKeys()
	f := emptyFeed()
	f.add(t, "release", "0.7.70", []byte("a"), nil)
	f.add(t, "next-release", "0.7.60", []byte("a"), nil).Sigs += k["offline"].List(1, feedDate, k["next-release"])
	if st := mustCheck(t, newHarness(t), alice, f.serve(t).URL); st.LatestVersion != "0.7.60" {
		t.Errorf("%+v", st)
	}
}

func TestUnknownKeyIsNamed(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "next-release")
	srv := f.serve(t)
	h := newHarness(t)
	if st, err := h.u.CheckUpdate(alice, srv.URL); err == nil || err.Error() != ipc.UpdateUnknownKey {
		t.Errorf("%+v %v", st, err)
	}
	h.u.InstallUpdate(alice, srv.URL)
	if st := h.wait(t); st.State != "failed" || st.Error != ipc.UpdateUnknownKey {
		t.Errorf("%+v", st)
	}
	// The same if another entry fails for another reason.
	f.releases = append([]relsig.Entry{{Text: []byte("x"), Sigs: "x"}}, f.releases...)
	if _, err := h.u.CheckUpdate(alice, srv.URL); err == nil || err.Error() != ipc.UpdateUnknownKey {
		t.Errorf("second entry: %v", err)
	}
	// In the background it's only in the log.
	h = newHarness(t)
	h.u.sources["alice"] = updateSource{URL: srv.URL}
	h.u.periodicCheck()
	if len(h.states) != 0 {
		t.Errorf("sent: %+v", h.states)
	}
}

// A program built with Go before 1.27 keeps a list with a damaged ML-DSA half. The
// next one finds that out. The withdrawn key must not come back, and people see why
// there are no updates.
func TestDamagedListOfKeys(t *testing.T) {
	k := testKeys()
	list := k["offline"].List(1, feedDate, k["next-release"])
	before, after, _ := strings.Cut(list, "keys-mldsa65 ")
	_, after, _ = strings.Cut(after, "\n")
	damaged := before + "keys-mldsa65 AAAA\n" + after // damaged also for Go 1.26

	h := newHarness(t)
	if err := h.u.writeFile(listFile, []byte(damaged)); err != nil {
		t.Fatal(err)
	}
	h.u.loadList()
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	srv := f.serve(t)
	if _, err := h.u.CheckUpdate(alice, srv.URL); err == nil || !strings.Contains(err.Error(), "withdrawn") {
		t.Errorf("the withdrawn key counts again: %v", err)
	}
	f.releases = nil
	f.add(t, "next-release", "0.7.3", []byte("installer"), nil)
	if _, err := h.u.CheckUpdate(alice, srv.URL); err == nil || err.Error() != ipc.UpdateKeysDamaged {
		t.Errorf("the new key counts already: %v", err)
	}
	if st := mustCheck(t, h, alice, (&feed{}).serve(t).URL); st.State != "up_to_date" || st.Warning != ipc.UpdateKeysDamaged {
		t.Errorf("nobody sees it: %+v", st)
	}
	restarted := NewUpdater(h.u.dir, nil, nil) // its built-in keys know nothing of this list
	restarted.keys = h.u.keys
	restarted.loadList()
	restarted.change(ipc.UpdateState{State: "idle"})
	if st := restarted.UpdateStatus(alice); st.Warning != ipc.UpdateKeysDamaged {
		t.Errorf("after a restart: %+v", st)
	}

	f.releases[0].Sigs += list
	if st := mustCheck(t, h, alice, srv.URL); st.State != "available" || st.Warning != "" {
		t.Errorf("with the complete list: %+v", st)
	}
	if kept, _ := os.ReadFile(filepath.Join(h.u.dir, listFile)); string(kept) != list {
		t.Error("the complete list wasn't kept")
	}
}

// One good signature isn't enough: both halves of the key have to have signed this text.
func TestBothSignaturesAreRequired(t *testing.T) {
	f := newFeed(t, "0.7.3", []byte("installer"), "release")
	srv := f.serve(t)
	good := strings.SplitAfter(f.releases[0].Sigs, "\n") // key, ed25519, mldsa65
	other := strings.SplitAfter(testKeys()["release"].Sign([]byte("x")), "\n")
	for what, sigs := range map[string]string{
		"without Ed25519": good[0] + good[2], "Ed25519 of another text": good[0] + other[1] + good[2],
		"without ML-DSA": good[0] + good[1], "ML-DSA of another text": good[0] + good[1] + other[2],
	} {
		f.releases[0].Sigs = sigs
		h := newHarness(t)
		if st, err := h.u.CheckUpdate(alice, srv.URL); err == nil {
			t.Errorf("%s: %+v", what, st)
		}
		h.u.InstallUpdate(alice, srv.URL)
		if st := h.wait(t); st.State != "failed" || len(h.ran) != 0 {
			t.Errorf("%s installed: %+v", what, st)
		}
	}
}

// Every bad entry is only left out itself, and nobody reads more than three.
func TestEntriesAreCheckedOneByOne(t *testing.T) {
	good := newFeed(t, "0.7.3", []byte("installer"), "release")
	entry, _ := json.Marshal(good.releases[0])
	changed := good.releases[0]
	changed.Text = bytes.Replace(changed.Text, []byte("0.7.3"), []byte("0.7.4"), 1)
	tampered, _ := json.Marshal(changed)
	path := good.releases[0].URL
	serve := func(releases ...string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				good.ServeHTTP(w, r)
				return
			}
			w.Write([]byte(`{"releases":[` + strings.Join(releases, ",") + `]}`))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	for name, bad := range map[string]string{
		"null": "null", "a number": "5", "a text": `"x"`, "a list": "[]", "empty": "{}", "not base64": `{"text":"!","sigs":"x"}`, "changed": string(tampered),
	} {
		for _, releases := range [][]string{{bad, string(entry)}, {string(entry), bad}, {bad, bad, string(entry)}} {
			if st, err := newHarness(t).u.CheckUpdate(alice, serve(releases...)); err != nil || st.State != "available" || st.LatestVersion != "0.7.3" {
				t.Errorf("%s: %+v %v", name, st, err)
			}
		}
		if st, err := newHarness(t).u.CheckUpdate(alice, serve(bad)); err == nil {
			t.Errorf("%s alone: %+v", name, st)
		}
		if st, err := newHarness(t).u.CheckUpdate(alice, serve(bad, bad, bad, string(entry))); err == nil {
			t.Errorf("%s: a fourth entry was read: %+v", name, st)
		}
	}
	for _, none := range []string{"", "null"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if none == "" {
				w.Write([]byte(`{"releases":[]}`))
			} else {
				w.Write([]byte(`{"releases":null}`))
			}
		}))
		if st := mustCheck(t, newHarness(t), alice, srv.URL); st.State != "up_to_date" {
			t.Errorf("no entries: %+v", st)
		}
		srv.Close()
	}
}

// fullFeed is as large as a feed can get: after a withdrawal, with three releases that
// all bring the list of keys, and as many notes as a text can hold.
func fullFeed(t *testing.T) (*feed, []byte) {
	t.Helper()
	k := testKeys()
	list := k["offline"].List(1, feedDate, k["next-release"])
	f := emptyFeed()
	for _, version := range []string{"0.7.99", "0.7.98", "0.7.97"} {
		f.add(t, "next-release", version, []byte("installer"), func(r *relsig.Release) {
			text, _ := r.Text()
			r.Notes = strings.Repeat("n", relsig.MaxText-len(text)-3)
			if text, err := r.Text(); err != nil || len(text) != relsig.MaxText {
				t.Fatalf("%d bytes: %v", len(text), err)
			}
		}).Sigs += list
	}
	name := "ProIdentity-Access-0.7.40" + filepath.Ext(f.releases[0].URL)
	bridge := testrelease.Describe(relsig.AppRelease, update.CurrentPlatform(), "0.7.40", name, []byte("the bridge"), feedDate)
	data, err := testrelease.Feed(bridge, f.releases)
	if err != nil {
		t.Fatal(err)
	}
	return f, data
}

// Apps before 0.7.40 stop reading after 64 KB, and so does this one.
func TestLargestFeedCanBeRead(t *testing.T) {
	f, data := fullFeed(t)
	if len(data) >= 64<<10 {
		t.Fatalf("%d bytes", len(data))
	}
	t.Logf("%d bytes", len(data))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/latest") {
			w.Write(data)
			return
		}
		f.ServeHTTP(w, r)
	}))
	defer srv.Close()
	h := newHarness(t)
	h.u.InstallUpdate(alice, srv.URL)
	if st := h.wait(t); st.State != "installing" || st.LatestVersion != "0.7.99" {
		t.Errorf("%+v", st)
	}
}

// Released apps check the old part with the code they have, for ever. It leads them to
// the bridge, whatever releases stand beside it.
func TestReleasedAppsAcceptTheOldPart(t *testing.T) {
	_, data := fullFeed(t)
	public, err := base64.StdEncoding.DecodeString(testrelease.OldKey())
	if err != nil {
		t.Fatal(err)
	}
	v0_7_2.Version = "0.7.2"
	m, err := v0_7_2.Fetch(bytes.NewReader(data), func(m *v0_7_2.Manifest) error { return m.VerifyWith(public) }, update.CurrentPlatform())
	if err != nil || m.Version != "0.7.40" || !strings.HasPrefix(m.URL, "/api/v1/client-updates/") {
		t.Errorf("0.7.2: %+v %v", m, err)
	}
	v0_7_38.Version = "0.7.38"
	m2, err := v0_7_38.Fetch(bytes.NewReader(data), func(m *v0_7_38.Manifest) error { return m.VerifyWith(public) }, update.CurrentPlatform())
	if err != nil || m2.Version != "0.7.40" || !strings.HasPrefix(m2.URL, "/api/v1/client-updates/") {
		t.Errorf("0.7.38: %+v %v", m2, err)
	}
}

// Somebody who holds updates back is only noticed by the date.
func TestOldInformationIsShown(t *testing.T) {
	saved := update.BuildDate
	defer func() { update.BuildDate = saved }()
	update.BuildDate = "2027-01-10T08:00:00+01:00"
	built := time.Date(2027, 1, 10, 7, 0, 0, 0, time.UTC)
	silent := (&feed{}).serve(t)
	f := newFeed(t, "0.7.2", []byte("installer"), "release") // the installed one, of the 15th
	good := f.serve(t)

	h := newHarness(t)
	at := func(d time.Duration) { h.u.now = func() time.Time { return built.Add(d) } }
	const day = 24 * time.Hour
	at(60 * day)
	if st := mustCheck(t, h, alice, silent.URL); st.OldInfo != "" {
		t.Errorf("after 60 days: %+v", st)
	}
	at(61 * day)
	if st := mustCheck(t, h, alice, silent.URL); st.State != "up_to_date" || st.OldInfo != "2027-01-10T07:00:00Z" {
		t.Errorf("after 61 days: %+v", st)
	}
	for _, evt := range h.events {
		if strings.Contains(string(evt.Payload), "old_info") {
			t.Errorf("sent to %q: %s", evt.Only, evt.Payload)
		}
	}
	// A signed text is newer information.
	if st := mustCheck(t, h, alice, good.URL); st.OldInfo != "" {
		t.Errorf("text of 56 days ago: %+v", st)
	}
	h.restart()
	if st := h.u.UpdateStatus(alice); st.OldInfo != "" {
		t.Errorf("after a restart: %+v", st)
	}
	at(66 * day)
	if st := mustCheck(t, h, alice, good.URL); st.OldInfo != "2027-01-15T10:00:00Z" {
		t.Errorf("text of 61 days ago: %+v", st)
	}
	if st := h.u.UpdateStatus(alice); st.OldInfo != "2027-01-15T10:00:00Z" {
		t.Errorf("without a check: %+v", st)
	}
	// Bob asks another server, which is up to date.
	fresh := emptyFeed()
	fresh.add(t, "release", "0.7.2", []byte("installer"), func(r *relsig.Release) { r.Date = built.Add(65 * day) })
	if st := mustCheck(t, h, bob, fresh.serve(t).URL); st.OldInfo != "" {
		t.Errorf("bob: %+v", st)
	}
	if st := h.u.UpdateStatus(alice); st.OldInfo == "" {
		t.Error("bob's server counts for alice")
	}
	update.BuildDate = ""
	if st := mustCheck(t, newHarness(t), alice, silent.URL); st.OldInfo != "" {
		t.Errorf("development build: %+v", st)
	}
}

// The settings page asks for the state again and again. It must be about the server that
// the app uses now, also if that one never sent anything signed.
func TestOldInformationIsAboutTheServerInUse(t *testing.T) {
	saved := update.BuildDate
	defer func() { update.BuildDate = saved }()
	update.BuildDate = "2026-11-01T00:00:00Z"
	h := newHarness(t)
	mustCheck(t, h, alice, newFeed(t, "0.7.2", []byte("installer"), "release").serve(t).URL)
	if st := h.u.UpdateStatus(alice); st.OldInfo != "" {
		t.Fatalf("a server that is up to date: %+v", st)
	}
	silent := (&feed{}).serve(t).URL
	answer := mustCheck(t, h, alice, silent)
	if st := h.u.UpdateStatus(alice); answer.OldInfo != update.BuildDate || st.OldInfo != answer.OldInfo {
		t.Errorf("the check says %q, the state %q", answer.OldInfo, st.OldInfo)
	}
}

func TestProgramWithoutKeysTakesNoUpdate(t *testing.T) {
	h := newHarness(t)
	h.u.keys = func() *relsig.Keys { return &relsig.Keys{} }
	if st, err := h.u.CheckUpdate(alice, newFeed(t, "0.7.3", []byte("installer"), "release").serve(t).URL); err == nil || !strings.Contains(err.Error(), "without release keys") {
		t.Errorf("%+v %v", st, err)
	}
}

func TestShowVersion(t *testing.T) {
	k := testKeys()
	savedVersion, savedDate := update.Version, update.BuildDate
	defer func() { update.Version, update.BuildDate = savedVersion, savedDate }()
	update.Version, update.BuildDate = "0.7.40", "2027-01-16T00:30:00+01:00"
	dir := t.TempDir()
	show := func(keys *relsig.Keys) string {
		var out strings.Builder
		showVersion(&out, dir, keys)
		return out.String()
	}
	known := func() *relsig.Keys {
		return &relsig.Keys{Release: k["release"].Public(), Offline: k["offline"].Public()}
	}
	keep := func(list string) {
		if err := os.WriteFile(filepath.Join(dir, listFile), []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := func(release, number, more string) string {
		return "Version: 0.7.40\nDate: 2027-01-15\nRelease key: " + release + "\nOffline key: " + k["offline"].Code + "\nKey list: " + number + "\n" + more
	}
	if got := show(known()); got != want(k["release"].Code, "0", "") {
		t.Errorf("no list:\n%s", got)
	}
	list := k["offline"].List(3, feedDate, k["next-release"])
	keep(list)
	if got := show(known()); got != want(k["next-release"].Code, "3", "") {
		t.Errorf("after a withdrawal:\n%s", got)
	}
	keep(strings.Replace(list, "keys-mldsa65 ", "keys-mldsa65 AAAA\nlater ", 1))
	if got := show(known()); !strings.HasPrefix(got, want(k["next-release"].Code, "3", "This list is damaged.")) {
		t.Errorf("damaged list:\n%s", got)
	}
	keep(k["next-offline"].List(3, feedDate, k["next-release"]))
	if got := show(known()); !strings.HasPrefix(got, want(k["release"].Code, "0", "The kept list of keys doesn't count")) {
		t.Errorf("list by another key:\n%s", got)
	}
	update.BuildDate = ""
	if got := show(&relsig.Keys{}); !strings.Contains(got, "Date: none") || strings.Count(got, "accepts no update") != 2 {
		t.Errorf("development build:\n%s", got)
	}
}
