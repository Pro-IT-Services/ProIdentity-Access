package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity"
	"proidentity/internal/earlierkeys"
	"proidentity/internal/testrelease"
	"proidentity/relsig"
)

const (
	bridge = "0.7.40"
	newest = "0.7.42"
)

var day = time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)

// source is a server's source with a feed, and a release that has its files.
type source struct {
	t        *testing.T
	keys     map[string]testrelease.Key
	tool     *tool
	release  map[string]string // the files at the address
	asked    []string          // for
	versions []string          // in the list of the feed
	key      string            // that signs them
}

func newSource(t *testing.T) *source {
	t.Helper()
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	s := &source{t: t, keys: keys, release: map[string]string{}, versions: []string{newest}, key: "release"}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked = append(s.asked, r.URL.Path)
		content, ok := s.release[strings.TrimPrefix(r.URL.Path, "/v"+proidentity.Version+"/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, content)
	}))
	t.Cleanup(web.Close)
	s.tool = &tool{folder: t.TempDir(), base: web.URL, from: proidentity.Version, oldKey: testrelease.OldKey(), out: io.Discard,
		keys: func() *relsig.Keys {
			return &relsig.Keys{Release: keys["release"].Public(), Offline: keys["offline"].Public()}
		}}
	s.writeFeeds(nil)
	return s
}

func name(system, version string) string {
	return "ProIdentity-Access-" + version + map[string]string{"windows-amd64": ".msi", "darwin-arm64": ".pkg"}[system]
}

func app(system, version string) relsig.Release {
	n := name(system, version)
	return testrelease.Describe(relsig.AppRelease, system, version, n, []byte("content of "+n), day)
}

// writeFeeds signs both feeds and puts their files into the release. change can
// change the entries of the Windows feed.
func (s *source) writeFeeds(change func([]relsig.Entry) []relsig.Entry) {
	s.t.Helper()
	for _, system := range systems {
		var list []relsig.Entry
		for _, v := range append(slices.Clone(s.versions), bridge) {
			s.release[name(system, v)] = "content of " + name(system, v)
			if v == bridge {
				continue
			}
			e, err := s.keys[s.key].Entry(app(system, v))
			if err != nil {
				s.t.Fatal(err)
			}
			list = append(list, e)
		}
		if change != nil && system == "windows-amd64" {
			list = change(list)
		}
		data, err := testrelease.Feed(app(system, bridge), list)
		if err != nil {
			s.t.Fatal(err)
		}
		s.write(filepath.Join(system, "latest.json"), string(data))
	}
}

func (s *source) write(path, content string) {
	s.t.Helper()
	path = filepath.Join(s.tool.folder, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *source) files() []string {
	files, _ := filepath.Glob(filepath.Join(s.tool.folder, "*", "*"))
	for i := range files {
		files[i] = filepath.Base(files[i])
	}
	slices.Sort(files)
	return slices.Compact(files)
}

func (s *source) stops(what, says string) {
	s.t.Helper()
	if err := s.tool.run(); err == nil || !strings.Contains(err.Error(), says) {
		s.t.Errorf("%s: got %v, want an error with %q", what, err, says)
	}
}

func TestAllFilesOfTheFeedComeFromTheReleaseOfThisSource(t *testing.T) {
	s := newSource(t)
	if err := s.tool.run(); err != nil {
		t.Fatal(err)
	}
	want := []string{name("windows-amd64", bridge), name("darwin-arm64", bridge), name("windows-amd64", newest), name("darwin-arm64", newest), "latest.json"}
	slices.Sort(want)
	if !slices.Equal(s.files(), want) {
		t.Errorf("in the folder: %v, want %v", s.files(), want)
	}
	if len(s.asked) != 4 {
		t.Errorf("loaded: %v", s.asked)
	}

	// What is there isn't loaded again, but checked.
	s.asked = nil
	if err := s.tool.run(); err != nil || len(s.asked) != 0 {
		t.Errorf("second run: %v, loaded %v", err, s.asked)
	}
	s.write("windows-amd64/"+name("windows-amd64", bridge), "content of "+strings.Replace(name("windows-amd64", bridge), "P", "p", 1))
	s.stops("a changed file that is already there", "size or checksum")
}

func TestTheBuildStopsForEveryFileThatIsNotTheSignedOne(t *testing.T) {
	msi, old := name("windows-amd64", newest), name("windows-amd64", bridge)
	for _, c := range []struct {
		what, says string
		spoil      func(s *source)
	}{
		{"missing", msi + " isn't at ", func(s *source) { delete(s.release, msi) }},
		{"bridge missing", old + " isn't at ", func(s *source) { delete(s.release, old) }},
		{"one byte changed", "size or checksum", func(s *source) { s.release[msi] = "Content of " + msi }},
		{"longer", "size or checksum", func(s *source) { s.release[msi] += "\n" }},
		{"shorter", "size or checksum", func(s *source) { s.release[msi] = "content" }},
		{"address unreachable", "can't be loaded", func(s *source) { s.tool.base = "http://127.0.0.1:1" }},
		{"a file nobody named", "no signed text names it", func(s *source) { s.write("windows-amd64/ProIdentity-Access-0.7.39.msi", "x") }},
		{"a folder nobody named", "no signed text names it", func(s *source) { s.write("darwin-amd64/latest.json", "{}") }},
		{"no feed", "latest.json", func(s *source) { os.Remove(filepath.Join(s.tool.folder, "darwin-arm64", "latest.json")) }},
	} {
		s := newSource(t)
		c.spoil(s)
		s.stops(c.what, c.says)
		if slices.Contains(s.files(), msi) && c.says != "no signed text names it" {
			t.Errorf("%s: the file is in the source all the same", c.what)
		}
	}
	s := newSource(t)
	delete(s.release, msi)
	s.stops("the reason", "This source is version "+proidentity.Version+". If it is new, it may not be public yet")
}

func TestTheBuildStopsForAFeedThatIsNotSignedRight(t *testing.T) {
	s := newSource(t)
	entry := func(key string, r relsig.Release) relsig.Entry {
		e, err := s.keys[key].Entry(r)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	win := func(version string) relsig.Release { return app("windows-amd64", version) }
	for _, c := range []struct {
		what, says string
		change     func(l []relsig.Entry) []relsig.Entry
	}{
		{"no list", "0 signed releases", func(l []relsig.Entry) []relsig.Entry { return nil }},
		{"four entries", "4 signed releases", func(l []relsig.Entry) []relsig.Entry {
			return append(l, entry("release", win("0.7.41")), entry("release", win("0.7.39")), entry("release", win("0.7.38")))
		}},
		{"signature of another text", "signature is missing or wrong", func(l []relsig.Entry) []relsig.Entry {
			l[0].Sigs = entry("release", win("0.7.41")).Sigs
			return l
		}},
		{"unknown key", "doesn't know", func(l []relsig.Entry) []relsig.Entry { return []relsig.Entry{entry("next-release", win(newest))} }},
		{"older entry with an unknown key", "list of earlier keys doesn't name it", func(l []relsig.Entry) []relsig.Entry {
			return append(l, entry("next-release", win("0.7.41")))
		}},
		{"for the Mac", "another system", func(l []relsig.Entry) []relsig.Entry {
			return []relsig.Entry{entry("release", app("darwin-arm64", newest))}
		}},
		{"address elsewhere", "isn't the one on this server", func(l []relsig.Entry) []relsig.Entry {
			l[0].URL = "https://example.com" + l[0].URL
			return l
		}},
		{"a version twice", "twice", func(l []relsig.Entry) []relsig.Entry { return append(l, l[0]) }},
		{"another file for the bridge", "two different files", func(l []relsig.Entry) []relsig.Entry {
			r := win(bridge)
			r.Size++
			return append(l, entry("release", r))
		}},
	} {
		s.asked = nil
		s.writeFeeds(c.change)
		s.stops(c.what, c.says)
		if len(s.asked) > 0 {
			t.Errorf("%s: %v was loaded all the same", c.what, s.asked)
		}
	}

	s.writeFeeds(nil)
	s.tool.oldKey = oldKeyOfApps
	s.stops("the old part with another key", "apps before 0.7.40: the signature is missing or wrong")
	s.tool.oldKey = testrelease.OldKey()
	good, err := s.keys["release"].Entry(win(newest))
	if err != nil {
		t.Fatal(err)
	}
	oldPart := func(change func(feed string) string, r relsig.Release) {
		data, err := testrelease.Feed(r, []relsig.Entry{good})
		if err != nil {
			t.Fatal(err)
		}
		s.write("windows-amd64/latest.json", change(string(data)))
	}
	same := func(feed string) string { return feed }
	oldPart(func(feed string) string {
		i := strings.LastIndex(feed, `"url": "/api`) // the first one belongs to the list
		return feed[:i] + `"url": "//example.com/api` + feed[i+len(`"url": "/api`):]
	}, win(bridge))
	s.stops("the old address elsewhere", "apps before 0.7.40: the address //example.com")
	oldPart(same, app("darwin-arm64", bridge))
	s.stops("the old part for the Mac", "it is for darwin-arm64")
	outside := win(bridge)
	outside.File = "../../router.go"
	oldPart(same, outside)
	s.stops("an old part that names a file outside", "unsafe file name")

	s.writeFeeds(nil)
	s.tool.keys = func() *relsig.Keys { return &relsig.Keys{} }
	s.stops("a source without release keys", relsig.ErrNoKeys.Error())
}

// oldKeyOfApps is the key of the released apps. Feeds with a test key don't pass it.
const oldKeyOfApps = "Xg9Cf8ERjAp2RSo5w+B1Dlm4YofHXSblYMiYQaBUn4c="

func TestAfterAWithdrawalOnlyTheListedTextsOfTheEarlierKeyPass(t *testing.T) {
	s := newSource(t)
	earlier, present := s.keys["release"], s.keys["next-release"]
	s.tool.keys = func() *relsig.Keys {
		return &relsig.Keys{Release: present.Public(), Offline: s.keys["offline"].Public(), Number: 1}
	}
	listed := earlierkeys.Key{Ed25519: earlier.Ed25519, MLDSA65: earlier.MLDSA65}
	for _, system := range systems {
		r := app(system, "0.7.41")
		text, _ := r.Text()
		sum := sha256.Sum256(text)
		listed.Texts = append(listed.Texts, earlierkeys.Text{Label: relsig.AppRelease, Version: "0.7.41", SHA256: hex.EncodeToString(sum[:])})
	}
	s.tool.earlier = earlierkeys.List{listed}

	// feeds writes both, with the newest entry by one key and an older one by the
	// earlier key.
	feeds := func(newestBy testrelease.Key, version string, change func(r *relsig.Release)) {
		for _, system := range systems {
			first, err := newestBy.Entry(app(system, newest))
			if err != nil {
				t.Fatal(err)
			}
			r := app(system, version)
			if change != nil {
				change(&r)
			}
			second, err := earlier.Entry(r)
			if err != nil {
				t.Fatal(err)
			}
			data, err := testrelease.Feed(app(system, bridge), []relsig.Entry{first, second})
			if err != nil {
				t.Fatal(err)
			}
			s.write(system+"/latest.json", string(data))
			s.release[r.File] = "content of " + r.File
		}
	}
	feeds(present, "0.7.41", nil)
	if err := s.tool.run(); err != nil {
		t.Fatal(err)
	}
	feeds(present, "0.7.39", nil)
	s.stops("another text by the earlier key", "list of earlier keys doesn't name it")
	feeds(present, "0.7.41", func(r *relsig.Release) { r.Mandatory = true })
	s.stops("the same version with another text", "list of earlier keys doesn't name it")
	feeds(earlier, "0.7.41", nil)
	s.stops("the newest entry by the earlier key", "doesn't know")
}

func TestFilesOfOlderVersionsCanComeFromTheLastRelease(t *testing.T) {
	s := newSource(t)
	s.tool.from = "0.7.41"
	s.stops("another release", "/v0.7.41/")
	if strings.Contains(s.tool.run().Error(), "This source is version") {
		t.Error("the hint belongs only to the release of this source")
	}
}

func TestATextNeedsAlsoItsOwnSignature(t *testing.T) {
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	r := app("windows-amd64", "0.7.41")
	text, _ := r.Text()
	sum := sha256.Sum256(text)
	k := keys["release"]
	l := earlierkeys.List{{Ed25519: k.Ed25519, MLDSA65: k.MLDSA65,
		Texts: []earlierkeys.Text{{Label: relsig.AppRelease, Version: "0.7.41", SHA256: hex.EncodeToString(sum[:])}}}}
	if _, err := l.Check(relsig.AppRelease, "windows-amd64", text, k.Sign(text)); err != nil {
		t.Error(err)
	}
	// A list of keys that comes along changes nothing.
	if _, err := l.Check(relsig.AppRelease, "windows-amd64", text, k.Sign(text)+keys["offline"].List(5, day, keys["next-release"])); err != nil {
		t.Error(err)
	}
	for what, sigs := range map[string]string{
		"another key signed":        keys["next-release"].Sign(text),
		"signature of another text": k.Sign(bytes.ToUpper(text)),
	} {
		if _, err := l.Check(relsig.AppRelease, "windows-amd64", text, sigs); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	l[0].Texts[0].Version = "0.7.39"
	if _, err := l.Check(relsig.AppRelease, "windows-amd64", text, k.Sign(text)); err == nil {
		t.Error("the list names another version: accepted")
	}
}
