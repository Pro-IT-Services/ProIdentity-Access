package serverid_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/relsig"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/permittest"
	"proidentity/remote/text"
)

const (
	day  = 24 * time.Hour
	noon = 1798286400 // 2026-12-26 12:00 UTC, when every test begins
)

// Both have a release key: the owner, and somebody else.
var (
	owners = map[string]*permittest.Owner{"release key": permittest.New(&testing.T{}), "somebody": permittest.New(&testing.T{})}
	by     = owners["release key"].Public
)

func signed(key string, v text.Labeled) *text.Signed {
	return owners[key].Sign(vectors.Must(text.Bytes(v)))
}

func at(d time.Duration) uint64 { return uint64(noon + int64(d/time.Second)) }

func key(name string) text.Fingerprint { return vectors.Fingerprint(name) }

// permit is a good one for the server with the main key "main".
func permit(change func(*text.PermitServer)) text.PermitServer {
	p := text.PermitServer{Number: 12, Kind: "free", Organisation: "Príklad s.r.o.", Domain: new("example.com"), MainKey: key("main"), List: 3,
		From: at(-day), Until: at(365 * day)}
	if change != nil {
		change(&p)
	}
	return p
}

func TestJudge(t *testing.T) {
	main := []text.Fingerprint{key("main")}
	until := func(d time.Duration) func(*text.PermitServer) {
		return func(p *text.PermitServer) { p.From, p.Until = at(d-365*day), at(d) }
	}
	for name, c := range map[string]struct {
		keys   []text.Fingerprint
		list   uint64
		by     string
		change func(*text.PermitServer)
		want   error
	}{
		"good":                          {main, 3, "release key", nil, nil},
		"newer working keys":            {main, 4, "release key", nil, nil},
		"a new main key":                {[]text.Fingerprint{key("new"), key("main")}, 3, "release key", nil, nil},
		"three years":                   {main, 3, "release key", func(p *text.PermitServer) { p.Until = p.From + serverid.PermitLife }, nil},
		"29 days after its end":         {main, 3, "release key", until(-29 * day), nil},
		"30 days after its end":         {main, 3, "release key", until(-30 * day), serverid.Ended},
		"not yet":                       {main, 3, "release key", func(p *text.PermitServer) { p.From = noon + 1 }, serverid.NotYet},
		"another installation":          {[]text.Fingerprint{key("other")}, 3, "release key", nil, serverid.OtherServer},
		"stolen working keys, replaced": {main, 2, "release key", nil, serverid.OldKeys},
		"signed by somebody else":       {main, 3, "somebody", nil, serverid.BadPermit},
		"too long":                      {main, 3, "release key", func(p *text.PermitServer) { p.Until = p.From + serverid.PermitLife + 1 }, serverid.BadPermit},
		"another kind":                  {main, 3, "release key", func(p *text.PermitServer) { p.Kind = "gold" }, serverid.BadPermit},
		"only an IP address":            {main, 3, "release key", func(p *text.PermitServer) { p.Domain = nil }, nil},
		"a domain in another form":      {main, 3, "release key", func(p *text.PermitServer) { p.Domain = new("Example.com.") }, serverid.BadPermit},
		"an ending as domain":           {main, 3, "release key", func(p *text.PermitServer) { p.Domain = new("com") }, serverid.BadPermit},
		"an IP address as domain":       {main, 3, "release key", func(p *text.PermitServer) { p.Domain = new("10.0.0.1") }, serverid.BadPermit},
	} {
		s := serverid.Server{MainKeys: c.keys, List: c.list, Permit: signed(c.by, permit(c.change))}
		if p, err := serverid.Judge(by, s, time.Unix(noon, 0)); err != c.want || (p != nil) != (err == nil) {
			t.Errorf("%s: %v, %v", name, p, err)
		}
	}
	// A computer that belongs to the server already stays with it under its domain, long after the end.
	long := serverid.Server{MainKeys: main, List: 3, Permit: signed("release key", permit(until(-900*day)))}
	if p, err := serverid.Lasting(by, long); err != nil || serverid.MayGo("vpn.example.com", p) != nil {
		t.Error("an ended permit cuts off the computers:", err)
	}
	if p, err := serverid.Judge(by, serverid.Server{MainKeys: main, List: 3}, time.Unix(noon, 0)); p != nil || err != serverid.NoPermit {
		t.Error("without one:", p, err)
	}
	if _, err := serverid.Judge(serverid.Keys{}, serverid.Server{MainKeys: main, List: 3, Permit: signed("release key", permit(nil))}, time.Unix(noon, 0)); err != serverid.BadPermit {
		t.Error("a program without the owner's key takes one:", err)
	}
}

// Both halves of the release key have to sign, and only permits count: what it has signed as something else never does. That a permit counts for
// nothing else is tested where all kinds are signed, in relsign.
func TestReleaseKey(t *testing.T) {
	good, other := signed("release key", permit(nil)), signed("somebody", permit(nil))
	halves := func(pq, classic *text.Signed) text.Signed {
		return text.Signed{Text: good.Text, PQ: pq.PQ, Classic: classic.Classic}
	}
	for name, s := range map[string]text.Signed{
		"only the half on the PC":  halves(good, other),
		"only the half in the key": halves(other, good),
		"no signatures":            {Text: good.Text},
		"another text":             *signed("release key", text.PaperTest{PaperHead: text.PaperHead{MainKey: key("main"), Number: 1, Made: noon}, Random: text.Random{1}}),
		"a release":                *owners["release key"].Sign([]byte("proidentity-server-release-v1\n")),
	} {
		if _, err := by.Open(s); err == nil {
			t.Error("a permit:", name)
		}
	}
	if p, err := by.Open(*good); err != nil || p.Number != 12 {
		t.Error(p, err)
	}
}

// After a new release key exactly the permits that were out go on counting, and nothing else that the earlier key has signed.
func TestEarlier(t *testing.T) {
	out, thief := signed("somebody", permit(nil)), signed("somebody", permit(func(p *text.PermitServer) { p.Number = 13 }))
	sum := sha256.Sum256(out.Text)
	serverid.SetEarlier(t, `["`+hex.EncodeToString(sum[:])+`"]`)
	if _, err := by.Open(*out); err != nil {
		t.Error("the customers lose their permits:", err)
	}
	if _, err := by.Open(*thief); err == nil {
		t.Error("the earlier key still signs")
	}
	serverid.SetWithdrawn(t, "[12]")
	if _, err := serverid.Lasting(by, serverid.Server{MainKeys: []text.Fingerprint{key("main")}, List: 3, Permit: out}); err != serverid.Withdrawn {
		t.Error("one that was taken back:", err)
	}
}

// What is in the programs: our release key, and permit-key.json as the owner's page has written it.
func TestPermitKey(t *testing.T) {
	k := serverid.PermitKey()
	if k.Release.ID() == "" || k.Release.ID() != relsig.Builtin().Release.ID() {
		t.Error("it isn't the release key of this program")
	}
	b := vectors.Must(os.ReadFile("permit-key.json"))
	none := string(bytes.TrimSpace(b)) == "null" // there is no page yet
	var f serverid.FromPage
	if err := json.Unmarshal(b, &f, json.RejectUnknownMembers(true)); err != nil || (len(f.Keys) == 0) != none || len(f.Keys) != len(k.Own) {
		t.Fatal("permit-key.json isn't the file of the owner's page:", err)
	}
	for _, own := range f.Keys {
		if err := serverid.CheckPageKey(own); err != nil {
			t.Error("permit-key.json:", err)
		}
	}
	if slices.ContainsFunc(f.Earlier, func(s string) bool { return len(s) != 64 }) {
		t.Error("permit-key.json: earlier")
	}

	// "release.ps1 check" compares (K24), LAST_PERMIT_KEY is the file of the last release. The page may have been put back from an older backup, so nothing
	// that was taken back there may be missing here, nor a permit that counts there. The owner says yes to whatever is new.
	path := os.Getenv("LAST_PERMIT_KEY")
	if path == "" {
		return
	}
	var last serverid.FromPage
	if err := json.Unmarshal(vectors.Must(os.ReadFile(path)), &last); err != nil {
		t.Fatal(err)
	}
	for _, n := range last.Withdrawn {
		if !slices.Contains(f.Withdrawn, n) {
			t.Errorf("permit %d was taken back in the last release, and would count again", n)
		}
	}
	for _, s := range last.Earlier {
		if !slices.Contains(f.Earlier, s) {
			t.Errorf("a permit that counts in the last release would count no more: %s", s)
		}
	}
	for _, k := range f.Keys {
		if !slices.Contains(last.Keys, k) {
			fmt.Printf("NEW: the YubiKey %s of %s gives permits\n", k.ID(), k.Page)
		}
	}
	if n := len(slices.DeleteFunc(f.Earlier, func(s string) bool { return slices.Contains(last.Earlier, s) })); n > 0 {
		fmt.Printf("NEW: permits that go on counting although their YubiKey was taken out: %d\n", n)
	}
}

// What was taken back counts nowhere, from the version on that knows it.
func TestWithdrawn(t *testing.T) {
	serverid.SetWithdrawn(t, "[7, 12]")
	s := serverid.Server{MainKeys: []text.Fingerprint{key("main")}, List: 3, Permit: signed("release key", permit(nil))}
	if _, err := serverid.Judge(by, s, time.Unix(noon, 0)); err != serverid.Withdrawn {
		t.Error(err)
	}
	if _, err := serverid.Lasting(by, s); err != serverid.Withdrawn {
		t.Error(err)
	}
	if _, err := serverid.Fits(by, *s.Permit, key("main"), 3, time.Unix(noon, 0)); err != serverid.Withdrawn {
		t.Error(err)
	}
	s.Permit = signed("release key", permit(func(p *text.PermitServer) { p.Number = 13 }))
	if _, err := serverid.Judge(by, s, time.Unix(noon, 0)); err != nil {
		t.Error("a new one for the same server:", err)
	}
}

func TestWithdrawnFile(t *testing.T) {
	var numbers []uint64
	if err := json.Unmarshal(vectors.Must(os.ReadFile("withdrawn.json")), &numbers); err != nil || !slices.IsSorted(numbers) {
		t.Error("withdrawn.json isn't as relsign permit withdraw writes it:", err)
	}
	var sums []string
	if err := json.Unmarshal(vectors.Must(os.ReadFile("earlier.json")), &sums); err != nil || slices.ContainsFunc(sums, func(s string) bool { return len(s) != 64 }) {
		t.Error("earlier.json isn't as relsign new-release-key writes it:", err)
	}
}

func TestNewer(t *testing.T) {
	numbered := func(n uint64, by, main string) *text.Signed {
		return signed(by, permit(func(p *text.PermitServer) { p.Number, p.MainKey = n, key(main) }))
	}
	keys, five, six := []text.Fingerprint{key("main")}, numbered(5, "release key", "main"), numbered(6, "release key", "main")
	for name, c := range map[string]struct{ have, come, want *text.Signed }{
		"the first":            {nil, five, five},
		"a newer one":          {five, six, six},
		"an older one":         {six, five, six},
		"none any more":        {six, nil, six},
		"of another server":    {five, numbered(7, "release key", "other"), five},
		"of somebody else":     {five, numbered(7, "somebody", "main"), five},
		"instead of a bad one": {numbered(7, "release key", "other"), five, five},
	} {
		if got := serverid.Newer(by, keys, c.have, c.come); got != c.want {
			t.Error(name)
		}
	}
}

func TestFits(t *testing.T) {
	s := *signed("release key", permit(nil))
	for name, c := range map[string]struct {
		key  string
		list uint64
		now  time.Duration
		want error
	}{
		"good": {"main", 3, 0, nil}, "another server": {"other", 3, 0, serverid.OtherServer}, "newer keys": {"main", 4, 0, serverid.OldKeys}, "older keys": {"main", 2, 0, serverid.OldKeys},
		"too early": {"main", 3, -2 * day, serverid.NotYet}, "ended": {"main", 3, 365 * day, serverid.Ended},
	} {
		if _, err := serverid.Fits(by, s, key(c.key), c.list, time.Unix(noon, 0).Add(c.now)); err != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAlertDue(t *testing.T) {
	until := at(0)
	var days []int
	last := uint64(0)
	for d := -60; d < 60; d++ {
		if now := at(time.Duration(d)*day + time.Hour); serverid.AlertDue(until, last, now) {
			days, last = append(days, d), now
		}
	}
	if !slices.Equal(days, []int{-30, 0, 7, 14, 21, 28}) {
		t.Error(days)
	}
}
