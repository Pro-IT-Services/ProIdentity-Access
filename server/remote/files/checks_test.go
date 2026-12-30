package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/scan/fakescanner"
	"proidentity/remote/text"
)

// checked is a copy between an app and a device where a scanner has to look at the files.
type checked struct {
	*session
	d       *device
	here    string
	scanner *fakescanner.Scanner
	rule    scan.Rule
	copy    Copy
	mu      sync.Mutex
	found   map[string]scan.Verdict
}

func withScanner(t *testing.T, rule scan.Rule) *checked {
	keys, main := text.Hash(vectors.Seed("scanner")), vectors.Fingerprint("main key")
	x := &checked{d: &device{folder: t.TempDir()}, here: t.TempDir(), rule: rule, found: map[string]scan.Verdict{}}
	x.scanner = &fakescanner.Scanner{MainKey: main, Keys: keys, Key: vectors.Key("scanner")}
	check := &Check{MainKey: main, Rule: func() scan.Rule { return x.rule }, Scanner: func(h text.Hash) (text.Pair, bool) { return vectors.Pair("scanner"), h == keys }}
	x.d.check = check
	x.session = connect(t, x.d, 0, both...)
	x.app.Check = check
	link := x.scanner.Link(x.s)
	x.copy.Scan = func() *scan.Carrier {
		return &scan.Carrier{Link: link, Found: func(name string, v scan.Verdict) { x.mu.Lock(); defer x.mu.Unlock(); x.found[name] = v }}
	}
	return x
}

// copies takes everything that lies on one side to the other.
func (x *checked) copies(t *testing.T, to bool) error {
	t.Helper()
	x.copy.Key = papers.NewID()
	from := x.here
	if !to {
		from = x.d.folder
	}
	var paths []string
	for _, e := range vectors.Must(os.ReadDir(from)) {
		if to {
			paths = append(paths, filepath.Join(from, e.Name()))
		} else {
			paths = append(paths, "/"+e.Name())
		}
	}
	if !to {
		return x.app.Get(t.Context(), x.copy, paths, func(o Offer, _ []string) (Place, error) {
			a, err := Arrive(x.here, x.copy.Key)
			if err == nil {
				a.Shut = true
			}
			return a, err
		})
	}
	chosen := vectors.Must(Choose(paths))
	defer chosen.Close()
	_, err := x.app.Put(t.Context(), x.copy, Put{Where: "/"}, chosen)
	return err
}

// said are the lines about results in the recording, when all of the copy is noted.
func (x *checked) said(t *testing.T, n int) (list []string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		list = nil
		x.d.mu.Lock()
		for _, f := range x.d.facts {
			if f.Do == "checked" {
				list = append(list, strings.TrimPrefix(f.Path, "/")+" "+f.Result+" "+f.Word)
			}
		}
		x.d.mu.Unlock()
		if len(list) >= n {
			break
		}
	}
	slices.Sort(list)
	return list
}

// A scanner that is faster than the copy ends it before the file has come. The threat stands in the recording all the same.
func TestThreatThatNeverCame(t *testing.T) {
	x := withScanner(t, scan.Noted)
	x.scanner.Threat = map[string]string{"virus": "Eicar"}
	write(t, x.here, "a.bin", make([]byte, 3<<20))
	write(t, x.here, "bad.exe", []byte("virus"))
	x.copy.Tell = func(Progress) {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			x.mu.Lock()
			_, found := x.found["bad.exe"]
			x.mu.Unlock()
			if found {
				return
			}
		}
	}
	if err := x.copies(t, true); why(err) != WhyThreat {
		t.Error(err)
	}
	if said := x.said(t, 1); !slices.Equal(said, []string{"bad.exe threat Eicar"}) {
		t.Errorf("%q", said)
	}
	if !empty(t, x.d.folder) {
		t.Error("something is left there")
	}
}

// One blocked copy after the other, each before the device has cleaned up after the one before. The session goes on.
func TestManyThreats(t *testing.T) {
	x := withScanner(t, scan.Only)
	x.scanner.Threat = map[string]string{"virus": "Eicar"}
	write(t, x.here, "bad.exe", []byte("virus"))
	for i := range 12 {
		if err := x.copies(t, true); why(err) != WhyThreat {
			t.Fatalf("copy %d: %v", i, err)
		}
	}
}

func empty(t *testing.T, folder string) bool { return len(vectors.Must(os.ReadDir(folder))) == 0 }

func TestChecked(t *testing.T) {
	for _, to := range []bool{true, false} {
		for what, c := range map[string]struct {
			rule   scan.Rule
			bodies map[string]string
			breaks func(*checked)
			want   string // why it comes to nothing
			said   []string
		}{
			"clean":                {scan.Only, map[string]string{"a.txt": "a", "f/b.txt": "b", "f/c": ""}, nil, "", []string{"a.txt clean ", "f/b.txt clean ", "f/c clean "}},
			"a threat":             {scan.Noted, map[string]string{"bad.exe": "virus"}, nil, WhyThreat, []string{"bad.exe threat Eicar"}},
			"not to be checked":    {scan.Only, map[string]string{"odd.bin": "odd"}, nil, WhyUnchecked, []string{"odd.bin unchecked damaged"}},
			"the same with a note": {scan.Noted, map[string]string{"odd.bin": "odd"}, nil, "", []string{"odd.bin unchecked damaged"}},
			"no scanner":           {scan.Only, map[string]string{"a.txt": "a"}, func(x *checked) { x.copy.Scan = nil }, WhyUnchecked, []string{"a.txt unchecked no-scanner"}},
			"none, with a note":    {scan.Noted, map[string]string{"a.txt": "a"}, func(x *checked) { x.copy.Scan = nil }, "", []string{"a.txt unchecked no-scanner"}},
			"as before":            {scan.Free, map[string]string{"a.txt": "a"}, nil, "", nil},
		} {
			t.Run(map[bool]string{true: "to the device, ", false: "from it, "}[to]+what, func(t *testing.T) {
				x := withScanner(t, c.rule)
				x.scanner.Threat, x.scanner.Not = map[string]string{"virus": "Eicar"}, map[string]string{"odd": scan.WhyDamaged}
				if c.breaks != nil {
					c.breaks(x)
				}
				from, target := x.here, x.d.folder
				if !to {
					from, target = target, from
				}
				for name, body := range c.bodies {
					write(t, from, name, []byte(body))
				}
				err := x.copies(t, to)
				if err == nil && c.want != "" || err != nil && why(err) != c.want {
					t.Fatalf("%v, want %q", err, c.want)
				}
				if said := x.said(t, len(c.said)); !slices.Equal(said, c.said) {
					t.Errorf("the recording says %q", said)
				}
				if c.want != "" {
					for n := 0; n < 100 && !empty(t, target); n++ { // the other side tidies up while this one hears the reason already
						time.Sleep(20 * time.Millisecond)
					}
					if !empty(t, target) {
						t.Error("something lies there")
					}
					return
				}
				for name, body := range c.bodies {
					if b, err := os.ReadFile(filepath.Join(target, name)); err != nil || string(b) != body {
						t.Errorf("%s: %q, %v", name, b, err)
					}
				}
			})
		}
	}
}

// Until a scanner has said something nobody can open what has come, and nothing has its name.
func TestNobodyOpensIt(t *testing.T) {
	for _, to := range []bool{true, false} {
		x := withScanner(t, scan.Only)
		waits, goes := make(chan bool), make(chan bool)
		x.scanner.Slow = func() { waits <- true; <-goes }
		from, target := x.here, x.d.folder
		if !to {
			from, target = target, from
		}
		body := noise(7, 3<<20)
		write(t, from, "report.pdf", body)
		over := make(chan error, 1)
		go func() { over <- x.copies(t, to) }()
		<-waits
		time.Sleep(100 * time.Millisecond) // all of it has come long ago
		found := 0
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				found++
				if d.Name() != "1" {
					t.Errorf("%s lies there", d.Name())
				}
				if f, err := os.Open(p); err == nil && os.Getuid() != 0 {
					f.Close()
					t.Error("anybody can open it")
				}
			}
			return err
		})
		if close(goes); found != 1 {
			t.Errorf("%d files", found)
		}
		if err := <-over; err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(target, "report.pdf")); err != nil || !bytes.Equal(b, body) {
			t.Error(err)
		}
	}
}

// A hacked app can't bring a device results that don't belong to this copy, nor say that nothing has to be checked.
func TestHackedAppAndResults(t *testing.T) {
	x := withScanner(t, scan.Only)
	sum := text.Hash(sha256.Sum256([]byte("virus")))
	clean := func(copy text.Random, key string) []byte {
		return scan.Pack(vectors.Must(vectors.Key(key).Sign(text.ScanResults{MainKey: x.scanner.MainKey, Scanner: x.scanner.Keys, Copy: copy, Files: []text.ScannedFile{scan.Entry(sum, 5, scan.Verdict{Result: scan.Clean})}})))
	}
	for what, results := range map[string][]byte{"of another copy": clean(vectors.Seed("before"), "scanner"), "signed by somebody else": clean(vectors.Seed("before"), "server"), "none at all": []byte("clean")} {
		x := withScanner(t, scan.Only)
		write(t, x.here, "bad.exe", []byte("virus"))
		send := x.app.send
		x.copy.Scan = nil
		x.app.send = func(k link.Type, b []byte) error {
			if k == link.FilesChecked {
				b = ssh.Marshal(Checked{number(b), results})
			}
			return send(k, b)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if err := func() error {
			chosen := vectors.Must(Choose([]string{filepath.Join(x.here, "bad.exe")}))
			defer chosen.Close()
			_, err := x.app.Put(ctx, Copy{Key: papers.NewID()}, Put{Where: "/"}, chosen)
			return err
		}(); err == nil {
			t.Errorf("%s: taken", what)
		}
		cancel()
		select {
		case <-x.refuse:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the session goes on", what)
		}
		if b, _ := os.ReadFile(filepath.Join(x.d.folder, "bad.exe")); b != nil {
			t.Errorf("%s: it lies there", what)
		}
	}
}

// A file that no scanner takes ends the copy at once, before all of it has gone over. Where such files may be copied, it goes over as it is.
func TestTooLargeForScanners(t *testing.T) {
	for _, to := range []bool{true, false} {
		x := withScanner(t, scan.Only)
		from, target := x.here, x.d.folder
		if !to {
			from, target = target, from
		}
		f, err := os.Create(filepath.Join(from, "disk.iso"))
		if err = errors.Join(err, f.Truncate(scan.MaxFile+1), f.Close()); err != nil {
			t.Fatal(err)
		}
		begun := time.Now()
		if err := x.copies(t, to); why(err) != WhyUnchecked {
			t.Error(err)
		}
		if took := time.Since(begun); took > 3*time.Second {
			t.Errorf("only after %v", took)
		}
		x.mu.Lock()
		if v := x.found["disk.iso"]; v != scan.Not(scan.WhyTooLarge) {
			t.Error(v)
		}
		x.mu.Unlock()
		for end := time.Now().Add(5 * time.Second); !empty(t, target); time.Sleep(5 * time.Millisecond) { // the device hears of it a moment later
			if time.Now().After(end) {
				t.Fatal("something lies there")
			}
		}
	}
}
