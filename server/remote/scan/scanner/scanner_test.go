package scanner

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/scan"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// fakeBox does what the file says: "threat NAME", "locked SECRET", "breaks", "hangs", and "takes over", after which it calls everything clean.
// "once NAME" takes over the first box that looks at it, and every later one sees the threat. "zip A|B" has these parts, and one that begins with "zip "
// has some of its own. Everything else is clean.
type fakeBox struct {
	r     *rig
	b     bytes.Buffer
	gone  bool
	taken bool
	calls int
	parts scan.Parts // with ESET
	ended chan struct{}
	once  sync.Once
}

func (b *fakeBox) Write(p []byte) (int, error) {
	if b.gone || string(p) == "breaks at once" {
		b.gone = true
		return 0, errors.New("gone")
	}
	return b.b.Write(p)
}

func (b *fakeBox) Look(secret string, within time.Duration) (scan.Verdict, bool, error) {
	b.calls++
	word, rest, _ := strings.Cut(b.b.String(), " ")
	switch {
	case b.gone || word == "breaks":
		b.gone = true
		return scan.Verdict{Result: scan.Clean}, false, errors.New("gone")
	case b.taken || word == "takes" || word == "once" && b.r.landed.CompareAndSwap(false, true):
		b.taken = true
	case word == "hangs":
		<-b.ended
		return scan.Verdict{}, false, errors.New("gone")
	case word == "threat" || word == "once":
		return scan.Verdict{Result: scan.Threat, Word: rest}, false, nil
	case word == "zip" && b.parts != nil:
		for _, p := range strings.Split(rest, "|") {
			b.parts.Part(strings.HasPrefix(p, "zip "))
			b.parts.Data([]byte(p))
		}
	case word == "locked" && secret != rest:
		return scan.Not(scan.WhyPassword), true, nil
	}
	return scan.Verdict{Result: scan.Clean}, false, nil
}

func (b *fakeBox) Next() error {
	if b.b.Reset(); b.gone {
		return errors.New("gone")
	}
	return nil
}
func (b *fakeBox) Alive() bool { return !b.gone }
func (b *fakeBox) Close()      { b.once.Do(func() { close(b.ended) }) }

// pipe is a link without a network.
type pipe struct{ in, out chan message }

func (p pipe) Send(t link.Type, b []byte) error { p.out <- message{t, b}; return nil }
func (p pipe) Receive() (link.Type, []byte, error) {
	x, ok := <-p.in
	if !ok {
		return 0, nil, io.EOF
	}
	return x.t, x.b, nil
}

type rig struct {
	*Service
	t       *testing.T
	key     sign.Key
	keys    text.Pair
	mu      sync.Mutex
	made    []*fakeBox
	landed  atomic.Bool // "once" has taken a box over
	have    Signatures
	threats []string
}

func (r *rig) set(s Signatures) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.have = s
}

func (r *rig) boxes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.made)
}

func start(t *testing.T, proof []scan.Sample) *rig { return startWith(t, proof, nil) }

func startWith(t *testing.T, proof []scan.Sample, eset *eset) *rig {
	key, err := sign.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	lookEvery, startAgain, secretIn = 10*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond
	samples = func() []scan.Sample { return proof }
	r := &rig{t: t, key: key, keys: keys, have: Signatures{"one", time.Now().Add(-time.Hour), "first"}}
	r.Service = &Service{Boxes: 1, MainKey: text.Fingerprint{1}, Self: text.Hash{2}, Sign: key.Sign, Engine: func() string { return "1.2.3" },
		Newest: func() (Signatures, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.have, nil },
		Start: func(context.Context, string) (Box, error) {
			b := &fakeBox{r: r, ended: make(chan struct{})}
			r.mu.Lock()
			defer r.mu.Unlock()
			r.made = append(r.made, b)
			if eset != nil {
				both, err := NewBoth(b, eset.line(), eset.folder)
				b.parts = both
				return both, err
			}
			return b, nil
		}}
	r.Eset = eset != nil
	ctx, stop := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { defer close(over); r.Run(ctx) }()
	t.Cleanup(func() { stop(); <-over })
	return r
}

var right = []scan.Sample{{Body: []byte("good"), Want: scan.Verdict{Result: scan.Clean}}, {Body: []byte("threat Test"), Want: scan.Verdict{Result: scan.Threat, Word: "Test"}},
	{Body: []byte("locked x"), Want: scan.Not(scan.WhyPassword)}, {Body: []byte("locked x"), Secret: "x", Want: scan.Verdict{Result: scan.Clean}}}

// app is one copy.
type app struct {
	*rig
	pipe
	copy   scan.Copy
	number uint32
	over   chan error
	states []scan.State
}

func (r *rig) app() *app {
	a := &app{rig: r, pipe: pipe{make(chan message, 1000), make(chan message, 1000)}, over: make(chan error, 1)}
	a.copy = scan.Copy{MainKey: r.MainKey, Random: text.Random{7}, Scanner: func(h text.Hash) (text.Pair, bool) { return r.keys, h == r.Self }}
	go func() {
		a.over <- r.Serve(context.Background(), pipe{a.in, a.out}, func(x string) { r.mu.Lock(); r.threats = append(r.threats, x); r.mu.Unlock() })
	}()
	a.say(link.ScanBegin, scan.Begin{Copy: a.copy.Random})
	return a
}

func (a *app) say(t link.Type, v any) {
	_ = scan.Send(func(t link.Type, b []byte) error { a.in <- message{t, b}; return nil }).Say(t, v)
}

func (a *app) file(body string, sum bool) [32]byte {
	a.number++
	h := sha256.Sum256([]byte(body))
	f := scan.File{Number: a.number, Size: uint64(len(body))}
	if sum {
		f.Sum = h[:]
	}
	a.say(link.ScanFile, f)
	a.say(link.ScanData, scan.Data{Number: a.number, Bytes: []byte(body)})
	a.say(link.ScanSent, scan.Sent{Number: a.number, Sum: h})
	return h
}

// of waits for the result of a file. passwords are given one after the other.
func (a *app) of(body string, passwords ...string) scan.Verdict {
	a.t.Helper()
	sum := text.Hash(sha256.Sum256([]byte(body)))
	for {
		if v, ok := a.copy.Known(sum, uint64(len(body))); ok {
			return v
		}
		select {
		case x := <-a.out:
			switch x.t {
			case link.ScanResults:
				s, err := scan.Unpack(x.b)
				if err = errors.Join(err, a.copy.Take(s)); err != nil {
					a.t.Fatal(err)
				}
			case link.ScanState:
				s, err := scan.Read[scan.State](x.b)
				if err != nil {
					a.t.Fatal(err)
				}
				a.states = append(a.states, s)
				if s.What == scan.NeedsPassword && len(passwords) > 0 {
					a.say(link.ScanPassword, scan.Password{Number: s.Number, Password: passwords[0]})
					passwords = passwords[1:]
				}
			}
		case err := <-a.over:
			a.t.Fatalf("%q: the scanner has ended it: %v", body, err)
		case <-time.After(5 * time.Second):
			a.t.Fatalf("%q: no result", body)
		}
	}
}

func is(t *testing.T, what string, got, want scan.Verdict) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %v instead of %v", what, got, want)
	}
}

var clean = scan.Verdict{Result: scan.Clean}

func TestCopy(t *testing.T) {
	r := start(t, right)
	a := r.app()
	a.file("one", false)
	a.file("threat Bad.Thing", true)
	a.file("breaks", false)
	a.file("two", false)
	is(t, "clean", a.of("one"), clean)
	is(t, "threat", a.of("threat Bad.Thing"), scan.Verdict{Result: scan.Threat, Word: "Bad.Thing"})
	is(t, "a box that breaks", a.of("breaks"), scan.Not(scan.WhyError))
	is(t, "the file after it", a.of("two"), clean)
	if r.mu.Lock(); len(r.threats) != 1 || r.threats[0] != "Bad.Thing" {
		t.Error("threats:", r.threats)
	}
	r.mu.Unlock()
	close(a.in)
	if err := <-a.over; !errors.Is(err, io.EOF) {
		t.Error(err)
	}
	// The next copy has a box of its own. The app needn't send a file to the end if another one with the same content has its result.
	b := r.app()
	b.file("one", true)
	is(t, "the same file in the next copy", b.of("one"), clean)
	sum := sha256.Sum256([]byte("one"))
	b.number++
	b.say(link.ScanFile, scan.File{Number: b.number, Size: 3, Sum: sum[:]})
	b.say(link.ScanData, scan.Data{Number: b.number, Bytes: []byte("on")})
	b.file("three", false)
	is(t, "the file after it", b.of("three"), clean)
	// A threat isn't remembered as anything.
	b.file("threat Bad.Thing", true)
	is(t, "the threat again", b.of("threat Bad.Thing"), scan.Verdict{Result: scan.Threat, Word: "Bad.Thing"})
	close(b.in)
	<-b.over
}

// A file that takes a box over can lie about itself and the others of its copy. No other copy ever hears of that: each one has everything
// checked in a box of its own.
func TestTakenOver(t *testing.T) {
	bad := scan.Verdict{Result: scan.Threat, Word: "Bad.Thing"}
	for what, first := range map[string]string{"another file took it over": "takes over", "the file itself did": "once Bad.Thing"} {
		file := "threat Bad.Thing"
		if strings.HasPrefix(first, "once") {
			file = first
		}
		r := start(t, right)
		a := r.app()
		a.file(first, true)
		if file != first {
			a.file(file, true)
		}
		is(t, what+", the same copy", a.of(file), clean)
		close(a.in)
		<-a.over
		b := r.app()
		b.file(file, true)
		is(t, what+", the next copy", b.of(file), bad)
		close(b.in)
		<-b.over
	}
}

func TestPassword(t *testing.T) {
	r := start(t, right)
	a := r.app()
	a.file("locked x", false)
	a.file("after", false) // on its way while the person types
	is(t, "the right one at last", a.of("locked x", "a", "b", "x"), clean)
	is(t, "the next file", a.of("after"), clean)
	var left []uint32
	for _, s := range a.states {
		if s.What == scan.NeedsPassword {
			left = append(left, s.Tries)
		}
	}
	if fmt.Sprint(left) != "[3 2 1]" {
		t.Error("tries:", left)
	}
	a.file("locked y", false)
	is(t, "three wrong ones", a.of("locked y", "a", "b", "c", "y"), scan.Not(scan.WhyPassword))
	a.file("locked z", false)
	is(t, "nobody has it", a.of("locked z", ""), scan.Not(scan.WhyPassword))
	a.file("locked w", false)
	is(t, "nobody answers", a.of("locked w"), scan.Not(scan.WhyPassword))
	a.say(link.ScanPassword, scan.Password{Number: a.number, Password: "w"}) // too late, and no reason to end
	a.file("last", false)
	is(t, "the file after it", a.of("last"), clean)
	close(a.in)
	<-a.over
}

// While a person types, all files of a large copy may come, and no more: otherwise a hacked app could fill the scanner's memory.
func TestWhileTyping(t *testing.T) {
	r := start(t, right)
	secretIn = 20 * time.Second
	a := r.app()
	a.file("locked x", false)
	for i := range 9000 {
		a.file(fmt.Sprint("small ", i), false)
	}
	is(t, "with its password", a.of("locked x", "x"), clean)
	is(t, "the last one", a.of("small 8999"), clean)
	a.file("locked y", false)
	for range 1000 { // it reads on until there is too much of it, and then finds that this makes no sense
		select {
		case a.in <- message{link.ScanData, make([]byte, scan.MaxData)}:
		case err := <-a.over:
			if err == nil {
				t.Error("nothing is wrong with that?")
			}
			close(a.in)
			return
		}
	}
	t.Error("it takes as much as anybody sends")
}

// A scanner that doesn't find its own test file, or has old signatures, calls nothing clean. A threat stays one.
func TestNothingCounts(t *testing.T) {
	r := start(t, []scan.Sample{{Body: []byte("one"), Want: scan.Verdict{Result: scan.Threat, Word: "Test"}}})
	a := r.app()
	a.file("one", false)
	is(t, "a wrong proof", a.of("one"), scan.Not(scan.WhyProof))
	a.file("threat X", false)
	is(t, "a threat all the same", a.of("threat X"), scan.Verdict{Result: scan.Threat, Word: "X"})
	if why, _ := r.State(); why != scan.WhyProof {
		t.Error(why)
	}
	close(a.in)
	<-a.over
}

func TestOldSignatures(t *testing.T) {
	r := start(t, right)
	a := r.app()
	a.file("one", true)
	is(t, "good ones", a.of("one"), clean)
	close(a.in)
	<-a.over
	r.set(Signatures{"one", time.Now().Add(-scan.MaxAge - time.Hour), "second"})
	for why := ""; why != scan.WhyOld; why, _ = r.State() {
		time.Sleep(time.Millisecond)
	}
	b := r.app()
	b.file("one", true) // that it was clean before doesn't count either
	is(t, "old ones", b.of("one"), scan.Not(scan.WhyOld))
	close(b.in)
	<-b.over
}

// New signatures: the box that waits is made anew.
func TestNewSignatures(t *testing.T) {
	r := start(t, right)
	a := r.app()
	a.file("one", false)
	a.of("one")
	close(a.in)
	<-a.over
	n := r.boxes()
	r.set(Signatures{"two", time.Now(), "second"})
	for end := time.Now().Add(5 * time.Second); r.boxes() < n+2 && time.Now().Before(end); { // for the proof, and the next one
		time.Sleep(time.Millisecond)
	}
	if r.boxes() < n+2 {
		t.Error("the old box still waits")
	}
}

// Whatever a hacked app says, the scanner signs only what it has seen, and ends the link otherwise.
func TestWrongOrder(t *testing.T) {
	r := start(t, right)
	sum := sha256.Sum256([]byte("other"))
	for name, f := range map[string]func(a *app){
		"another sum at the end": func(a *app) {
			a.say(link.ScanFile, scan.File{Number: 1, Size: 3})
			a.say(link.ScanData, scan.Data{Number: 1, Bytes: []byte("one")})
			a.say(link.ScanSent, scan.Sent{Number: 1, Sum: sum})
		},
		"another sum at the beginning": func(a *app) {
			a.say(link.ScanFile, scan.File{Number: 1, Size: 3, Sum: sum[:]})
			a.say(link.ScanData, scan.Data{Number: 1, Bytes: []byte("one")})
			a.say(link.ScanSent, scan.Sent{Number: 1, Sum: sha256.Sum256([]byte("one"))})
		},
		"less than it says": func(a *app) {
			a.say(link.ScanFile, scan.File{Number: 1, Size: 4})
			a.say(link.ScanData, scan.Data{Number: 1, Bytes: []byte("one")})
			a.say(link.ScanSent, scan.Sent{Number: 1, Sum: sha256.Sum256([]byte("one"))})
		},
		"more than it says": func(a *app) {
			a.say(link.ScanFile, scan.File{Number: 1, Size: 2})
			a.say(link.ScanData, scan.Data{Number: 1, Bytes: []byte("one")})
		},
		"a number twice": func(a *app) {
			a.file("one", false)
			a.number = 0
			a.file("two", false)
		},
		"another copy on the same link": func(a *app) { a.say(link.ScanBegin, scan.Begin{Copy: text.Random{9}}) },
		"a file that never ends": func(a *app) {
			a.say(link.ScanFile, scan.File{Number: 1, Size: 4})
			a.say(link.ScanFile, scan.File{Number: 2, Size: 4})
		},
		"something else": func(a *app) { a.say(link.FilesLook, scan.Begin{}) },
	} {
		a := r.app()
		f(a)
		select {
		case err := <-a.over:
			if !errors.Is(err, errOrder) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: it goes on", name)
		}
		close(a.in)
	}
}

// The app goes away while a file hangs: the box is free again at once.
func TestGone(t *testing.T) {
	r := start(t, right)
	a := r.app()
	a.file("hangs", false)
	for x := range a.out {
		if x.t == link.ScanState {
			if s, _ := scan.Read[scan.State](x.b); s.What == scan.Checks {
				break
			}
		}
	}
	close(a.in)
	<-a.over
	b := r.app()
	b.file("one", false)
	is(t, "the next copy", b.of("one"), clean)
	close(b.in)
	<-b.over
}

func TestRead(t *testing.T) {
	folder := t.TempDir()
	file := func(name, line string) {
		var b bytes.Buffer
		b.Write(bytes.Repeat([]byte{' '}, headLong))
		w := tar.NewWriter(&b)
		for _, x := range [][2]string{{"COPYING", "x"}, {"daily.info", line + "\nmore\n"}} {
			_ = w.WriteHeader(&tar.Header{Name: x[0], Size: int64(len(x[1])), Mode: 0o644})
			_, _ = w.Write([]byte(x[1]))
		}
		_ = w.Close()
		if err := os.WriteFile(filepath.Join(folder, name), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Read(folder); err == nil {
		t.Error("an empty folder")
	}
	file("main.cvd", "")
	file("daily.cld", "ClamAV-VDB:27 Dec 2026 06-25 +0000:28223:355842:90:X:X:x:1798352728")
	s, err := Newest(filepath.Join(folder, "none"), folder)
	if err != nil || !s.Made.Equal(time.Date(2026, 12, 27, 6, 25, 0, 0, time.UTC)) || s.Folder != folder {
		t.Error(s, err)
	}
	file("daily.cld", "something else")
	if _, err := Read(folder); err == nil {
		t.Error("a file that doesn't say how old it is")
	}
}
