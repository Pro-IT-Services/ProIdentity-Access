package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/scan"
	"proidentity/remote/scan/fakeeset"
)

// eset plays the helper and an ESET behind it. It calls everything clean but the test virus, "bad" and what has a password ("secret").
type eset struct {
	folder string
	mu     sync.Mutex
	does   string // "gone": no line. "hangs", "late", "ends", "wordless", "deletes", "changes", or "" for the code below
	code   *int   // instead of the right one, but not in the proof
	proof  *int   // instead of the right one, only in the proof
	is     scan.EsetSaid
	asked  []string // names and contents
	virus  int      // how often it has seen the test virus
}

func newEset(t *testing.T) *eset {
	esetTime, helperLate = func(uint64) time.Duration { return 100 * time.Millisecond }, 100*time.Millisecond
	t.Cleanup(func() { esetTime, helperLate = scan.TimeFor, 30*time.Second })
	return &eset{folder: t.TempDir(), is: scan.EsetSaid{Version: "13.2.58.0", Made: time.Now().Add(-2 * time.Hour)}}
}

func (e *eset) set(f func()) { e.mu.Lock(); defer e.mu.Unlock(); f() }

func (e *eset) line() net.Conn {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.does == "gone" {
		return nil
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		for d := json.NewDecoder(b); ; {
			var q scan.EsetAsk
			if d.Decode(&q) != nil {
				return
			}
			a, ends := e.says(q)
			if ends {
				return
			}
			var out any = a
			if e.wordless(q) {
				out = struct{}{}
			}
			if json.NewEncoder(b).Encode(out) != nil {
				return
			}
		}
	}()
	return a
}

// wordless: a helper of another version gives no code that we know.
func (e *eset) wordless(q scan.EsetAsk) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.does == "wordless" && q.Folder != ""
}

func (e *eset) says(q scan.EsetAsk) (a scan.EsetSaid, ends bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.does == "gone" {
		return a, true
	}
	if q.Folder == "" {
		return e.is, false
	}
	proof := false
	for _, n := range q.Names {
		_ = filepath.WalkDir(filepath.Join(e.folder, q.Folder, n), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			threat, part := fakeeset.Look(b)
			if proof = proof || strings.HasPrefix(string(b), "PK") || strings.HasPrefix(string(b), "ProIdentity Access: harmless"); threat {
				e.virus++
			}
			if !proof {
				e.asked = append(e.asked, n+": "+string(b))
			}
			switch threat, part = threat || strings.Contains(string(b), "bad"), part || strings.Contains(string(b), "secret"); {
			case threat:
				a.Code = scan.EsetThreat
			case part && a.Code == 0:
				a.Code = scan.EsetPart
			}
			if !proof && e.does == "deletes" {
				_ = os.Remove(p)
			} else if !proof && e.does == "changes" {
				_ = os.WriteFile(p, []byte("cleaned"), 0o600)
			}
			return err
		})
	}
	switch {
	case proof && e.proof != nil:
		a.Code = *e.proof
	case !proof && e.code != nil:
		a.Code = *e.code
	case !proof && e.does == "late": // as the helper says it, when ESET has used up its time
		time.Sleep(q.Within)
		a.Code = scan.EsetNothing
	case !proof && e.does == "hangs":
		e.does = ""
		e.mu.Unlock()
		time.Sleep(time.Second)
		e.mu.Lock()
	case !proof && e.does == "ends":
		return a, true
	}
	return a, false
}

func (a *app) check(body string, want scan.Verdict, passwords ...string) {
	a.t.Helper()
	a.file(body, false)
	is(a.t, body, a.of(body, passwords...), want)
}

func (a *app) ends() { close(a.in); <-a.over }

var byEset, noEset, notAll = scan.Verdict{Result: scan.Threat, Word: scan.EsetName}, scan.Not(scan.WhyEset), scan.Not(scan.WhyEsetPart)

// The worse of both results counts, and ESET sees the file and every part of it.
func TestBoth(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	a := r.app()
	a.check("fine", clean)
	a.check("bad", byEset)
	a.check("threat Bad.Thing", scan.Verdict{Result: scan.Threat, Word: "Bad.Thing"})
	a.check("breaks", scan.Not(scan.WhyError))
	a.check("breaks and bad", byEset)
	a.check("a secret", notAll)
	a.check("zip one|zip two|three", clean)
	a.check("zip one|bad", byEset)
	a.check("zip one|zip bad", byEset)
	a.check("zip one|a secret", notAll)
	a.check("locked x", scan.Not(scan.WhyPassword), "a", "b", "c")
	a.check("locked y", clean, "y")
	a.check("locked bad", byEset) // nobody is asked for its password
	a.ends()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, want := range []string{"file: zip one|zip two|three", "rest: one", "opened: zip two", "rest: three"} {
		if !slices.Contains(e.asked, want) {
			t.Errorf("ESET hasn't seen %q", want)
		}
	}
	if slices.ContainsFunc(e.asked, func(s string) bool { return strings.Contains(s, "Bad.Thing") }) {
		t.Error("ESET is asked although ClamAV has found something")
	}
	if len(r.threats) != 6 {
		t.Error("threats:", r.threats)
	}
}

// With an archive that has a password ESET always says 10. That may only pass if the box has opened it, and ESET calls all that has come out clean.
func TestWholeWithPassword(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	a := r.app()
	a.check("zip secret-free|one", notAll)
	a.ends()
	x, err := NewBoth(&fakeBox{r: r, ended: make(chan struct{})}, e.line(), e.folder)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	for _, c := range []struct {
		whole string
		parts []string
		box   scan.Verdict
		want  scan.Verdict
	}{
		{"has a secret", []string{"one", "two"}, clean, clean},
		{"has a secret", []string{"one", "+has a secret, too", "three"}, clean, clean},
		{"has a secret", []string{"one", "secret"}, clean, notAll},
		{"has a secret", nil, clean, notAll},
		{"has a secret", []string{"one"}, scan.Not(scan.WhyDamaged), scan.Not(scan.WhyDamaged)},
		{"has a secret", []string{"one", "bad"}, scan.Not(scan.WhyDamaged), byEset},
	} {
		x.begin(theFile)
		x.put([]byte(c.whole))
		for _, p := range c.parts {
			more := strings.HasPrefix(p, "+")
			x.Part(more)
			x.Data([]byte(p))
		}
		x.done()
		is(t, c.whole+": "+strings.Join(c.parts, "|"), x.beside(c.box), c.want)
		if err := x.clear(0); err != nil {
			t.Fatal(err)
		}
	}
}

// Whatever ESET or its helper does instead of an answer, nothing is clean, and nobody goes on with ClamAV alone. A threat stays one.
func TestEsetFails(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	a := r.app()
	for _, code := range []int{100, 2, 137, scan.EsetNothing} {
		e.set(func() { e.code = &code })
		a.check("fine", noEset)
		a.check("zip one|two", noEset)
		a.check("threat Bad.Thing", scan.Verdict{Result: scan.Threat, Word: "Bad.Thing"})
		a.ends()
		a = r.app()
	}
	e.set(func() { e.code = nil })
	r.waits("it works again", "")
	a.check("it works", clean)
	for _, does := range []string{"hangs", "ends"} {
		e.set(func() { e.does = does })
		a.check("then it "+does, noEset)
		e.set(func() { e.does = "" })
		r.waits("after it "+does, "")
		a.check("after it "+does, clean) // in a new box, with a new line
	}
	e.set(func() { e.does = "wordless" })
	a.check("an answer without a code", noEset)
	e.set(func() { e.does = "" })
	r.waits("after an answer without a code", "")
	a.check("and then with one", clean)
	for _, does := range []string{"deletes", "changes"} {
		e.set(func() { e.does = does })
		a.check("it "+does, byEset)
		e.set(func() { e.does = "" })
	}
	a.ends()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) { // only the box that waits has a folder, with nothing in it
		files := 0
		_ = filepath.WalkDir(e.folder, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				files++
			}
			return nil
		})
		if list, _ := os.ReadDir(e.folder); files == 0 && len(list) <= 1 {
			break
		} else if time.Now().After(end) {
			t.Fatalf("%d files and %d folders stay", files, len(list))
		}
	}
}

// A box that was taken over can't fill the disk of the scanner, and what is left out counts as not checked.
func TestTooMuch(t *testing.T) {
	e := newEset(t)
	for what, f := range map[string]func(b *Both){
		"too large": func(b *Both) { b.size = scan.MaxFile + scan.MaxParts - 1; b.Part(false); b.Data([]byte("two")) },
		"too many": func(b *Both) {
			b.files = append(b.files, make([]written, scan.MaxCount)...)
			b.Part(false)
			b.files = b.files[:2]
		},
		"no room": func(b *Both) { _ = os.RemoveAll(filepath.Join(b.folder, opened)); b.Part(true); b.Data([]byte("lost")) },
	} {
		x, err := NewBoth(&fakeBox{ended: make(chan struct{})}, e.line(), e.folder)
		if err != nil {
			t.Fatal(err)
		}
		x.begin(theFile)
		x.put([]byte("zip"))
		x.Part(false)
		x.Data([]byte("one"))
		x.done()
		f(x)
		x.done()
		is(t, what, x.beside(clean), scan.Not(scan.WhyTooLarge))
		if err := x.Next(); err != nil {
			t.Fatal(err)
		}
		x.begin(theFile)
		x.put([]byte("the next file"))
		x.done()
		is(t, "after "+what, x.beside(clean), clean)
		x.Close()
	}
}

// A copy with thousands of files doesn't wait for a hanging ESET, or load ClamAV anew, for each of them.
func TestEsetWaitsOnce(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	r.waits("at first", "")
	for _, does := range []string{"late", "gone"} {
		e.set(func() { e.does, e.asked = does, nil })
		a := r.app()
		a.check("first", noEset)
		n, begun := r.boxes(), time.Now()
		for i := range 20 {
			a.check(fmt.Sprint("another one ", i), noEset)
		}
		if took := time.Since(begun); took > 20*esetTime(0) || r.boxes() > n+10 {
			t.Errorf("%s: %v and %d boxes for 20 files", does, took, r.boxes()-n)
		}
		a.ends()
		e.set(func() { e.does = "" })
		r.waits("it is back", "")
	}
	b := r.app()
	b.check("the next copy", clean)
	b.ends()
}

func (r *rig) waits(what, want string) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		why, _ := r.State()
		if why == want {
			return
		} else if time.Now().After(end) {
			r.t.Fatalf("%s: the report says %q instead of %q", what, why, want)
		}
	}
}

// Everybody hears of an ESET that is gone, doesn't look into archives, or has old virus data, and that it is back.
func TestEsetGone(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	r.waits("at first", "")
	if got := r.Engines(); got != "1.2.3, ESET 13.2.58.0" {
		t.Error(got)
	}
	e.set(func() { e.does = "gone" })
	r.prove <- struct{}{}
	r.waits("its helper is gone", scan.WhyEset)
	a := r.app()
	a.check("fine", noEset)
	a.check("threat X", scan.Verdict{Result: scan.Threat, Word: "X"})
	a.ends()
	e.set(func() { e.does = "" })
	r.waits("it is back", "")
	always := scan.EsetClean
	e.set(func() { e.proof = &always })
	r.prove <- struct{}{}
	r.waits("it calls everything clean", scan.WhyEset)
	e.set(func() { e.proof, e.is.Made = nil, time.Now().Add(-scan.MaxAge-time.Hour) })
	r.waits("its virus data is old", scan.WhyOld)
	if _, made := r.State(); !made.Equal(e.is.Made) || r.Made().Equal(made) {
		t.Errorf("the older date is %v, and ClamAV's %v", made, r.Made())
	}
	b := r.app()
	b.check("fine", scan.Not(scan.WhyOld))
	b.ends()
	e.set(func() { e.is = scan.EsetSaid{Error: "no licence"} })
	r.waits("it doesn't say how it is", scan.WhyEset)
}

// What an earlier run has left goes, and what can't be deleted is said.
func TestClear(t *testing.T) {
	folder := t.TempDir()
	if err := errors.Join(os.MkdirAll(filepath.Join(folder, "box1", rest), 0o755), os.WriteFile(filepath.Join(folder, "box1", rest, "0"), []byte("x"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if err := Clear(folder); err != nil {
		t.Error(err)
	}
	if list, err := os.ReadDir(folder); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
	if err := Clear(filepath.Join(folder, "none")); err == nil {
		t.Error("a folder that can't be read is no error")
	}
}

// The test virus stands in the customer's ESET console, so it comes only at the start, after a new version and once a day.
func TestEsetVirus(t *testing.T) {
	e := newEset(t)
	r := startWith(t, right, e)
	seen := func() (n int) { e.set(func() { n = e.virus }); return n }
	again := func(what string, want int) {
		t.Helper()
		if wrong := r.proof(context.Background()); wrong != "" || seen() != want {
			t.Errorf("%s: %q, %d times instead of %d", what, wrong, seen(), want)
		}
	}
	r.waits("at first", "")
	if seen() != 1 {
		t.Fatal(seen(), "times at the start")
	}
	again("an hour later", 1)
	e.set(func() { e.is.Version = "13.2.60.0" })
	again("a new version", 2)
	again("an hour later", 2)
	r.Service.mu.Lock()
	r.virus = r.virus.Add(-esetVirus)
	r.Service.mu.Unlock()
	again("a day later", 3)
}
