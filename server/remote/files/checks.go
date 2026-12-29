package files

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"time"

	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// Check is what a session needs to know about scanners (docs/internal/first-terminal.md, "The scanner"). All of it comes from the signed list.
type Check struct {
	MainKey text.Fingerprint
	Rule    func() scan.Rule                       // now, for the next copy
	Scanner func(keys text.Hash) (text.Pair, bool) // access.List.Scanner
}

// Checks are the results of one copy, and the files that they are about. Whoever receives a copy lets nobody have it before Wait has said so.
type Checks struct {
	Rule   scan.Rule
	Random text.Random

	mu   sync.Mutex
	copy scan.Copy
	came []arrived
	told int           // so many threats have their line
	over bool          // no more results come
	news chan struct{} // there is something new
}

type arrived struct {
	path string
	size uint64
	sum  [32]byte
}

// waitTime is how long a receiver waits for results after the last file has come.
const waitTime = time.Hour

// Begin is for the receiver of a new copy. nil: nothing is checked, because there is no scanner.
func (c *Check) Begin() *Checks {
	if c == nil || c.Rule() == scan.Free {
		return nil
	}
	var r text.Random
	rand.Read(r[:])
	return c.For(r[:])
}

// For is for the other side: random is what the receiver has said. If it has said none although files have to be checked, nobody checks them,
// and that is noted.
func (c *Check) For(random []byte) *Checks {
	if c == nil {
		return nil
	}
	x := &Checks{Rule: c.Rule(), news: make(chan struct{}, 1), copy: scan.Copy{MainKey: c.MainKey, Scanner: c.Scanner}}
	if x.Rule == scan.Free && len(random) == 0 {
		return nil
	}
	copy(x.Random[:], random)
	x.copy.Random, x.over = x.Random, len(random) != len(x.Random)
	return x
}

func (c *Checks) random() []byte {
	if c == nil {
		return nil
	}
	return c.Random[:]
}

// Take reads results (scan.Pack), or none: then no more come. An error: no scanner of the list has signed them for this copy.
func (c *Checks) Take(results []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(results) == 0 {
		c.over = true
	} else if s, err := scan.Unpack(results); err != nil {
		return err
	} else if err = c.copy.Take(s); err != nil {
		return err
	}
	select {
	case c.news <- struct{}{}:
	default:
	}
	return nil
}

// Known is scan.Copy.Known.
func (c *Checks) Known(sum text.Hash, size uint64) (scan.Verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.copy.Known(sum, size)
}

// May is nil if this verdict allows to use the file, and otherwise why not.
func (c *Checks) May(path string, v scan.Verdict) error {
	if c.Rule.May(v) {
		return nil
	}
	if v.Result == scan.Threat {
		return &Stop{WhyThreat, path}
	}
	return &Stop{WhyUnchecked, path}
}

// Came notes a file that has come completely. nil checks nothing, here and below.
func (c *Checks) Came(path string, size uint64, sum [32]byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.came = append(c.came, arrived{path, size, sum})
}

// Wait returns when each file that has come has its result, or none comes any more. An error: one of them may not be used, and with it none.
func (c *Checks) Wait(ctx context.Context) error {
	if c == nil {
		return nil
	}
	late := time.After(waitTime)
	for {
		if all, no := c.judge(); all {
			return no
		}
		select {
		case <-c.news:
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-late:
			_ = c.Take(nil)
		}
	}
}

func (c *Checks) judge() (all bool, no error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.came {
		v, ok := c.copy.Known(f.sum, f.size)
		if !ok && !c.over {
			return false, nil
		}
		if err := c.May(f.path, v); no == nil || err != nil && v.Result == scan.Threat {
			no = err
		}
	}
	return true, no
}

// Note writes a line about each file that has come, once: what a scanner has said, or that none has. whole: the copy is there, so nobody will
// say more. Otherwise what may still come is left out.
func (c *Checks) Note(note func(Fact) error, whole bool) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var left []arrived
	for _, f := range c.came {
		v, ok := c.copy.Known(f.sum, f.size)
		if !ok && !whole && !c.over {
			left = append(left, f)
			continue
		}
		if err := note(Fact{Do: Checking, Path: f.path, Size: f.size, Over: true, Sum: f.sum, Result: v.Result, Word: v.Word}); err != nil {
			return err
		}
		if v.Result == scan.Threat {
			c.told++
		}
	}
	c.came = left
	return nil
}

// Stopped is Note for a copy that has ended before all of it was there. That is so as soon as a threat is found, and a scanner that was faster than the copy
// has found it in a file that never came. It gets its line all the same, with the name that the app gives (err).
func (c *Checks) Stopped(note func(Fact) error, err error) error {
	if c == nil {
		return nil
	}
	if err := c.Note(note, false); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.told >= len(c.copy.Threats) {
		return nil
	}
	f := c.copy.Threats[c.told]
	c.told = len(c.copy.Threats) // the app has stopped at the first one, and names no other
	fact := Fact{Do: Checking, Size: f.Size, Over: true, Sum: f.Sum, Result: scan.Threat}
	if f.Word != nil {
		fact.Word = *f.Word
	}
	if s, ok := errors.AsType[*Stop](cmpEnded(err)); ok && CheckInner(s.Detail) == nil {
		fact.Path = s.Detail
	}
	return note(fact)
}

// --- the app: files on their way to a scanner --------------------------------------------------

// Carry begins one for this copy. pass gets each signed text, too, for the device. stop ends the copy as soon as one of the files may not be used.
func Carry(ctx context.Context, c *scan.Carrier, x *Checks, pass func(results []byte) error, stop func(error)) {
	found := c.Found
	c.Only = x.Rule == scan.Only
	c.Found = func(name string, v scan.Verdict) {
		if found != nil {
			found(name, v)
		}
		if err := x.May(name, v); err != nil {
			stop(err)
		}
	}
	c.Begin(ctx, x.Random, func(b []byte) error {
		if err := x.Take(b); err != nil {
			return err
		}
		return pass(b)
	}, x.Known)
}

// All gives the scanner everything that is here already.
func All(c *scan.Carrier, from Source, all []Item) {
	for _, i := range all {
		if !i.Folder {
			c.Add(scan.Carried{Name: i.Path, Size: i.Size, Whole: true, Open: func() (io.ReadCloser, error) { return from.Open(i.Path) }})
		}
	}
}

// Following is a file that arrives, and goes to a scanner meanwhile. It stays open until the scanner has said something, because nobody can open it
// any more.
type Following struct {
	Part
	at io.ReaderAt

	mu   sync.Mutex
	wake *sync.Cond
	has  int64 // so much is there
	over bool  // no more comes
	open int   // this one and the scanner
}

// Follow gives the file to the scanner. has bytes of it are there from an earlier try.
func Follow(c *scan.Carrier, p Part, i Item, has uint64) (*Following, error) {
	at, ok := p.(io.ReaderAt)
	if !ok {
		return nil, errors.New("files: nobody can read this one while it arrives")
	}
	f := &Following{Part: p, at: at, has: int64(has), open: 2}
	f.wake = sync.NewCond(&f.mu)
	c.Add(scan.Carried{Name: i.Path, Size: i.Size, Close: func() { _ = f.leave() }, Open: func() (io.ReadCloser, error) { return &follower{f: f}, nil }})
	return f, nil
}

func (f *Following) Write(b []byte) (int, error) {
	n, err := f.Part.Write(b)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.has += int64(n)
	f.wake.Broadcast()
	return n, err
}

// Close is called when all of it is there, or nothing more comes.
func (f *Following) Close() error {
	f.mu.Lock()
	f.over = true
	f.wake.Broadcast()
	f.mu.Unlock()
	return f.leave()
}

func (f *Following) leave() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open--; f.open == 0 {
		return f.Part.Close()
	}
	return nil
}

type follower struct {
	f  *Following
	at int64
}

func (r *follower) Read(b []byte) (int, error) {
	r.f.mu.Lock()
	for r.at >= r.f.has && !r.f.over {
		r.f.wake.Wait()
	}
	n := min(int64(len(b)), r.f.has-r.at)
	r.f.mu.Unlock()
	if n <= 0 {
		return 0, io.EOF
	}
	got, err := r.f.at.ReadAt(b[:n], r.at)
	r.at += int64(got)
	return got, err
}

func (r *follower) Close() error { return nil }
