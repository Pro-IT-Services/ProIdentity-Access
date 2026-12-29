package scan

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/text"
)

// Carrier is the app's side: it brings the files of one copy to a scanner, beside the copying itself, and hands the results on. If a scanner
// breaks off, another one gets what has no result yet. Whoever uses it sets the fields, calls Begin once, Add for each file and Wait at the end.
type Carrier struct {
	// Link gives a link to a scanner, and none of not. An error without a scanner: there is none now. It is asked again until Patience is over.
	Link func(ctx context.Context, not []text.ID) (l *link.Conn, scanner text.ID, err error)
	// Secret asks the person for the password of this file, which may be tried left times. Empty: nobody has it.
	Secret func(ctx context.Context, name string, left uint32) string
	// Found hears of each file what a scanner has said. May be nil, as Tell.
	Found    func(name string, v Verdict)
	Tell     func(Now)
	Patience time.Duration
	// Only: the copy ends with the first file that isn't clean. So one that is too large for every scanner isn't brought to any, and nobody has
	// to wait until it is there.
	Only bool

	ctx    context.Context
	random text.Random
	take   func(results []byte) error
	known  func(sum text.Hash, size uint64) (Verdict, bool)
	done   chan struct{}

	mu    sync.Mutex
	wake  *sync.Cond
	files []*Carried // that have no result yet, in their order
	over  bool       // no more files come
	gone  bool       // whatever has no result now gets none
	err   error      // a file couldn't be read
	now   Now
	last  time.Time // when there was a result, or the first file that waits
	never []string  // names of files that got none
}

// Carried is a file to check.
type Carried struct {
	Name string // for the question about a password. The scanner never hears it
	Size uint64
	// Open gives its bytes from the beginning, once more for each scanner. Whole: all of it is there already, so its SHA-256 can go first.
	Open  func() (io.ReadCloser, error)
	Whole bool
	Close func() // called when it has its result, or never gets one. May be nil

	sum  *text.Hash
	with *carrying // the last scanner that has got it
	done bool      // it has its result
}

// Now is what the person sees.
type Now struct {
	Waits     bool   // for a scanner, or for a free box there
	Bytes, Of uint64 // so many have been looked at, or are with the scanner
}

const (
	maxOpen   = 100 // files that still arrive and have no result yet
	lookAgain = 2 * time.Second
)

// Begin starts it. random belongs to this copy, take gets each signed text as it comes, and known is Copy.Known.
func (c *Carrier) Begin(ctx context.Context, random text.Random, take func(results []byte) error, known func(sum text.Hash, size uint64) (Verdict, bool)) {
	c.ctx, c.random, c.take, c.known = ctx, random, take, known
	c.wake, c.done = sync.NewCond(&c.mu), make(chan struct{})
	stop := context.AfterFunc(ctx, c.end)
	go func() {
		defer close(c.done)
		defer c.end()
		defer stop()
		c.run()
	}()
}

func (c *Carrier) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
	for _, f := range c.files {
		f.close()
		c.gets(f)
	}
	c.files = nil
	c.wake.Broadcast()
}

// gets notes a file that gets no result, unless the copy itself is over.
func (c *Carrier) gets(f *Carried) {
	if c.ctx.Err() == nil && f.Size > 0 {
		c.never = append(c.never, f.Name)
	}
}

// Never are the files for which there was no scanner. Only after Wait.
func (c *Carrier) Never() []string { return c.never }

func (f *Carried) close() {
	if f.Close != nil {
		f.Close()
	}
}

// Add takes one more. It waits while too many files are open that still arrive.
func (c *Carrier) Add(f Carried) {
	if c.Only && c.Found != nil && f.Size > MaxFile {
		f.close()
		c.Found(f.Name, Not(WhyTooLarge))
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for !f.Whole && len(c.files) >= maxOpen && !c.gone {
		c.wake.Wait()
	}
	if f.Size == 0 || c.gone {
		f.close()
		c.gets(&f)
		return
	}
	if len(c.files) == 0 {
		c.last = time.Now()
	}
	c.files, c.now.Of = append(c.files, &f), c.now.Of+f.Size
	c.wake.Broadcast()
}

// Wait says that no more files come, and returns when each has its result or nobody can check it. An error: one couldn't be read.
func (c *Carrier) Wait() error {
	c.mu.Lock()
	c.over = true
	c.wake.Broadcast()
	c.mu.Unlock()
	<-c.done
	return c.err
}

// next waits for a file that x doesn't have yet, or for any without x. nil: there is none, and none will come.
func (c *Carrier) next(ctx context.Context, x *carrying) *Carried {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ctx.Err() == nil && !c.gone && (len(c.files) > 0 || !c.over) {
		if i := slices.IndexFunc(c.files, func(f *Carried) bool { return x == nil || f.with != x }); i >= 0 {
			return c.files[i]
		}
		c.wake.Wait()
	}
	return nil
}

func (c *Carrier) run() {
	var not []text.ID // these have broken off
	for c.next(c.ctx, nil) != nil {
		l, scanner, err := c.Link(c.ctx, not)
		if err == nil {
			if err = c.with(l); err == nil {
				return
			}
		}
		if slices.Contains(not, scanner) { // it was named once more, although it has broken off
			scanner = text.ID{}
		} else if scanner != (text.ID{}) {
			not = append(not, scanner)
		}
		c.mu.Lock()
		over := c.err != nil || c.gone || time.Since(c.last) > c.Patience
		c.mu.Unlock()
		if over {
			return
		}
		if scanner == (text.ID{}) { // there is none, or none any more: then one of the others may be there again
			not = nil
			c.tells(func(n *Now) { n.Waits = true })
			select {
			case <-time.After(lookAgain):
			case <-c.ctx.Done():
			}
		}
	}
}

func (c *Carrier) tells(f func(*Now)) {
	c.mu.Lock()
	f(&c.now)
	now := c.now
	c.mu.Unlock()
	if c.Tell != nil {
		c.Tell(now)
	}
}

// with gives one scanner all files that have no result. nil: now each has one.
func (c *Carrier) with(l *link.Conn) error {
	defer l.Close()
	m, _, err := l.Channel()
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancelCause(c.ctx)
	defer stop(nil)
	x := &carrying{Carrier: c, ctx: ctx, say: m.Send}
	defer context.AfterFunc(ctx, func() {
		l.Close()
		c.mu.Lock()
		defer c.mu.Unlock()
		c.wake.Broadcast()
	})()
	c.mu.Lock()
	x.before = c.now.Of
	for _, f := range c.files {
		x.before -= f.Size
	}
	c.mu.Unlock()
	go func() {
		for {
			t, b, err := m.Receive()
			if err == nil {
				err = x.hear(t, b)
			}
			if err != nil {
				stop(err)
				return
			}
		}
	}()
	err = x.say.Say(link.ScanBegin, Begin{c.random})
	for f := c.next(ctx, x); err == nil && f != nil; f = c.next(ctx, x) {
		c.mu.Lock()
		x.has, f.with = append(x.has, f), x
		c.mu.Unlock()
		err = x.give(uint32(len(x.has)), f)
	}
	if err == nil {
		err = context.Cause(ctx)
	}
	return err
}

// carrying is one link to one scanner.
type carrying struct {
	*Carrier
	ctx         context.Context
	say         Send
	has         []*Carried // by their numbers, from 1 on
	sent, taken uint64     // bytes, and those that the scanner has taken
	before      uint64     // bytes of the files that had their results already
}

// settle takes out all files that have their result now.
func (c *Carrier) settle() {
	var names []string
	var said []Verdict
	c.mu.Lock()
	c.files = slices.DeleteFunc(c.files, func(f *Carried) bool {
		if f.sum == nil {
			return false
		}
		var v Verdict
		if v, f.done = c.known(*f.sum, f.Size); f.done {
			names, said, c.last = append(names, f.Name), append(said, v), time.Now()
			f.close()
		}
		return f.done
	})
	c.wake.Broadcast()
	c.mu.Unlock()
	for i, n := range names {
		if c.Found != nil {
			c.Found(n, said[i])
		}
	}
}

func (c *Carrier) answered(f *Carried) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return f.done
}

// broken is for a file that can't be read here. Then the copy itself fails, too.
func (c *Carrier) broken(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
	return err
}

func (c *Carrier) is(f *Carried, sum []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f.sum = new(text.Hash(sum))
}

func (x *carrying) give(number uint32, f *Carried) error {
	h := sha256.New()
	if f.Whole && f.sum == nil {
		err := x.read(f, func(b []byte) error { h.Write(b); return nil })
		if err != nil {
			return err
		}
		x.is(f, h.Sum(nil))
		if x.settle(); x.answered(f) { // the same content as another one of this copy
			return nil
		}
	}
	a := File{Number: number, Size: f.Size}
	if f.sum != nil {
		a.Sum = f.sum[:]
	}
	if err := x.say.Say(link.ScanFile, a); err != nil {
		return err
	}
	h.Reset()
	err := x.read(f, func(b []byte) error {
		h.Write(b)
		if x.answered(f) {
			return errAnswered
		}
		if err := x.room(uint64(len(b))); err != nil {
			return err
		}
		return x.say.Say(link.ScanData, Data{number, b})
	})
	if err != nil {
		if errors.Is(err, errAnswered) { // another file with the same content has got it meanwhile
			err = nil
		}
		return err
	}
	sum := h.Sum(nil)
	x.is(f, sum)
	return x.say.Say(link.ScanSent, Sent{number, [32]byte(sum)})
}

var errAnswered = errors.New("scan: this one has its result")

// read gives all of a file to each.
func (x *carrying) read(f *Carried, each func([]byte) error) error {
	r, err := f.Open()
	if err != nil {
		return x.broken(err)
	}
	defer r.Close()
	b := make([]byte, MaxData)
	for left := f.Size; left > 0; {
		n, err := io.ReadFull(r, b[:min(MaxData, left)])
		if x.ctx.Err() != nil {
			return context.Cause(x.ctx)
		} else if err != nil {
			return x.broken(err)
		}
		if err := each(b[:n]); err != nil {
			return err
		}
		left -= uint64(n)
	}
	return nil
}

// room waits until the scanner has taken so much that n more may be on their way.
func (x *carrying) room(n uint64) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	for x.sent+n-x.taken > Window && x.ctx.Err() == nil {
		x.wake.Wait()
	}
	x.sent += n
	return context.Cause(x.ctx)
}

var errOrder = errors.New("scan: the scanner says something that doesn't belong here")

func (x *carrying) hear(t link.Type, b []byte) error {
	switch t {
	case link.ScanResults:
		if err := x.take(b); err != nil {
			return err
		}
		x.settle()
		return nil
	case link.ScanState:
		s, err := Read[State](b)
		if err != nil {
			return err
		}
		x.mu.Lock()
		if s.Taken < x.taken || s.Taken > x.sent || s.What == NeedsPassword && (s.Number == 0 || s.Number > uint32(len(x.has))) {
			x.mu.Unlock()
			return errOrder
		}
		x.taken = s.Taken
		x.wake.Broadcast()
		if s.What == NeedsPassword {
			go x.asks(s, x.has[s.Number-1].Name)
		}
		x.mu.Unlock()
		x.tells(func(n *Now) { n.Waits, n.Bytes = s.What == Waits, max(n.Bytes, min(x.before+s.Taken, n.Of)) })
		return nil
	}
	return errOrder
}

func (x *carrying) asks(s State, name string) {
	p := ""
	if x.Secret != nil {
		p = x.Secret(x.ctx, name, min(s.Tries, MaxTries))
	}
	if len(p) > MaxSecret {
		p = ""
	}
	_ = x.say.Say(link.ScanPassword, Password{s.Number, p})
}
