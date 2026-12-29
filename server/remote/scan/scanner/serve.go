package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"hash"
	"sync"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// Link is link.Messages.
type Link interface {
	Send(link.Type, []byte) error
	Receive() (link.Type, []byte, error)
}

var secretIn = 5 * time.Minute // tests are faster

const (
	sayEvery = 512 << 10             // bytes. The app may be scan.Window ahead
	together = 50 * time.Millisecond // results that come so close stand in one text
	mostLate = 4 * scan.Window       // bytes that wait while a person types a password. An app that keeps to scan.Window has less
)

type message struct {
	t link.Type
	b []byte
}

func (x message) cost() int { return len(x.b) + 64 }

// copying is one copy, over one link, in one box.
type copying struct {
	s     *Service
	ctx   context.Context
	m     Link
	found func(threat string)
	in    chan message // from the app
	late  []message    // that have come while a person was typing
	waits int          // what they cost

	random text.Random
	last   uint32 // number of the newest file
	file   *file  // that comes now
	taken  uint64 // bytes of all files
	said   uint64 // the same, as the app has heard it
	box    *lent  // nil: none is needed yet

	mu    sync.Mutex
	ready []text.ScannedFile // results that nobody has got yet
	timer *time.Timer
}

type file struct {
	scan.File
	sum     hash.Hash
	got     uint64
	verdict *scan.Verdict // known already, whatever still comes
}

// Serve checks what comes over one link, which the caller closes, until ctx ends or the app has gone. found hears of each threat.
func (s *Service) Serve(ctx context.Context, m Link, found func(threat string)) error {
	s.init()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	c := &copying{s: s, ctx: ctx, m: m, found: found, in: make(chan message)}
	defer c.leaves()
	ended := make(chan error, 1)
	go func() {
		defer close(c.in)
		for {
			t, b, err := m.Receive()
			if err != nil {
				ended <- err
				stop() // nobody waits for the present file any more
				return
			}
			select {
			case c.in <- message{t, b}:
			case <-ctx.Done():
				ended <- ctx.Err()
				return
			}
		}
	}()
	for {
		x, ok := c.next()
		if !ok {
			return <-ended
		}
		if err := c.hear(x); err != nil {
			return err
		}
	}
}

func (c *copying) next() (x message, ok bool) {
	if len(c.late) > 0 {
		x, c.late = c.late[0], c.late[1:]
		c.waits -= x.cost()
		return x, true
	}
	x, ok = <-c.in
	return x, ok
}

func (c *copying) hear(x message) error {
	if (x.t == link.ScanBegin) != (c.random == text.Random{}) { // it comes first, and once
		return errOrder
	}
	switch x.t {
	case link.ScanBegin:
		b, err := scan.Read[scan.Begin](x.b)
		if c.random = b.Copy; err == nil && b.Copy == (text.Random{}) {
			err = errOrder
		}
		return err
	case link.ScanFile:
		f, err := scan.Read[scan.File](x.b)
		if err != nil {
			return err
		}
		return c.begins(f)
	case link.ScanData:
		d, err := scan.Read[scan.Data](x.b)
		if err != nil {
			return err
		}
		return c.data(d)
	case link.ScanSent:
		d, err := scan.Read[scan.Sent](x.b)
		if err != nil {
			return err
		}
		return c.sent(d)
	case link.ScanPassword: // it comes too late
		return nil
	}
	return errOrder
}

// begins is a new file. The app doesn't send the rest of the one before if another file with the same content has got its result meanwhile. It can
// only know that if it has known the content from the beginning.
func (c *copying) begins(f scan.File) error {
	if f.Number <= c.last || f.Size == 0 || len(f.Sum) != 0 && len(f.Sum) != sha256.Size || c.file != nil && len(c.file.Sum) == 0 {
		return errOrder
	}
	if err := c.away(); err != nil {
		return err
	}
	c.last, c.file = f.Number, &file{File: f, sum: sha256.New()}
	if f.Size > scan.MaxFile {
		c.file.is(scan.Not(scan.WhyTooLarge))
	}
	return nil
}

func (f *file) is(v scan.Verdict) { f.verdict = &v }

// away drops the present file.
func (c *copying) away() error {
	if f := c.file; f != nil && c.box != nil && f.got > 0 && c.box.Next() != nil {
		c.lose()
	}
	c.file = nil
	return nil
}

func (c *copying) data(d scan.Data) error {
	f := c.file
	if f == nil || d.Number != f.Number || f.got+uint64(len(d.Bytes)) > f.Size || len(d.Bytes) > scan.MaxData {
		return errOrder
	}
	f.sum.Write(d.Bytes)
	if f.verdict == nil {
		if err := c.needsBox(); err != nil {
			return err
		}
		if _, err := c.box.Write(d.Bytes); err != nil { // it goes on without one: the app has to have a result for this content
			c.lose()
			f.is(scan.Not(scan.WhyError))
		}
	}
	f.got += uint64(len(d.Bytes))
	if c.taken += uint64(len(d.Bytes)); c.taken-c.said >= sayEvery {
		return c.say(scan.Takes, 0)
	}
	return nil
}

func (c *copying) say(what string, tries int) error {
	number := uint32(0)
	if c.file != nil {
		number = c.file.Number
	}
	c.said = c.taken
	return scan.Send(c.m.Send).Say(link.ScanState, scan.State{Number: number, What: what, Taken: c.taken, Tries: uint32(tries)})
}

// needsBox waits for one, and for the first proof.
func (c *copying) needsBox() error {
	if c.box != nil {
		return nil
	}
	select {
	case <-c.s.proven:
		select {
		case c.box = <-c.s.ready:
			return nil
		default:
		}
	default:
	}
	if err := c.say(scan.Waits, 0); err != nil {
		return err
	}
	select {
	case <-c.s.proven:
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
	select {
	case c.box = <-c.s.ready:
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
	return c.say(scan.Takes, 0)
}

// lose gives a box back that has ended, or that nobody trusts any more.
func (c *copying) lose() {
	if c.box != nil {
		c.box.Close()
		c.box.done()
		c.box = nil
	}
}

func (c *copying) sent(d scan.Sent) error {
	f := c.file
	if f == nil || d.Number != f.Number || f.got != f.Size {
		return errOrder
	}
	sum := f.sum.Sum(nil)
	if !bytes.Equal(sum, d.Sum[:]) || len(f.Sum) > 0 && !bytes.Equal(sum, f.Sum) {
		return errOrder
	}
	with := Signatures{}
	if f.verdict == nil {
		if err := c.say(scan.Checks, 0); err != nil {
			return err
		}
		// Whoever closes the link doesn't wait for the end of it.
		stop := context.AfterFunc(c.ctx, c.box.Close)
		v := look(c.box, f.Size, c.password)
		if with = c.box.Signatures; !stop() {
			return c.ctx.Err()
		}
		if f.is(v); v == scan.Not(scan.WhyError) || v == scan.Not(scan.WhyTime) { // perhaps it has ended. The next file gets a new one
			c.lose()
		} else if v == scan.Not(scan.WhyEset) {
			if c.s.again(); !c.box.Alive() { // with a new line to the helper of ESET. If that isn't there, a new box doesn't help
				c.lose()
			}
		}
	}
	v := c.s.counts(*f.verdict, with)
	if v.Result == scan.Threat {
		c.found(v.Word)
	}
	c.result([32]byte(sum), f.Size, v)
	return c.away()
}

// password asks the person. What else comes meanwhile waits, but never longer than secretIn: others need the box, too.
func (c *copying) password(left int) string {
	if c.say(scan.NeedsPassword, left) != nil {
		return ""
	}
	for end := time.After(secretIn); c.waits < mostLate; {
		select {
		case x, ok := <-c.in:
			if !ok {
				return ""
			}
			if x.t != link.ScanPassword {
				c.late, c.waits = append(c.late, x), c.waits+x.cost()
				continue
			}
			p, err := scan.Read[scan.Password](x.b)
			if err != nil || len(p.Password) > scan.MaxSecret {
				return ""
			}
			if p.Number == c.file.Number {
				return p.Password
			}
		case <-end:
			return ""
		case <-c.ctx.Done():
			return ""
		}
	}
	return ""
}

// result goes to the app in a moment, together with others.
func (c *copying) result(sum text.Hash, size uint64, v scan.Verdict) {
	c.mu.Lock()
	c.ready = append(c.ready, scan.Entry(sum, size, v))
	full := len(c.ready) == scan.MaxResults
	if c.timer == nil {
		c.timer = time.AfterFunc(together, c.flush)
	}
	c.mu.Unlock()
	if full {
		c.flush()
	}
}

func (c *copying) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timer = nil
	if len(c.ready) == 0 {
		return
	}
	_, made := c.s.State()
	signed, err := c.s.Sign(text.ScanResults{MainKey: c.s.MainKey, Scanner: c.s.Self, Copy: c.random, Time: uint64(time.Now().Unix()), Signatures: uint64(max(0, made.Unix())), Files: c.ready})
	c.ready = nil
	if err == nil {
		_ = c.m.Send(link.ScanResults, scan.Pack(signed)) // if the app has gone, Receive says so
	}
}

func (c *copying) leaves() {
	c.lose()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.ready = nil
}
