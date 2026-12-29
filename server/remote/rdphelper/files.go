package rdphelper

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/scan"
)

// Clipboard is that of one desktop, for whoever works there: texts, and files where they are allowed. Put and Get are
// for files what they are in files.App, but the files go through Remote Desktop's own clipboard
// (docs/internal/first-terminal.md, stage 8). Whoever hears the helper gives Handle every event that isn't about
// picture or end.
type Clipboard struct {
	*Helper
	To, From bool // as in Login
	// Begin and Note tell the device in between what is copied, which can't see it itself. Nil: our agent stands in
	// the middle and sees it.
	Begin func(to bool, files uint32, bytes uint64, random []byte) error
	Note  func(files.Fact) error
	// Check says what counts for files. nil: nothing is checked. Then Results passes on what a scanner has said (reach.Session.Checked). If our agent
	// stands in the middle, Value is its random value for the next copy to Windows, and Says gives it ours for one from there. Refused says that a copy ends
	// because of a threat (reach.Session.Refused).
	Check   *files.Check
	Results func(to bool, results []byte) error
	Refused func(to bool, name string) error
	Value   func() []byte
	Says    func(random []byte) error

	turn     chan struct{} // held by the one copy that runs
	offering sync.Mutex    // held while one offer waits until Windows has taken it
	offered  chan struct{}
	no       chan uint32 // Windows' questions that nobody answers any more
	ended    context.Context
	end      context.CancelCauseFunc

	mu     sync.Mutex
	runs   *copying
	theirs bool // Windows has said last that there are files
	number uint32
}

type copying struct {
	to, taken bool // to Windows, and it has read the list
	listed    bool // from there, and its list has come
	ctx       context.Context
	stop      context.CancelCauseFunc
	events    chan Event
}

var (
	// ErrNotTaken: Windows hasn't taken what was offered.
	ErrNotTaken = &files.Stop{Why: files.WhyNotTaken}
	// ErrComing: files are just being copied from there. If something else came into Windows' clipboard now, they
	// would be lost.
	ErrComing = errors.New("rdphelper: files are still coming from there")

	// ErrReplaced: nobody has pasted these files, and now something else lies in the clipboard there.
	ErrReplaced = &files.Stop{Why: files.WhyCancelled, Detail: "something else lies in the clipboard there"}
)

const (
	takeTime  = 3 * time.Second
	listTime  = 10 * time.Second
	readyTime = 2 * time.Second
	soon      = 200 * time.Millisecond
	// Windows says when it needs nothing more. An old one that never does has had everything after this time.
	quietTime = 5 * time.Second

	// MaxPiece is the most of a file that one answer has.
	MaxPiece = 1 << 20
	minPiece = 64 << 10
	pieceFor = 100 * time.Millisecond // a piece should take about so long
)

func NewClipboard(h *Helper, to, from bool) *Clipboard {
	c := &Clipboard{Helper: h, To: to, From: from, turn: make(chan struct{}, 1), offered: make(chan struct{}, 1), no: make(chan uint32, 64)}
	c.ended, c.end = context.WithCancelCause(context.Background())
	go func() {
		for {
			select {
			case n := <-c.no:
				_ = c.refuse(n)
			case <-c.ended.Done():
				return
			}
		}
	}()
	return c
}

// Close is called when the desktop is over.
func (c *Clipboard) Close() { c.end(&files.Stop{Why: files.WhyCut}) }

var errFlood = errors.New("rdphelper: the helper says more than it was asked")

// Handle never waits. An error: the helper says too much.
func (c *Clipboard) Handle(e Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.runs
	switch e.Is {
	case Offered:
		select {
		case c.offered <- struct{}{}:
		default:
		}
		return nil
	case News, Files: // what we have offered lies there no more
		if c.theirs = e.Is == Files; r != nil && r.to && !r.taken {
			r.stop(ErrReplaced)
		} else if r != nil && !r.to && !r.listed { // perhaps it is already the list of something else
			r.stop(&files.Stop{Why: files.WhyLate})
		}
		return nil
	case Taken:
		if r == nil || !r.to || r.taken {
			return nil // it was cancelled in this moment
		}
		r.taken = true
	case Want, Large:
		if r == nil || !r.taken {
			select {
			case c.no <- e.Number:
				return nil
			default:
				return errFlood
			}
		}
	case Over:
		if r == nil || !r.taken {
			return nil
		}
	case List, Many, Bytes, Refuse:
		if r == nil || r.to {
			return nil // of one that is over
		}
		r.listed = true
	default:
		return nil
	}
	select {
	case r.events <- e:
		return nil
	default:
		return errFlood
	}
}

func (c *Clipboard) refuse(number uint32) error { return c.say("refuse %d", number) }

// offer waits until Windows has taken what do has offered.
func (c *Clipboard) offer(ctx context.Context, do func() error) error {
	select {
	case <-c.offered: // a late one, for something earlier
	default:
	}
	if err := do(); err != nil {
		return err
	}
	select {
	case <-c.offered:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(takeTime):
		return ErrNotTaken
	}
}

// Text offers a text, as Paste does, and waits until Windows has taken it. Only then Ctrl+V is pressed there.
func (c *Clipboard) Text(s string) error {
	c.offering.Lock()
	defer c.offering.Unlock()
	if c.giveWay(); c.coming() {
		return ErrComing
	}
	return c.offer(c.ended, func() error { return c.Paste(s) })
}

func (c *Clipboard) coming() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runs != nil && !c.runs.to
}

// giveWay ends an offer that nobody has pasted yet.
func (c *Clipboard) giveWay() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.runs; r != nil && r.to && !r.taken {
		r.stop(ErrReplaced)
	}
}

func (c *Clipboard) begin(ctx context.Context, k *files.Copy, to bool) (r *copying, done func(), err error) {
	if k.Tell == nil {
		k.Tell = func(files.Progress) {}
	}
	if k.Offered == nil {
		k.Offered = func(bool) {}
	}
	c.giveWay()
	late := time.After(soon)
	for got := false; !got; {
		select {
		case c.turn <- struct{}{}:
			got = true
		case <-late:
			k.Offered(false)
		case <-ctx.Done():
			return nil, nil, &files.Stop{Why: files.WhyCancelled}
		case <-c.ended.Done():
			return nil, nil, context.Cause(c.ended)
		}
	}
	r = &copying{to: to, events: make(chan Event, 64)}
	r.ctx, r.stop = context.WithCancelCause(c.ended)
	stop := context.AfterFunc(ctx, func() { r.stop(&files.Stop{Why: files.WhyCancelled}) })
	c.mu.Lock()
	c.runs = r
	c.mu.Unlock()
	return r, func() {
		stop()
		c.mu.Lock()
		c.runs = nil
		c.mu.Unlock()
		<-c.turn
	}, nil
}

// next waits for the helper. limit 0: as long as it takes.
func (r *copying) next(limit time.Duration, late error) (Event, error) {
	var over <-chan time.Time
	if limit > 0 {
		over = time.After(limit)
	}
	select {
	case <-r.ctx.Done():
		return Event{}, context.Cause(r.ctx)
	default:
	}
	select {
	case e := <-r.events:
		return e, nil
	case <-over:
		return Event{}, late
	case <-r.ctx.Done():
		return Event{}, context.Cause(r.ctx)
	}
}

func (c *Clipboard) pass(l *files.Listed, do string, x *files.Checks) (*files.Passage, error) {
	if c.Begin != nil {
		var random []byte
		if x != nil {
			random = x.Random[:]
		}
		if err := c.Begin(do == files.To, l.Files, l.Bytes, random); err != nil {
			return nil, err
		}
	}
	return l.Pass(do, func(f files.Fact) error {
		if c.Note == nil || f.Do == files.Checking { // the device itself notes what a scanner has signed
			return nil
		}
		return c.Note(f)
	}, x)
}

// before has files for Windows checked before anything is offered there: nothing waits there for a word of ours. The results are for whoever stands in
// between. nil: nothing has to be checked.
func (c *Clipboard) before(r *copying, k files.Copy, from files.Source, all []files.Item) (x *files.Checks, results [][]byte, err error) {
	if c.Value == nil {
		x = c.Check.Begin()
	} else if v := c.Value(); len(v) > 0 {
		x = c.Check.For(v)
	}
	if x == nil {
		return nil, nil, nil
	}
	var never []string
	if k.Scan == nil {
		for _, i := range all {
			if i.Size > 0 {
				never = append(never, i.Path)
			}
		}
	} else {
		s := k.Scan()
		files.Carry(r.ctx, s, x, func(b []byte) error { results = append(results, b); return nil }, r.stop)
		files.All(s, from, all)
		if err := s.Wait(); err != nil {
			return x, results, err
		}
		never = s.Never()
	}
	if r.ctx.Err() != nil {
		return x, results, context.Cause(r.ctx)
	}
	for _, n := range never {
		if err := x.May(n, scan.Not(scan.WhyNoScanner)); err != nil {
			return nil, nil, err
		}
	}
	return x, results, x.Take(nil)
}

// threat has the device write down which threat was found, although it hears of no copy otherwise.
func (c *Clipboard) threat(to bool, err error) {
	if s, ok := errors.AsType[*files.Stop](err); ok && s.Why == files.WhyThreat && c.Refused != nil {
		_ = c.Refused(to, s.Detail) // if it can't, the session ends anyway
	}
}

func (c *Clipboard) passes(to bool, results [][]byte) error {
	for _, b := range results {
		if err := c.Results(to, b); err != nil {
			return err
		}
	}
	return nil
}

// why is the word of an error for the recording.
func why(err error) string {
	if s, ok := errors.AsType[*files.Stop](err); ok {
		return s.Why
	}
	return files.WhyError
}

var errPasted = errors.New("rdphelper: Windows needs nothing more")

// Put offers files to Windows and gives it what it reads of them. It returns when Windows has all of it, or needs no
// more. how is files.Pasted, or files.Some.
func (c *Clipboard) Put(ctx context.Context, k files.Copy, _ files.Put, from files.Source) (how string, err error) {
	if !c.To {
		return "", &files.Stop{Why: files.WhyDenied}
	}
	_, all, _, err := from.List(ctx)
	if err != nil {
		return "", err
	}
	list, err := files.List(all)
	if err != nil {
		return "", err
	}
	l, err := files.ReadList(list)
	if err != nil {
		return "", err
	}
	r, done, err := c.begin(ctx, &k, true)
	if err != nil {
		return "", err
	}
	defer done()
	x, results, err := c.before(r, k, from, all)
	if err != nil {
		if len(results) > 0 && c.Begin != nil {
			_ = c.Begin(true, l.Files, l.Bytes, x.Random[:])
		}
		_ = c.passes(true, results)
		c.threat(true, err)
		return "", err
	}
	if c.Value != nil { // our agent wants them before the files, and the one in between after its line about the copy
		if err := c.passes(true, results); err != nil {
			return "", err
		}
		results = nil
	}
	c.offering.Lock()
	err = c.offer(r.ctx, func() error { return c.say("offer %s", code(list)) })
	c.offering.Unlock()
	if err == nil {
		k.Offered(true)
		how, err = c.give(r, l, from, k, x, results)
	}
	c.mu.Lock()
	taken := r.taken
	c.mu.Unlock()
	if err != nil && !taken && !errors.Is(err, ErrReplaced) {
		_ = c.say("nothing")
	}
	return how, err
}

// give answers Windows until it needs nothing more.
func (c *Clipboard) give(r *copying, l *files.Listed, from files.Source, k files.Copy, x *files.Checks, results [][]byte) (how string, err error) {
	at := files.Progress{Of: l.Files, Total: l.Bytes}
	for wait, late := readyTime, errNotRead; ; wait = 0 {
		e, err := r.next(wait, late)
		if errors.Is(err, errNotRead) {
			at.Ready = true
			k.Tell(at)
			continue
		} else if err != nil {
			return "", err
		}
		if e.Is == Taken { // the first one, see Handle
			break
		}
	}
	p, err := c.pass(l, files.To, x)
	if err == nil && x != nil && c.Value == nil {
		err = c.passes(true, append(results, nil))
	}
	if err != nil {
		return "", err
	}
	open := map[uint32]io.ReadCloser{}
	defer func() {
		for _, f := range open {
			_ = f.Close()
		}
	}()
	k.Tell(p.At)
	for err == nil {
		var e Event
		quiet := time.Duration(0)
		if p.Whole() {
			quiet = quietTime
		}
		if e, err = r.next(quiet, errPasted); err != nil {
			break
		}
		switch e.Is {
		case Large:
			if i, no := p.File(e.File); no != nil {
				err = c.refuse(e.Number)
			} else {
				err = c.say("bytes %d %s", e.Number, code(binary.LittleEndian.AppendUint64(nil, i.Size)))
			}
		case Want:
			err = c.piece(p, open, from, e)
			k.Tell(p.At)
		case Over:
			err = errPasted
		}
	}
	if !errors.Is(err, errPasted) {
		p.End(why(err))
		return "", err
	}
	if p.End(files.WhyCancelled) || p.At.Files == 0 { // Explorer has asked the person, or says there what is wrong
		return "", &files.Stop{Why: files.WhyCancelled}
	}
	if !p.Whole() {
		return files.Some, nil
	}
	return files.Pasted, nil
}

var errNotRead = errors.New("rdphelper: nobody has pasted it yet")

func (c *Clipboard) piece(p *files.Passage, open map[uint32]io.ReadCloser, from files.Source, e Event) error {
	i, left, err := p.Next(e.File, e.At)
	if err != nil { // nobody gets a file a second time
		return c.refuse(e.Number)
	}
	f := open[e.File]
	if f == nil && left > 0 {
		if f, err = from.Open(i.Path); err != nil {
			return errors.Join(files.About(i.Path, err), c.refuse(e.Number))
		}
		open[e.File] = f
	}
	var b []byte
	if left > 0 {
		if b, err = files.Piece(f, i, left, min(e.Size, MaxPiece)); err == nil {
			err = p.Passed(e.File, e.At, b)
		}
		if err != nil {
			return errors.Join(err, c.refuse(e.Number))
		}
		if uint64(len(b)) == left {
			delete(open, e.File)
			_ = f.Close()
		}
	}
	return c.say("bytes %d %s", e.Number, code(b))
}

// Get fetches the files that lie in Windows' clipboard. ask is as in files.App.
func (c *Clipboard) Get(ctx context.Context, k files.Copy, _ []string, ask func(files.Offer, []string) (files.Place, error)) error {
	if !c.From {
		return &files.Stop{Why: files.WhyDenied}
	}
	r, done, err := c.begin(ctx, &k, false)
	if err != nil {
		return err
	}
	defer done()
	x := c.Check.Begin()
	if x != nil && c.Says != nil {
		if err := c.Says(x.Random[:]); err != nil {
			return err
		}
	}
	if err := c.say("list"); err != nil {
		return err
	}
	defer c.say("enough")
	e, err := r.next(listTime, &files.Stop{Why: files.WhyLate})
	switch {
	case err != nil:
		return err
	case e.Is == Many:
		return &files.Stop{Why: files.WhyTooMany}
	case e.Is != List || len(e.Data) == 0:
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.theirs { // another program has one of them open, or this person may not read it
			return &files.Stop{Why: files.WhyRefused}
		}
		return &files.Stop{Why: files.WhyNothing}
	}
	l, err := files.ReadList(e.Data)
	if err != nil {
		return err
	}
	to, err := ask(files.Offer{Names: files.Pack(l.Names), Files: l.Files, Bytes: l.Bytes, Left: l.Left}, l.Names)
	if err != nil {
		return err
	}
	if err = to.Room(l.Bytes); err == nil {
		err = c.fetch(r, l, to, k, x)
	}
	if err != nil {
		to.Discard()
		c.threat(false, err)
	}
	return errors.Join(err, to.Close())
}

func (c *Clipboard) fetch(r *copying, l *files.Listed, to files.Place, k files.Copy, x *files.Checks) (err error) {
	p, err := c.pass(l, files.From, x)
	if err != nil {
		return err
	}
	var s *scan.Carrier
	if x != nil && k.Scan != nil {
		s = k.Scan()
		files.Carry(r.ctx, s, x, func(b []byte) error { return c.Results(false, b) }, r.stop)
		defer func() {
			if err != nil {
				r.stop(err)
				_ = s.Wait() // it has files open here
			}
		}()
	}
	size := uint32(minPiece)
	for n, i := range l.Items {
		switch {
		case i.Path == "": // left out
		case i.Folder:
			err = to.Folder(i.Path)
		default:
			var f files.Part
			if f, err = to.File(i); err == nil {
				if err = f.Restart(); err == nil && s != nil {
					var g *files.Following
					if g, err = files.Follow(s, f, i, 0); err == nil {
						f = g
					}
				}
				if err == nil {
					err = c.file(r, p, uint32(n), i, f, &size, k)
				}
				err = errors.Join(err, f.Close())
			}
		}
		if err != nil {
			p.End(why(err))
			return err
		}
	}
	if x != nil {
		if s != nil {
			if err := s.Wait(); err != nil {
				return err
			}
		}
		if err := errors.Join(x.Take(nil), c.Results(false, nil), x.Wait(r.ctx)); err != nil {
			return err
		}
	}
	_, err = to.Release(l.Names)
	return err
}

func (c *Clipboard) file(r *copying, p *files.Passage, n uint32, i files.Item, f files.Part, size *uint32, k files.Copy) error {
	for at := uint64(0); at < i.Size; {
		c.number++
		begun := time.Now()
		if err := c.say("want %d %d %d %d", c.number, n, at, uint32(min(uint64(*size), i.Size-at))); err != nil {
			return err
		}
		e, err := r.next(0, nil)
		switch {
		case err != nil:
			return err
		case e.Number != c.number || e.Is != Bytes && e.Is != Refuse:
			return &files.Stop{Why: files.WhyOther, Detail: i.Path}
		case e.Is == Refuse:
			return &files.Stop{Why: files.WhyRefused, Detail: i.Path}
		case len(e.Data) == 0:
			return &files.Stop{Why: files.WhyChanged, Detail: i.Path}
		}
		if err = p.Passed(n, at, e.Data); err == nil {
			_, err = f.Write(e.Data)
		}
		if err != nil {
			return err
		}
		at += uint64(len(e.Data))
		k.Tell(p.At)
		if took := time.Since(begun); took < pieceFor {
			*size = min(*size*2, MaxPiece)
		} else if took > 3*pieceFor {
			*size = max(*size/2, minPiece)
		}
	}
	return nil
}
