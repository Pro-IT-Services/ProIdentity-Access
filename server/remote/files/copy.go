package files

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/scan"
)

// Item is a file or folder within a copy.
type Item struct {
	Path   string
	Folder bool
	Size   uint64
	Time   uint64
}

// Source is what is copied: on this computer Chosen, on a Linux server over SFTP.
type Source interface {
	// List names everything, each folder before what is in it. Links, and what CheckName refuses, are
	// left out and counted. names are those that the person has chosen.
	List(ctx context.Context) (names []string, all []Item, left uint32, err error)
	Open(path string) (io.ReadCloser, error)
	Close() error
}

// Place is where files arrive: on this computer Arriving, on a Linux server over SFTP. Until Release
// nothing has its name.
type Place interface {
	// Room fails if so many bytes don't fit.
	Room(bytes uint64) error
	Folder(path string) error
	// File opens a new one, or the part of it that has come in an earlier try. Something else with
	// this name is an error.
	File(i Item) (Part, error)
	// Release gives the chosen files and folders their names. It never replaces anything that the
	// person hasn't named. how is only for a PC: Pasted or Ready.
	Release(names []string) (how string, err error)
	Discard()     // throws away what has come
	Close() error // keeps it for another try
}

// Part is a file that arrives. Read gives what is there already, and afterwards Write goes on behind it.
type Part interface {
	io.ReadWriteCloser
	Restart() error // empty again, from the beginning
}

// Progress is for the list of what is running.
type Progress struct {
	Path         string // the present one
	Files, Of    uint32
	Bytes, Total uint64
	Ready        bool // in a Remote Desktop: it has been offered, and nobody has pasted it yet
}

// copying is one copy, on either side.
type copying struct {
	send   Send
	number uint32
	ctx    context.Context
	stop   context.CancelCauseFunc
	in     chan message
	queued atomic.Int64 // bytes in it
	over   chan struct{}
	last   atomic.Bool      // an End was sent or has come
	note   func(Fact) error // only on the device
	tell   func(Progress)
	at     Progress
	window window // of the sender
	count  uint64 // what the receiver has taken
	said   uint64 // and has told the sender

	app    bool
	checks atomic.Pointer[Checks] // nil: nothing is checked
	scan   *scan.Carrier          // only in the app: it brings them to a scanner
}

type message struct {
	kind link.Type
	body []byte
}

func begin(ctx context.Context, send Send, number uint32) *copying {
	c := &copying{send: send, number: number, in: make(chan message, (maxWindow+2*MaxData)/least), over: make(chan struct{}), window: window{size: minWindow},
		note: func(Fact) error { return nil }, tell: func(Progress) {}}
	c.ctx, c.stop = context.WithCancelCause(ctx)
	return c
}

// take is called for each message of this copy, by the one who reads the connection. It never waits.
func (c *copying) take(m message) error {
	if m.kind == link.FilesChecked {
		r, err := read[Checked](m.body)
		x := c.checks.Load()
		if err != nil || x == nil {
			return errors.Join(errOrder, err)
		}
		return x.Take(r.Results)
	}
	if m.kind == link.FilesEnd {
		e, err := read[End](m.body)
		if err != nil {
			return err
		}
		if c.last.Store(true); e.Why != "" { // at once, whatever waits before it
			c.stop(&ended{heard(e.Why, e.Detail)})
			return nil
		}
	}
	if c.queued.Add(int64(cost(m.body))) <= maxWindow+2*MaxData {
		select {
		case c.in <- m:
			return nil
		default:
		}
	}
	return errors.New("files: the other side sends more than it may")
}

// finish tells the other side why nothing more comes, unless it has said so itself.
func (c *copying) finish(err error) error {
	if theirs, ok := errors.AsType[*ended](err); ok {
		err = theirs.Stop
	} else if err != nil {
		s, ok := errors.AsType[*Stop](err)
		if !ok {
			s = &Stop{WhyError, err.Error()}
		}
		c.last.Store(true)
		_ = c.send.say(link.FilesEnd, End{c.number, s.Why, s.Detail})
	}
	c.stop(err)
	close(c.over)
	return err
}

// ended is the other side's word.
type ended struct{ *Stop }

func (c *copying) next() (message, error) {
	select {
	case <-c.ctx.Done():
		return message{}, context.Cause(c.ctx)
	default:
	}
	select {
	case m := <-c.in:
		c.queued.Add(-int64(cost(m.body)))
		return m, nil
	case <-c.ctx.Done():
		return message{}, context.Cause(c.ctx)
	}
}

var errOrder = &Stop{WhyOther, "a message that doesn't belong here"}

// --- the sender ------------------------------------------------------------------------------

const (
	minWindow = 64 << 10
	maxWindow = 2 << 20
	least     = 1 << 10 // each message counts at least so much
	patience  = 50 * time.Millisecond
)

// window is how much may be on its way. It grows while answers come quickly. When they have to
// queue it shrinks, because keys and pictures would wait in the same queue.
type window struct {
	size, sent, got uint64
	best            time.Duration
	way             []struct {
		count uint64
		at    time.Time
	}
}

func cost(body []byte) uint64 { return max(uint64(len(body)), least) }

func (w *window) add(n uint64) {
	w.sent += n
	w.way = append(w.way, struct {
		count uint64
		at    time.Time
	}{w.sent, time.Now()})
}

func (w *window) arrived(count uint64) error {
	if count > w.sent || count < w.got {
		return errOrder
	}
	w.got = count
	for len(w.way) > 0 && w.way[0].count <= count {
		took := time.Since(w.way[0].at)
		if w.way = w.way[1:]; w.best == 0 || took < w.best {
			w.best = took
		}
		if took < w.best+patience {
			w.size = min(w.size+MaxData, maxWindow)
		} else {
			w.size = max(w.size-MaxData, minWindow)
		}
	}
	return nil
}

// answer takes the next message from the receiver. want is what else may come now.
func (c *copying) answer(want link.Type) (m message, err error) {
	for {
		if m, err = c.next(); err != nil || m.kind == want {
			return m, err
		}
		g, err := read[Got](m.body)
		if err == nil && m.kind != link.FilesGot {
			err = errOrder
		}
		if err == nil {
			err = c.window.arrived(g.Count)
		}
		if err != nil {
			return m, err
		}
	}
}

func (c *copying) say(t link.Type, v any) error {
	b := ssh.Marshal(v)
	for c.window.sent > c.window.got && c.window.sent+cost(b)-c.window.got > c.window.size {
		if m, err := c.next(); err != nil {
			return err
		} else if g, err := read[Got](m.body); err != nil || m.kind != link.FilesGot {
			return errOrder
		} else if err := c.window.arrived(g.Count); err != nil {
			return err
		}
	}
	c.window.add(cost(b))
	return c.send.bytes(t, b)
}

// give sends everything, and returns when it stands at its place there. how is from Release.
func (c *copying) give(from Source, all []Item) (how string, err error) {
	for _, i := range all {
		c.at.Path = i.Path
		c.tell(c.at)
		if err := c.say(link.FilesFile, File{c.number, i.Path, i.Folder, i.Size, i.Time}); err != nil {
			return "", err
		}
		if !i.Folder {
			if err := c.note(Fact{Do: From, Path: i.Path, Size: i.Size}); err != nil {
				return "", err
			}
			before := c.at.Bytes
			sum, err := c.giveFile(from, i)
			over := Fact{Do: From, Path: i.Path, Size: i.Size, Over: true, Came: c.at.Bytes - before, Sum: sum}
			if err != nil {
				over.Why = why(err)
			} else {
				c.checks.Load().Came(i.Path, i.Size, sum)
			}
			if err = errors.Join(err, c.note(over)); err != nil {
				return "", err
			}
			if err := c.say(link.FilesSent, Sent{c.number, sum}); err != nil {
				return "", err
			}
		}
		c.at.Files++
	}
	if err := c.say(link.FilesEnd, End{Number: c.number}); err != nil {
		return "", err
	}
	m, err := c.answer(link.FilesEnd)
	if err != nil {
		return "", err
	}
	e, err := read[End](m.body)
	return e.Detail, err
}

func (c *copying) giveFile(from Source, i Item) (sum [32]byte, err error) {
	f, err := from.Open(i.Path)
	if err != nil {
		return sum, About(i.Path, err)
	}
	defer func() { f.Close() }()
	h, at := sha256.New(), uint64(0)
	if i.Size >= largeFile {
		m, err := c.answer(link.FilesHave)
		if err != nil {
			return sum, err
		}
		have, err := read[Have](m.body)
		if err != nil || have.Bytes > i.Size {
			return sum, errOrder
		}
		if at = have.Bytes; at > 0 {
			if _, err := io.CopyN(h, whileRunning{c, f}, int64(at)); err != nil && err != io.EOF {
				return sum, err
			}
			if [32]byte(h.Sum(nil)) != have.Sum { // another file, or changed since. From the beginning
				h, at = sha256.New(), 0
				f.Close()
				if f, err = from.Open(i.Path); err != nil {
					return sum, err
				}
			}
		}
	}
	before := c.at.Bytes
	c.at.Bytes = before + at
	b := make([]byte, MaxData)
	for at < i.Size {
		n, err := io.ReadFull(f, b[:min(uint64(len(b)), i.Size-at)])
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = &Stop{WhyChanged, i.Path} // shorter than it was
		}
		if err != nil {
			return sum, About(i.Path, err)
		}
		h.Write(b[:n])
		if err := c.say(link.FilesData, Data{c.number, at, b[:n]}); err != nil {
			return sum, err
		}
		at += uint64(n)
		c.at.Bytes = before + at
		c.tell(c.at)
	}
	if n, _ := io.ReadFull(f, b[:1]); n > 0 {
		return sum, &Stop{WhyChanged, i.Path}
	}
	c.at.Bytes = before + i.Size
	return [32]byte(h.Sum(nil)), nil
}

// whileRunning ends the reading of a large part that is there already when the copy is cancelled.
type whileRunning struct {
	c *copying
	io.Reader
}

func (r whileRunning) Read(b []byte) (int, error) {
	if r.c.ctx.Err() != nil {
		return 0, context.Cause(r.c.ctx)
	}
	return r.Reader.Read(b)
}

// About names the file, where it helps the person.
func About(path string, err error) error {
	if s, ok := errors.AsType[*Stop](err); ok && s.Detail == "" && (s.Why == WhyDenied || s.Why == WhyInUse || s.Why == WhyNotFound) {
		return &Stop{s.Why, path}
	}
	return err
}

func why(err error) string {
	if s, ok := errors.AsType[*Stop](cmpEnded(err)); ok {
		return s.Why
	}
	return WhyError
}

// --- the receiver ----------------------------------------------------------------------------

// arriving is what the receiver checks. The other side may be hacked.
type arriving struct {
	names   []string // those that were chosen
	files   uint32   // announced
	bytes   uint64
	folders map[string]bool
	seen    map[string]bool // same of each path
}

// Limits are those of every copy that somebody announces, whichever way it goes.
func Limits(files uint32, bytes uint64) error {
	if files > MaxFiles || bytes > maxBytes {
		return &Stop{WhyTooMany, ""}
	}
	return nil
}

// checkOffer is for Put and Offer.
func checkOffer(packed []byte, files uint32, bytes uint64) (*arriving, error) {
	names, err := Unpack(packed)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 || uint32(len(names)) > files {
		return nil, errOrder
	}
	if err := Limits(files, bytes); err != nil {
		return nil, err
	}
	a := &arriving{names: names, files: files, bytes: bytes, folders: map[string]bool{}, seen: map[string]bool{}}
	for i, n := range names {
		if err := CheckName(n); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(names[:i], func(o string) bool { return same(o) == same(n) }) {
			return nil, &Stop{WhyName, n}
		}
	}
	return a, nil
}

// add checks the next file or folder against what was announced and what has come.
func (a *arriving) add(f File) error {
	if err := CheckInner(f.Path); err != nil {
		return err
	}
	folder, _ := path.Split(f.Path)
	folder = strings.TrimSuffix(folder, "/")
	if a.seen[same(f.Path)] {
		return &Stop{WhyName, f.Path} // a second one with this name
	}
	if folder == "" && !slices.Contains(a.names, f.Path) || folder != "" && !a.folders[folder] || a.files == 0 || f.Size > a.bytes || f.Folder && f.Size > 0 {
		return &Stop{WhyOther, f.Path}
	}
	a.seen[same(f.Path)], a.folders[f.Path] = true, f.Folder
	a.files--
	a.bytes -= f.Size
	return nil
}

func (a *arriving) complete() bool {
	return a.files == 0 && a.bytes == 0 && !slices.ContainsFunc(a.names, func(n string) bool { return !a.seen[same(n)] })
}

// got tells the sender now and then how much has come.
func (c *copying) got(m message) error {
	if c.count += cost(m.body); len(c.in) > 0 && c.count-c.said < minWindow/2 {
		return nil
	}
	c.said = c.count
	return c.send.say(link.FilesGot, Got{c.number, c.count})
}

// collect takes everything and gives it its place.
func (c *copying) collect(to Place, a *arriving) error {
	for {
		m, err := c.next()
		if err != nil {
			return err
		}
		if m.kind == link.FilesEnd {
			if !a.complete() {
				return &Stop{WhyOther, "something is missing"}
			}
			if err := c.checked(); err != nil {
				return err
			}
			how, err := to.Release(a.names)
			if err != nil {
				return err
			}
			c.last.Store(true)
			return c.send.say(link.FilesEnd, End{c.number, "", how})
		}
		f, err := read[File](m.body)
		if err != nil || m.kind != link.FilesFile {
			return errOrder
		}
		if err := a.add(f); err != nil {
			return err
		}
		c.at.Path = f.Path
		c.tell(c.at)
		if err := c.got(m); err != nil {
			return err
		}
		if f.Folder {
			err = to.Folder(f.Path)
		} else {
			fact := Fact{Do: To, Path: f.Path, Size: f.Size}
			if err = c.note(fact); err != nil {
				return err
			}
			before := c.at.Bytes
			if fact.Sum, err = c.collectFile(to, f); err != nil {
				fact.Why = why(err)
			} else {
				c.checks.Load().Came(f.Path, f.Size, fact.Sum)
			}
			fact.Over, fact.Came = true, c.at.Bytes-before
			err = errors.Join(err, c.note(fact))
		}
		if err != nil {
			return err
		}
		c.at.Files++
	}
}

// checked returns when a scanner has said that everything that has come may be used. Until then nothing has its name.
func (c *copying) checked() error {
	x := c.checks.Load()
	if x == nil {
		return nil
	}
	if c.scan != nil {
		if err := c.scan.Wait(); err != nil {
			return err
		}
	}
	if c.app { // the device notes what nobody has checked, too
		if err := errors.Join(x.Take(nil), c.send.say(link.FilesChecked, Checked{Number: c.number})); err != nil {
			return err
		}
	}
	return errors.Join(x.Wait(c.ctx), x.Note(c.note, c.ctx.Err() == nil))
}

func (c *copying) collectFile(to Place, f File) (sum [32]byte, err error) {
	i := Item{f.Path, false, f.Size, f.Time}
	p, err := to.File(i)
	if err != nil {
		return sum, err
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	h, at, begun := sha256.New(), uint64(0), false
	again := func() error { h, at = sha256.New(), 0; return p.Restart() }
	// From here on it doesn't begin anew any more, so a scanner can have it.
	begins := func() (err error) {
		if begun = true; c.scan != nil {
			var f *Following
			if f, err = Follow(c.scan, p, i, at); err == nil {
				p = f
			}
		}
		return err
	}
	if f.Size < largeFile {
		err = again()
	} else {
		var n int64
		if n, err = io.Copy(h, io.LimitReader(whileRunning{c, p}, int64(min(f.Size, 1<<62))+1)); err != nil {
			return sum, err
		}
		if at = uint64(n); at > f.Size {
			err = again()
		}
		err = errors.Join(err, c.send.say(link.FilesHave, Have{c.number, at, [32]byte(h.Sum(nil))}))
	}
	if err != nil {
		return sum, err
	}
	before := c.at.Bytes
	c.at.Bytes = before + at
	for {
		m, err := c.next()
		if err != nil {
			return sum, err
		}
		switch m.kind {
		case link.FilesData:
			d, err := read[Data](m.body)
			if err == nil && !begun {
				if d.At == 0 && at > 0 {
					err = again()
				}
				err = errors.Join(err, begins())
			}
			if err != nil {
				return sum, err
			}
			if d.At != at || len(d.Bytes) == 0 || len(d.Bytes) > MaxData || uint64(len(d.Bytes)) > f.Size-at {
				return sum, &Stop{WhyOther, f.Path}
			}
			if _, err := p.Write(d.Bytes); err != nil {
				return sum, err
			}
			h.Write(d.Bytes)
			at += uint64(len(d.Bytes))
			c.at.Bytes = before + at
			c.tell(c.at)
		case link.FilesSent:
			s, err := read[Sent](m.body)
			if err == nil && !begun {
				err = begins()
			}
			if sum = [32]byte(h.Sum(nil)); err != nil || at != f.Size || s.Sum != sum {
				return sum, &Stop{WhyOther, f.Path}
			}
			c.at.Bytes = before + at
			return sum, c.got(m)
		default:
			return sum, errOrder
		}
		if err := c.got(m); err != nil {
			return sum, err
		}
	}
}
