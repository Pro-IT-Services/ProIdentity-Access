package files

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/text"
)

// There is what the device does with the rights of the person who is signed in, and never with more:
// on Linux over SFTP through the person's own login, on Windows a helper that runs as this person.
type There interface {
	// Look gives the folder as the device writes its path.
	Look(ctx context.Context, path string) (full string, all []Entry, err error)
	Change(ctx context.Context, c Change) error
	// Source is for Get. Without paths: the files in the clipboard of a PC.
	Source(ctx context.Context, paths []string) (Source, error)
	// Place is for Put, and names the files and folders that will come. If one of the names is taken
	// and doesn't stand in p.Replace, it fails with WhyExists. Its Release also pastes on Windows. shut: nobody can open
	// a file before Release, because a scanner has to look at it first.
	Place(ctx context.Context, p Put, names []string, shut bool) (Place, error)
}

// Device is the device's side for one session.
type Device struct {
	Abilities []string // from the ticket, which the person has approved
	There     There
	// Begin asks Control to write its line (papers.Copying), before anything is copied. An error: it isn't.
	Begin func(ctx context.Context, to bool, files uint32, bytes uint64) error
	// Note writes a Fact into the recording and the device's own log, and into the bar. If it can't,
	// it gives an error, and nothing goes on.
	Note func(Fact) error
	// Check says what counts for files that nobody has checked yet. nil: nothing is checked.
	Check *Check
	Bin   bool // Delete moves into the recycle bin, and there is DeleteForGood, too

	send Send
	ctx  context.Context
	end  context.CancelCauseFunc
	asks chan func()
	idle chan struct{} // closed when no look and no change comes any more

	mu     sync.Mutex
	number uint32
	runs   *copying
	open   int // copies that haven't ended completely: those before the present one clean up
}

// Start is called once. The Device ends with ctx, and Pause ends what runs. Whatever has ended ctx, the
// copy can go on in the next session.
func (d *Device) Start(ctx context.Context, send Send) {
	d.send, d.asks, d.idle = send, make(chan func(), 16), make(chan struct{})
	d.ctx, d.end = context.WithCancelCause(context.WithoutCancel(ctx))
	context.AfterFunc(ctx, func() { d.end(errOver) })
	go func() {
		defer close(d.idle)
		for {
			select {
			case f := <-d.asks:
				f()
			case <-d.ctx.Done():
				return
			}
		}
	}()
}

var errOver = &Stop{WhyBroken, "the session has ended"}

// Close is called when the session is over, and before its recording ends. It returns when the last
// line about a file is noted, or after a while if a disk hangs.
func (d *Device) Close() {
	d.end(errOver)
	late := time.After(5 * time.Second)
	d.mu.Lock()
	c := d.runs
	d.mu.Unlock()
	if c != nil {
		select {
		case <-c.over:
		case <-late:
			return
		}
	}
	select {
	case <-d.idle:
	case <-late:
	}
}

// Pause ends the copy that runs. What has come of it stays, and the app begins it again.
func (d *Device) Pause() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.runs != nil {
		d.runs.stop(&Stop{WhyPaused, ""})
	}
}

var errNoRight = errors.New("files: nobody has approved this")

func (d *Device) may(abilities ...string) error {
	if !slices.ContainsFunc(abilities, func(a string) bool { return slices.Contains(d.Abilities, a) }) {
		return errNoRight
	}
	return nil
}

// Handle gets every message for which link.Type.Files is true, and never waits. An error ends the
// session: an honest app never asks for what wasn't approved.
func (d *Device) Handle(t link.Type, body []byte) error {
	switch t {
	case link.FilesLook:
		l, err := read[Look](body)
		if err == nil && l.Path != "" {
			err = CheckThere(l.Path)
		}
		if err = cmp.Or(d.may(text.AbilityCopyTo, text.AbilityCopyFrom), err); err != nil {
			return err
		}
		return d.queue(func() { d.look(l) })
	case link.FilesChange:
		c, err := read[Change](body)
		if err == nil {
			err = CheckThere(c.Path)
		}
		goes := c.Do == Delete || c.Do == DeleteForGood && d.Bin
		if err == nil && !goes {
			err = CheckName(c.Name)
		}
		if err == nil && (c.Do != NewFolder && c.Do != Rename && !goes || c.Do != NewFolder && c.Path == "/" || goes && c.Name != "") {
			err = errors.New("files: this changes nothing")
		}
		if err = cmp.Or(d.may(text.AbilityCopyTo), err); err != nil {
			return err
		}
		return d.queue(func() { d.change(c) })
	case link.FilesPut:
		p, err := read[Put](body)
		if err == nil && p.Where != "" {
			err = CheckThere(p.Where)
		}
		if err = cmp.Or(d.may(text.AbilityCopyTo), err); err != nil {
			return err
		}
		return d.run(p.Number, func(c *copying) error { return d.put(c, p) })
	case link.FilesGet:
		g, err := read[Get](body)
		paths, e := Unpack(g.Paths)
		if err = cmp.Or(d.may(text.AbilityCopyFrom), err, e); err != nil {
			return err
		}
		for _, p := range paths {
			if err := CheckThere(p); err != nil {
				return err
			}
		}
		return d.run(g.Number, func(c *copying) error { return d.get(c, paths) })
	case link.FilesGo, link.FilesFile, link.FilesHave, link.FilesData, link.FilesSent, link.FilesGot, link.FilesChecked, link.FilesEnd:
		d.mu.Lock()
		defer d.mu.Unlock()
		if n := number(body); d.runs != nil && d.runs.number == n {
			return d.runs.take(message{t, body})
		} else if n > 0 && n <= d.number {
			return nil // of one that is over
		}
	}
	return errors.New("files: a message that doesn't belong here")
}

func (d *Device) queue(f func()) error {
	select {
	case d.asks <- f:
		return nil
	default:
		return errors.New("files: the app asks too much")
	}
}

func (d *Device) look(l Look) {
	full, all, err := d.There.Look(d.ctx, l.Path)
	if err != nil {
		_ = d.send.say(link.FilesFolder, Folder{ID: l.ID, Path: "/", Why: why(err)})
		return
	}
	all = all[:min(len(all), MaxShown)]
	for {
		f := Folder{ID: l.ID, Path: full}
		for len(all) > 0 && len(f.Entries) < maxPart {
			f.Entries, all = append(f.Entries, ssh.Marshal(all[0])...), all[1:]
		}
		f.More = len(all) > 0
		if d.send.say(link.FilesFolder, f) != nil || !f.More {
			return
		}
	}
}

func (d *Device) change(c Change) {
	fact := Fact{Do: map[uint32]string{NewFolder: "folder", Rename: "rename", Delete: "delete", DeleteForGood: "delete"}[c.Do], Path: c.Path, Name: c.Name}
	if d.Bin && c.Do == Delete {
		fact.Do = "bin"
	}
	err := d.Note(fact)
	if err == nil {
		err = d.There.Change(d.ctx, c)
		if fact.Over = true; err != nil {
			fact.Why = why(err)
		}
		err = errors.Join(err, d.Note(fact))
	}
	out := Changed{ID: c.ID}
	if err != nil {
		out.Why = why(err)
	}
	_ = d.send.say(link.FilesChanged, out)
}

// run begins a copy. One that was given up a moment ago ends first.
func (d *Device) run(number uint32, f func(*copying) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	before := d.runs
	if number <= d.number || before != nil && (!before.last.Load() && before.ctx.Err() == nil || d.open > 4) {
		return errors.New("files: only one copy at a time")
	}
	c := begin(d.ctx, d.send, number)
	c.note = d.Note
	d.number, d.runs, d.open = number, c, d.open+1
	go func() {
		if before != nil {
			<-before.over
		}
		_ = c.finish(f(c))
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.open--; d.runs == c {
			d.runs = nil
		}
	}()
	return nil
}

func (d *Device) put(c *copying, p Put) error {
	come, err := checkOffer(p.Names, p.Files, p.Bytes)
	if err != nil {
		return err
	}
	checks := d.Check.Begin()
	to, err := d.There.Place(c.ctx, p, come.names, checks != nil)
	if err != nil {
		return err
	}
	c.note = d.noteIn(func(string) string { return p.Where })
	err = c.into(to, come, func() error {
		if err := d.Begin(c.ctx, true, p.Files, p.Bytes); err != nil {
			return err
		}
		c.checks.Store(checks)
		return d.send.say(link.FilesGo, Go{Number: c.number, Copy: checks.random()})
	})
	if err != nil {
		err = errors.Join(err, checks.Stopped(c.note, err))
	}
	return err
}

// noteIn writes whole paths, where there are any. in is the folder of a chosen file or folder.
func (d *Device) noteIn(in func(name string) string) func(Fact) error {
	return func(f Fact) error {
		name, _, _ := strings.Cut(f.Path, "/")
		f.Path = path.Join(in(name), f.Path)
		return d.Note(f)
	}
}

func (d *Device) get(c *copying, paths []string) error {
	c.note = d.noteIn(func(name string) string {
		for _, p := range paths {
			if path.Base(p) == name {
				return path.Dir(p)
			}
		}
		return ""
	})
	from, err := d.There.Source(c.ctx, paths)
	if err != nil {
		return err
	}
	defer from.Close()
	names, all, left, err := from.List(c.ctx)
	if err != nil {
		return err
	}
	if err := d.send.say(link.FilesOffer, Offer{c.number, Pack(names), uint32(len(all)), sum(all), left}); err != nil {
		return err
	}
	m, err := c.answer(link.FilesGo)
	if err != nil {
		return err
	}
	g, err := read[Go](m.body)
	if err != nil {
		return err
	}
	checks := d.Check.For(g.Copy)
	c.checks.Store(checks)
	if err := d.Begin(c.ctx, false, uint32(len(all)), sum(all)); err != nil {
		return err
	}
	if _, err = c.give(from, all); err != nil {
		return errors.Join(err, checks.Stopped(c.note, err))
	}
	return checks.Note(c.note, true)
}
