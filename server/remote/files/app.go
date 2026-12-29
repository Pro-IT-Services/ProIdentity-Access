package files

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/link"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

// App is the app's side for one session. Whoever reads the connection gives Handle every message
// for which link.Type.Files is true. The rest may be called from anywhere.
type App struct {
	// Check says what counts for files that come here. nil: nothing is checked.
	Check *Check

	send  Send
	ended context.Context
	end   context.CancelCauseFunc
	turn  chan struct{} // held by the one copy that runs

	mu     sync.Mutex
	number uint32
	runs   *copying
	asks   map[uint32]chan message
}

func NewApp(send Send) *App {
	a := &App{send: send, turn: make(chan struct{}, 1), asks: map[uint32]chan message{}}
	a.ended, a.end = context.WithCancelCause(context.Background())
	return a
}

// Close is called when the session is over. What has come of a copy stays for the next try.
func (a *App) Close() { a.end(&Stop{WhyBroken, "the connection has ended"}) }

// Handle never waits. An error ends the session.
func (a *App) Handle(t link.Type, body []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, m := number(body), message{t, body}
	switch t {
	case link.FilesFolder, link.FilesChanged:
		if ask := a.asks[n]; ask != nil {
			select {
			case ask <- m:
			default:
				return errors.New("files: the device answers more than it was asked")
			}
		}
		return nil // nobody waits for it any more
	case link.FilesOffer, link.FilesGo, link.FilesFile, link.FilesHave, link.FilesData, link.FilesSent, link.FilesGot, link.FilesEnd:
		if a.runs != nil && a.runs.number == n {
			return a.runs.take(m)
		}
		if n > 0 && n <= a.number {
			return nil // of one that is over
		}
	}
	return errors.New("files: the device sends what nobody has asked for")
}

func (a *App) ask(ctx context.Context, kind link.Type, body func(id uint32) any, each func(message) (more bool, err error)) error {
	answers := make(chan message, 2*MaxShown*300/maxPart)
	a.mu.Lock()
	a.number++
	id := a.number
	a.asks[id] = answers
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.asks, id)
		a.mu.Unlock()
	}()
	if err := a.send.say(kind, body(id)); err != nil {
		return err
	}
	for {
		select {
		case m := <-answers:
			if more, err := each(m); err != nil || !more {
				return err
			}
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-a.ended.Done():
			return context.Cause(a.ended)
		}
	}
}

// Look gives the folder as the server writes its path, and what is in it: at most MaxShown entries.
func (a *App) Look(ctx context.Context, there string) (full string, all []Entry, err error) {
	err = a.ask(ctx, link.FilesLook, func(id uint32) any { return Look{id, there} }, func(m message) (bool, error) {
		f, err := read[Folder](m.body)
		if err == nil && f.Why != "" {
			err = heard(f.Why, there)
		}
		if err == nil {
			err = CheckThere(f.Path)
		}
		if err != nil || m.kind != link.FilesFolder {
			return false, cmp.Or(err, error(errOrder))
		}
		full = f.Path
		for b := f.Entries; len(b) > 0; {
			var e struct {
				Name       string
				Kind       uint32
				Size, Time uint64
				Mode       uint32
				Rest       []byte `ssh:"rest"`
			}
			// No system has longer names. A hacked device could fill the memory with them.
			if err := ssh.Unmarshal(b, &e); err != nil || len(all) == MaxShown || len(e.Name) > maxInner {
				return false, errOrder
			}
			all, b = append(all, Entry{e.Name, e.Kind, e.Size, e.Time, e.Mode}), e.Rest
		}
		return f.More, nil
	})
	return full, all, err
}

// Change makes a folder, renames or deletes. The person has said yes to deleting.
func (a *App) Change(ctx context.Context, c Change) error {
	return a.ask(ctx, link.FilesChange, func(id uint32) any { c.ID = id; return c }, func(m message) (bool, error) {
		r, err := read[Changed](m.body)
		if err == nil && (m.kind != link.FilesChanged || r.Why != "") {
			err = heard(cmp.Or(r.Why, WhyOther), c.Path)
		}
		return false, err
	})
}

// Copy is one line in the list of what is running. To cancel it, end ctx. With the same Key it goes
// on where it broke off, also over another App.
type Copy struct {
	Key  text.ID
	Tell func(Progress)
	// Offered is only for a Remote Desktop (rdphelper.Clipboard). Its first word counts: true, Windows has just taken
	// the offer, and now Ctrl+V has to be pressed there. false: another copy runs, so nothing is pressed.
	Offered func(now bool)
	// Scan gives a new one, for files that have to be checked: a copy that was refused once begins again with another one. nil: nobody can have them
	// checked here, and the other side decides what that means.
	Scan func() *scan.Carrier
}

func (a *App) begin(ctx context.Context, k Copy) (c *copying, done func(), err error) {
	select {
	case a.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, &Stop{WhyCancelled, ""}
	case <-a.ended.Done():
		return nil, nil, context.Cause(a.ended)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.number++
	c = begin(a.ended, a.send, a.number)
	c.app = true
	if c.tell = k.Tell; c.tell == nil {
		c.tell = func(Progress) {}
	}
	stop := context.AfterFunc(ctx, func() { c.stop(&Stop{WhyCancelled, ""}) })
	a.runs = c
	return c, func() {
		stop()
		a.mu.Lock()
		a.runs = nil
		a.mu.Unlock()
		<-a.turn
	}, nil
}

// Put copies to the device. p says where; the rest of it Put fills in. how is Pasted or Ready with a
// PC.
func (a *App) Put(ctx context.Context, k Copy, p Put, from Source) (how string, err error) {
	names, all, _, err := from.List(ctx)
	if err != nil {
		return "", err
	}
	c, done, err := a.begin(ctx, k)
	if err != nil {
		return "", err
	}
	defer done()
	p.Number, p.Key, p.Names, p.Files, p.Bytes = c.number, k.Key, Pack(names), uint32(len(all)), sum(all)
	c.at.Of, c.at.Total = p.Files, p.Bytes
	err = a.send.say(link.FilesPut, p)
	if err == nil {
		var m message
		var g Go
		if m, err = c.answer(link.FilesGo); err == nil {
			if g, err = read[Go](m.body); err == nil {
				over := a.scans(c, k, g.Copy, from, all)
				how, err = c.give(from, all)
				c.stop(err)
				over() // it reads the files here, too
			}
		}
	}
	return how, c.finish(err)
}

// scans has the files of a Put checked, beside the copying. The device waits for the results, and with an empty one it hears that no more come. The
// result is called when the copy is over.
func (a *App) scans(c *copying, k Copy, random []byte, from Source, all []Item) (over func()) {
	x := a.Check.For(random)
	if len(random) == 0 || x == nil {
		return func() {}
	}
	pass := func(b []byte) error { return c.send.say(link.FilesChecked, Checked{c.number, b}) }
	if k.Scan == nil {
		_ = pass(nil)
		return func() {}
	}
	s := k.Scan()
	Carry(c.ctx, s, x, pass, func(err error) { c.stop(err) })
	All(s, from, all)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Wait(); err != nil {
			c.stop(err)
		} else if c.ctx.Err() == nil {
			_ = pass(nil)
		}
	}()
	return func() { <-done }
}

func sum(all []Item) (n uint64) {
	for _, i := range all {
		n += i.Size
	}
	return n
}

// Get copies from the device: these paths of a Linux server, or without any what lies in the
// clipboard of a PC. ask sees what would come before anything does, and gives the place for it.
// It is the moment to ask the person about something large.
func (a *App) Get(ctx context.Context, k Copy, paths []string, ask func(Offer, []string) (Place, error)) error {
	chosen := Pack(paths)
	if len(paths) > MaxNames || len(chosen) > maxChosen {
		return &Stop{WhyTooMany, ""}
	}
	c, done, err := a.begin(ctx, k)
	if err != nil {
		return err
	}
	defer done()
	if err := a.send.say(link.FilesGet, Get{c.number, k.Key, chosen}); err != nil {
		return c.finish(err)
	}
	return c.finish(func() error {
		late := time.AfterFunc(offerTime, func() {
			if len(paths) == 0 {
				c.stop(&Stop{WhyLate, ""})
			}
		})
		m, err := c.answer(link.FilesOffer)
		late.Stop()
		if err != nil {
			return err
		}
		o, err := read[Offer](m.body)
		if err != nil {
			return err
		}
		come, err := checkOffer(o.Names, o.Files, o.Bytes)
		if err != nil {
			return err
		}
		// Exactly what the person has chosen, and nothing else under its name.
		if want := bases(paths); len(paths) > 0 && !slices.Equal(want, come.names) {
			return &Stop{WhyOther, "the device offers other files than those that were chosen"}
		}
		to, err := ask(o, come.names)
		if err != nil {
			return err
		}
		c.at.Of, c.at.Total = o.Files, o.Bytes
		x := a.Check.Begin()
		if c.checks.Store(x); x != nil && k.Scan != nil {
			c.scan = k.Scan()
			Carry(c.ctx, c.scan, x, func(b []byte) error { return c.send.say(link.FilesChecked, Checked{c.number, b}) }, func(err error) { c.stop(err) })
		}
		return c.into(to, come, func() error { return a.send.say(link.FilesGo, Go{Number: c.number, Copy: x.random()}) })
	}())
}

// offerTime is how long a PC may take to say what was copied there. Nobody sees that it is still awaited, and
// later the person has perhaps copied something else.
const offerTime = 10 * time.Second

func bases(paths []string) (names []string) {
	for _, p := range paths {
		names = append(names, path.Base(p))
	}
	return names
}

// into collects a copy at its place. ready is asked last, before anything comes.
func (c *copying) into(to Place, a *arriving, ready func() error) error {
	err := to.Room(a.bytes)
	if err == nil {
		err = ready()
	}
	if err == nil {
		err = c.collect(to, a)
	}
	stays := goesOn(cmpEnded(err))
	if e, theirs := errors.AsType[*ended](err); theirs && e.Why == WhyExists {
		stays = false // only the one who receives can say that
	}
	if err != nil {
		_ = c.checks.Load().Note(c.note, false)
		if c.stop(err); c.scan != nil {
			_ = c.scan.Wait() // it has files open here
		}
		if !stays {
			to.Discard()
		}
	}
	return errors.Join(err, to.Close())
}

func cmpEnded(err error) error {
	if e, ok := errors.AsType[*ended](err); ok {
		return e.Stop
	}
	return err
}
