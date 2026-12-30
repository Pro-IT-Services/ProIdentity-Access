package reach

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/clock"
	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// Device is what the device in between needs for one session.
type Device struct {
	Kind   string         // text.SessionWeb, SessionDesktop or SessionVNC, from the ticket
	Target *access.Target // from access.Opened
	// Connect goes to the address in the signed list and to nothing else (through.Dialer.To). Which port it
	// is was checked before.
	Connect func(ctx context.Context, port uint32) (net.Conn, error)
	Shows   Shows             // with the recording. Without it no session begins
	Note    func(line string) // into the recording
	// Files is for a Remote Desktop that may copy files. With a Target only its Abilities, Begin, Note and Check count here. Without one its There
	// shows the folders of the desktop, if there is any. A web page has it, too, for the check of what somebody saves from it or gives to it. That needs no
	// right, and Begin is nil.
	Files *files.Device
	// Own is the Remote Desktop of this device itself, instead of Target and Connect.
	Own Own
}

// Own is a *rdp.Middle: it stands between the app and Windows' own RDP server, and records.
type Own interface {
	Certificate() text.Hash
	Named() string // Ready.Name
	// Serve carries the one connection until its end. The error is a *terminal.Ended.
	Serve(ctx context.Context, app net.Conn) error
	Whole() // the next picture has to be a whole one
	// What a scanner has to do with files in the clipboard: see rdp.Middle.
	Says(value func(random []byte) error)
	Value(random []byte)
	Checked(to bool, results []byte) error
	Refused(to bool, name string) error
}

// Shows is a desk.Cast.
type Shows interface {
	Begin(tell func(names []string) error, whole func())
	// Seen: somebody can see something from now on, or does something. The pictures before that are of an empty window
	// (recording.Writer.Blank).
	Seen()
	Add(v any) bool // a screen.State or a screen.Picture. False: it isn't recorded any more
	End(terminal.Ended)
}

const endTime = 5 * time.Second

// Login tells a login that was refused from everything else, by the bytes between app and target: the device in between can't
// read most of them, and the app doesn't rely on its page. With one byte more, or another kind of login, somebody may have
// seen or done something, and in doubt somebody has. The app uses it for VNC in the same way.
type Login struct {
	Kind       string // of the session
	sent, came atomic.Int64
}

// refused is how much a refused login may have. The app of VNC sends its version, the kind of login and the answer to the
// question, exactly so much. Measured with a real Windows 11, Remote Desktop sends 2.4 KB and gets 1.7 KB, more with long names
// and certificates, and 4.2 KB are sent before the desktop is there. A page has nothing: whoever reaches one sees it.
var refused = map[string]struct{ sent, came int64 }{text.SessionVNC: {12 + 1 + 16, 200}, text.SessionDesktop: {3 << 10, 7 << 10}}

const vncPassword = 2 // the kind of login that begins with a question of 16 bytes

// Sent and Came take what passes in each direction, and say whether it was more than that.
func (l *Login) Sent(b []byte) bool {
	n := l.sent.Add(int64(len(b)))
	if kind := 12 - (n - int64(len(b))); l.Kind == text.SessionVNC && kind >= 0 && kind < int64(len(b)) && b[kind] != vncPassword {
		return true
	}
	return n > refused[l.Kind].sent
}

func (l *Login) Came(n int) bool { return l.came.Add(int64(n)) > refused[l.Kind].came }

// Tests are faster.
var (
	sendTime = 10 * time.Second // for one message
	// quiet is how long the app may say nothing about what its window shows.
	quiet = 15 * time.Second
	// signIn is how long the person may take for user and password.
	signIn = 3 * time.Minute
)

// Serve runs one session over a link from way.Way.ToApp until it has ended. ctx and the result are as
// with shell.Serve.
func Serve(ctx context.Context, c *link.Conn, d Device) error {
	defer c.Close()
	own := d.Own != nil && d.Target == nil && d.Kind == text.SessionDesktop
	if d.Shows == nil || d.Note == nil || !own && (d.Own != nil || d.Connect == nil || d.Target == nil || !carried(d.Kind) || !d.Target.Has(d.Kind)) {
		return errors.New("reach: a session needs a recording, and something that was found there")
	}
	m, _, err := c.Channel()
	if err != nil {
		return err
	}
	m.Limit(sendTime)
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	x := &device{Device: d, login: Login{Kind: d.Kind}, end: stop, served: make(chan struct{}), streams: newStreams(func(t link.Type, v any) error { return terminal.Send(m, t, v) })}
	begun := clock.Now()
	x.shown.Store(int64(begun))
	whole := make(chan struct{}, 1)
	d.Shows.Begin(func(names []string) error { return m.Send(link.Watched, []byte(strings.Join(names, "\n"))) }, func() {
		select {
		case whole <- struct{}{}:
		default:
		}
	})
	if own {
		sum := d.Own.Certificate()
		if err := terminal.Send(m, link.DesktopReady, Ready{sum[:], d.Own.Named()}); err != nil {
			stop(err)
		}
		d.Own.Says(func(random []byte) error { return terminal.Send(m, link.DesktopCopy, Value{random}) })
		if d.Files != nil && d.Files.There != nil {
			d.Files.Start(ctx, m.Send)
			defer d.Files.Close()
		}
	}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for {
			t, b, err := m.Receive()
			if err != nil {
				stop(&terminal.Ended{Why: terminal.WhyClosed, Detail: "the connection to the app has ended"})
				return
			}
			if ctx.Err() == nil { // afterwards nothing counts any more, but the last message must arrive
				if err := x.handle(ctx, t, b); err != nil {
					stop(err)
				}
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-whole:
			if own {
				d.Own.Whole()
			} else {
				_ = m.Send(link.ReachWhole, nil)
			}
		case <-tick.C:
			if !own && clock.Now()-time.Duration(x.shown.Load()) > quiet {
				stop(&terminal.Ended{Why: WhyLost})
			}
			if d.Kind != text.SessionWeb && !x.connected.Load() && clock.Now()-begun > signIn {
				stop(&terminal.Ended{Why: terminal.WhyTime, Detail: "nobody has signed in"})
			}
		}
	}
	x.streams.close()
	x.copied()
	if own && x.connected.Load() { // its last lines about files belong into the recording
		select {
		case <-x.served:
		case <-time.After(endTime):
		}
	}
	end := ended(ctx)
	d.Shows.End(*end)
	if end.Why == terminal.WhyClosed {
		return nil
	}
	if terminal.Send(m, link.End, *end) == nil {
		select {
		case <-gone: // the app has read it and closes the connection
		case <-time.After(endTime):
		}
	}
	return end
}

// ended is why ctx has ended, in the words between app and device.
func ended(ctx context.Context) *terminal.Ended {
	err := context.Cause(ctx)
	if e, ok := errors.AsType[*terminal.Ended](err); ok {
		return e
	}
	why := WhyForbidden // from handle
	if errors.Is(err, context.DeadlineExceeded) {
		why = terminal.WhyTime
	} else if errors.Is(err, context.Canceled) {
		why = terminal.WhyWithdrawn
	}
	return &terminal.Ended{Why: why, Detail: err.Error()}
}

// carried are the kinds of this package. Every other one is refused.
func carried(kind string) bool {
	return kind == text.SessionWeb || kind == text.SessionDesktop || kind == text.SessionVNC
}

var (
	errNoPicture = errors.New("reach: the app hasn't sent a whole picture of its window yet")
	errKind      = errors.New("reach: this message doesn't belong to this kind of session")
)

type device struct {
	Device
	end       context.CancelCauseFunc
	connected atomic.Bool   // the one connection of a desktop has begun
	served    chan struct{} // and with Own it has ended
	streams   *streams
	shown     atomic.Int64 // when the app has last said what its window shows
	size      [2]uint32    // of the window
	whole     bool         // a whole picture has come. Before that nothing goes to the target
	login     Login
	seen      atomic.Bool
	half      bool // of the last picture parts are missing

	copying sync.Mutex
	checks  *files.Checks // of the copy that the app has announced last
	bytes   uint64        // of its files that may still come
	left    uint32
	begun   map[string]bool
}

func (x *device) handle(ctx context.Context, t link.Type, body []byte) error {
	own, page := x.Own != nil, x.Kind == text.SessionWeb
	switch {
	case own && (t == link.ScreenPicture || t == link.ReachSame), !page && (t == link.ReachOpened || t == link.ReachSaved),
		(t == link.ReachCopying || t == link.ReachFile || t == link.ReachChecked) && (own || x.Files == nil),
		(t == link.DesktopCopy || t == link.DesktopChecked) && (!own || x.Files == nil):
		return errKind
	}
	if t.Files() && own && x.Files != nil && x.Files.There != nil && x.connected.Load() {
		x.Shows.Seen() // names, too
		return x.Files.Handle(t, body)
	}
	switch t {
	case link.ReachConnect:
		if !own && !x.whole {
			return errNoPicture
		}
		if !page && x.connected.Swap(true) {
			return errors.New("reach: a desktop has only one connection")
		}
		return x.streams.accept(body, x.allowed, func(port uint32) (net.Conn, error) {
			if !own {
				c, err := x.Connect(ctx, port)
				if err != nil {
					return nil, err
				}
				return &counted{c, x}, nil
			}
			app, here := net.Pipe()
			go func() { x.end(x.Own.Serve(ctx, here)); close(x.served) }()
			return app, nil
		})
	case link.ScreenPicture:
		p, err := screen.ReadPicture(body)
		if err != nil {
			return err
		}
		size := [2]uint32{p.Width, p.Height}
		if p.Monitor != 0 || !p.First && size != x.size {
			return errors.New("reach: this picture doesn't continue the last one")
		}
		if size != x.size {
			x.size = size
			x.Shows.Add(screen.State{Now: screen.Open, Monitors: []screen.Monitor{{Width: p.Width, Height: p.Height, Primary: true}}})
		}
		if x.login.came.Load() > 0 { // before that it shows only an empty window
			x.sees()
		}
		if !x.Shows.Add(p) {
			return &terminal.Ended{Why: terminal.WhyNoRecording}
		}
		if x.half = !p.Last; p.Last {
			x.whole = true // the first one has to begin with First, because it has a new size
			x.shown.Store(int64(clock.Now()))
		}
		return nil
	case link.ReachSame:
		if len(body) > 0 {
			return errors.New("reach: a message that should be empty")
		}
		if !x.whole || x.half {
			return errNoPicture
		}
		x.shown.Store(int64(clock.Now()))
		return nil
	case link.ReachOpened:
		if err := checkOpened(*x.Target, string(body)); err != nil {
			return err
		}
		x.Note("opened " + string(body))
		return nil
	case link.ReachSaved:
		f, err := terminal.Read[Saved](body)
		if err == nil && f.How != Saving && f.How != IsSaved && f.How != Unsaved {
			err = errors.New("reach: a file that is neither saved nor not")
		} else if err == nil && files.CheckName(f.Name) != nil { // a line break in it would look like a note of its own
			err = errors.New("reach: a file with a name that nobody can read safely")
		}
		if err != nil {
			return err
		}
		x.Note(fmt.Sprintf("%s %d %s", f.How, f.Size, f.Name))
		return nil
	case link.ReachCopying:
		c, err := terminal.Read[Copying](body)
		if err != nil || !x.mayCopy(c.To) || files.Limits(c.Files, c.Bytes) != nil {
			return errors.Join(errKind, err)
		}
		x.copied()
		if x.Files.Begin != nil {
			if err := x.Files.Begin(ctx, c.To, c.Files, c.Bytes); err != nil {
				return &terminal.Ended{Why: terminal.WhyNoRecording, Detail: err.Error()}
			}
		}
		x.copying.Lock()
		defer x.copying.Unlock()
		x.checks, x.left, x.bytes, x.begun = x.Files.Check.For(c.Copy), c.Files, c.Bytes, map[string]bool{}
		return nil
	case link.ReachChecked:
		c, err := terminal.Read[Checked](body)
		x.copying.Lock()
		defer x.copying.Unlock()
		if err != nil || !x.mayCopy(c.To) || x.checks == nil {
			return errors.Join(errKind, err)
		}
		if c.Threat != "" {
			return x.checks.Stopped(x.Files.Note, &files.Stop{Why: files.WhyThreat, Detail: c.Threat})
		}
		return errors.Join(x.checks.Take(c.Results), x.checks.Note(x.Files.Note, false))
	case link.DesktopCopy:
		v, err := terminal.Read[Value](body)
		if err != nil || !x.mayCopy(false) || len(v.Copy) != len(text.Random{}) {
			return errors.Join(errKind, err)
		}
		x.Own.Value(v.Copy)
		return nil
	case link.DesktopChecked:
		c, err := terminal.Read[Checked](body)
		if err != nil || !x.mayCopy(c.To) {
			return errors.Join(errKind, err)
		}
		if c.Threat != "" {
			return x.Own.Refused(c.To, c.Threat)
		}
		return x.Own.Checked(c.To, c.Results)
	case link.ReachFile:
		f, err := files.ReadFact(body)
		if err != nil || f.Do != files.To && f.Do != files.From || !x.mayCopy(f.Do == files.To) || files.CheckInner(f.Path) != nil || f.Name != "" {
			return errors.Join(errKind, err)
		}
		x.copying.Lock()
		defer x.copying.Unlock()
		// Never more than was announced, as everywhere, and an end only of what has begun.
		switch begins := !f.Over || f.Size == 0; {
		case begins && (x.left == 0 || f.Size > x.bytes), !begins && !x.begun[f.Path]:
			return errKind
		case begins:
			x.left, x.bytes, x.begun[f.Path] = x.left-1, x.bytes-f.Size, true
		}
		if f.Over {
			delete(x.begun, f.Path)
		}
		err = x.Files.Note(f.Heard())
		if f.Over && f.Why == "" {
			x.checks.Came(f.Path, f.Size, f.Sum)
			err = errors.Join(err, x.checks.Note(x.Files.Note, false))
		}
		if err != nil {
			return &terminal.Ended{Why: terminal.WhyNoRecording, Detail: err.Error()}
		}
		return nil
	case link.End:
		e, err := terminal.Read[terminal.Ended](body)
		if err == nil && !own && !x.seen.Load() && slices.Contains(refusals, e.Why) {
			return &terminal.Ended{Why: ByApp + e.Why, Detail: "the app says so"}
		}
		return &terminal.Ended{Why: terminal.WhyClosed, Detail: "the person has closed the window"}
	}
	return x.streams.handle(t, body)
}

// refusals are why it came to nothing, as only the app knows it: what the target says is encrypted.
var refusals = []string{terminal.WhyLogin, WhyNoNLA, WhyChanged, WhyAccount, WhyPassword, WhyRestricted, WhyNoRight, WhyNotOpened}

func (x *device) sees() {
	if !x.seen.Swap(true) {
		x.Shows.Seen()
	}
}

// counted is the connection to a target.
type counted struct {
	net.Conn
	x *device
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.x.login.Came(n) {
		c.x.sees()
	}
	return n, err
}

func (c *counted) Write(b []byte) (int, error) {
	if c.x.login.Sent(b) {
		c.x.sees()
	}
	return c.Conn.Write(b)
}

// copied: the last copy that was announced is over. What no scanner has said anything about nobody has checked.
func (x *device) copied() {
	x.copying.Lock()
	defer x.copying.Unlock()
	if x.checks != nil {
		_ = x.checks.Note(x.Files.Note, true)
	}
	x.checks = nil
}

func (x *device) mayCopy(to bool) bool {
	if x.Kind == text.SessionWeb {
		return true
	}
	need := text.AbilityCopyFrom
	if to {
		need = text.AbilityCopyTo
	}
	return slices.Contains(x.Files.Abilities, need)
}

func (x *device) allowed(port uint32) bool {
	if x.Own != nil {
		return port == 0
	}
	return slices.Contains(x.Target.Ports(x.Kind), uint64(port))
}
