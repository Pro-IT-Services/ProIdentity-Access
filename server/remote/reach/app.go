package reach

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// Options of one session.
type Options struct {
	Kind   string         // text.SessionWeb, SessionDesktop or SessionVNC, as in the ticket
	Device text.KeyAgent  // the keys of the device in between, from the list
	Target *access.Target // from List.Target. Nil: the Remote Desktop of Device itself
	// Watched gets the names of all who watch, whenever that changes. The window always shows them.
	Watched func(names []string)
	// Whole: the next picture has to be a whole one. Without a Target nobody asks for that.
	Whole func()
	// Files hears what the folders of a desktop answer (files.App.Handle). Only without a Target. nil: nobody may copy files there.
	Files func(t link.Type, body []byte) error
}

// Session is the app's side. One goroutine calls Run, any may call the rest.
type Session struct {
	Options
	c    *link.Conn
	m    *link.Messages
	s    *streams
	runs atomic.Bool
	over chan struct{} // Run has ended

	ready chan Ready // from the device itself, once
	told  bool
	name  string
	value atomic.Pointer[[]byte] // the newest one of the device
}

// Open is for a link from way.Way.ToAgent with a ticket of one of the three kinds.
func Open(c *link.Conn, o Options) (*Session, error) {
	fits := o.Target == nil && o.Kind == text.SessionDesktop || o.Target != nil && carried(o.Kind) && o.Target.Has(o.Kind)
	if c.Peer.Role != link.Agent || c.Keys != o.Device.Keys || !fits || o.Watched == nil || o.Whole == nil {
		c.Close()
		return nil, errors.New("reach: this isn't the device in between, or nothing that was found there")
	}
	m, _, err := c.Channel()
	if err != nil {
		c.Close()
		return nil, err
	}
	m.Limit(sendTime)
	return &Session{Options: o, c: c, m: m, s: newStreams(func(t link.Type, v any) error { return terminal.Send(m, t, v) }), over: make(chan struct{}), ready: make(chan Ready, 1)}, nil
}

// Run stays until the session is over. The error is a *terminal.Ended if the device in between has said
// why, otherwise the connection broke.
func (s *Session) Run() error {
	s.runs.Store(true)
	defer close(s.over)
	defer s.c.Close()
	defer s.s.close()
	for {
		t, b, err := s.m.Receive()
		if err != nil {
			return err
		}
		switch t {
		case link.ReachConnected:
			err = s.s.connected(b)
		case link.DesktopReady:
			var r Ready
			if r, err = terminal.Read[Ready](b); err == nil && (s.Target != nil || s.told || len(r.Certificate) != len(text.Hash{}) || len(r.Name) > 15) {
				err = errKind
			}
			if err == nil {
				s.told = true
				s.ready <- r
			}
		case link.DesktopCopy:
			var v Value
			if v, err = terminal.Read[Value](b); err == nil && (s.Target != nil || len(v.Copy) != len(text.Random{})) {
				err = errKind
			}
			s.value.Store(&v.Copy)
		case link.ReachWhole:
			s.Whole()
		case link.Watched:
			s.Watched(strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' }))
		case link.End:
			e, err := terminal.Read[terminal.Ended](b)
			if err != nil {
				return err
			}
			return &e
		default:
			if t.Files() && s.Files != nil && s.Target == nil {
				err = s.Files(t, b)
			} else {
				err = s.s.handle(t, b)
			}
		}
		if err != nil {
			return err
		}
	}
}

// Dial and DialTLS are for an http.Transport and for everything else that the window's browser wants,
// always through Page. address is host and port as the page names them. The browser itself connects to
// nothing.
func (s *Session) Dial(ctx context.Context, _, address string) (net.Conn, error) {
	return s.dial(ctx, false, address)
}

// DialTLS is the same for an encrypted page. ErrChanged: the window says so, and offers nothing to go on.
func (s *Session) DialTLS(ctx context.Context, _, address string) (net.Conn, error) {
	return s.dial(ctx, true, address)
}

// Desktop is the one connection of a session with RDP or VNC, for the RDP helper or the window with VNC. It
// comes after Certificate, and after the person has typed user and password.
func (s *Session) Desktop(ctx context.Context) (net.Conn, error) {
	var port uint32
	if s.Kind == text.SessionWeb {
		return nil, errKind
	} else if s.Target != nil {
		port = uint32(s.Target.Ports(s.Kind)[0])
	}
	return s.s.dial(ctx, port)
}

// Certificate is the only one that may answer (SHA-256): for a Target the one from the list, otherwise the one
// that the device names for its own Remote Desktop. Call it once, while Run runs. VNC has none (nil), and the
// app says so before a password is typed.
func (s *Session) Certificate(ctx context.Context) (*text.Hash, error) {
	if s.Target != nil {
		if s.Kind != text.SessionDesktop {
			return nil, nil
		}
		return &s.Target.Found.RDP.Certificate, nil
	}
	select {
	case r := <-s.ready:
		s.name = r.Name
		return new(text.Hash(r.Certificate)), nil
	case <-s.over:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Name is Ready.Name, for whoever has called Certificate.
func (s *Session) Name() string { return s.name }

func (s *Session) dial(ctx context.Context, encrypted bool, address string) (net.Conn, error) {
	if s.Kind != text.SessionWeb {
		return nil, errKind
	}
	w, err := Page(*s.Target, encrypted, address)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", err, address)
	}
	c, err := s.s.dial(ctx, uint32(w.Port))
	if err != nil || !encrypted {
		return c, err
	}
	x := tls.Client(c, TLS(w)) // without a name, as when it was found: with one it could show another certificate
	if err := x.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return x, nil
}

// Picture is what the window shows, as tiles.Encoder packs it. Monitor is always 0.
func (s *Session) Picture(p screen.Picture) error {
	if err := p.Check(); err != nil {
		return err
	}
	return terminal.Send(s.m, link.ScreenPicture, p)
}

// Same says that the window still shows the last picture, also when it is hidden. If neither comes for
// quiet, the device in between ends the session, because then nothing is recorded.
func (s *Session) Same() error { return s.m.Send(link.ReachSame, nil) }

// Opened is called for each page that opens in the window. What was typed is left out here.
func (s *Session) Opened(u *url.URL) error { return s.m.Send(link.ReachOpened, []byte(opened(u))) }

// Saved is called for each file of a page that the person saves: when it begins, and when it has ended.
func (s *Session) Saved(f Saved) error { return terminal.Send(s.m, link.ReachSaved, f) }

// Copying and File are for rdphelper.Clipboard, if there is a Target, and for the files of a page that are checked: the device in between can't see what goes over.
// It asks our server for its line and writes the recording, and if it can't, it ends the session.
func (s *Session) Copying(to bool, n uint32, bytes uint64, random []byte) error {
	return terminal.Send(s.m, link.ReachCopying, Copying{to, n, bytes, random})
}

// Checked passes on what a scanner has said about files of the clipboard, and nothing for the end of it.
func (s *Session) Checked(to bool, results []byte) error {
	t := link.ReachChecked
	if s.Target == nil {
		t = link.DesktopChecked
	}
	return terminal.Send(s.m, t, Checked{To: to, Results: results})
}

// Refused says after the results that the copy ends because of a threat in this file.
func (s *Session) Refused(to bool, name string) error {
	t := link.ReachChecked
	if s.Target == nil {
		t = link.DesktopChecked
	}
	return terminal.Send(s.m, t, Checked{To: to, Threat: name})
}

// Value is the one of our program there for the next copy to it. nil: it checks nothing. Says gives it ours, for the next copy from there. Both
// only without a Target.
func (s *Session) Value() []byte {
	if v := s.value.Load(); v != nil {
		return *v
	}
	return nil
}

func (s *Session) Says(random []byte) error {
	return terminal.Send(s.m, link.DesktopCopy, Value{random})
}

// Send is for files.NewApp: the folders of the desktop.
func (s *Session) Send(t link.Type, body []byte) error { return s.m.Send(t, body) }

func (s *Session) File(f files.Fact) error { return s.m.Send(link.ReachFile, f.Bytes()) }

// Close lets the device in between end the session. If the app closed the connection at once, the last notes
// and pictures could be lost on their way to the recording.
func (s *Session) Close() error { return s.End(terminal.WhyClosed) }

// End is Close with a reason that only the app knows, for example a login that was refused (refusals).
func (s *Session) End(why string) error {
	_ = s.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if terminal.Send(s.m, link.End, terminal.Ended{Why: why}) == nil && s.runs.Load() {
		select {
		case <-s.over:
		case <-time.After(2 * time.Second):
		}
	}
	return s.c.Close()
}
