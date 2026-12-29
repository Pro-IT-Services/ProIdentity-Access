package terminal

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/terminal/kexdata"
	"proidentity/remote/text"
)

// Options of one session. The login is either Key or Password.
type Options struct {
	Device text.KeyAgent // the device's keys, as this app has remembered them
	User   string
	Key    ssh.Signer
	// Password is asked only after the app has found out that this really is the SSH server
	// of the device. It is the moment to show the field for it.
	Password func() ([]byte, error)
	// Other is what the signed list says about a device without a program of ours. The session is with
	// that one then, and Device only reaches it.
	Other      *text.FoundSSH
	Term       string // empty: xterm-256color
	Cols, Rows int
	// Watched gets the names of all who watch, whenever that changes. The page always shows
	// them. Receive calls it. An empty list: nobody.
	Watched func(names []string)
}

// Session is a terminal in the app. One goroutine calls Receive, any may call the rest.
type Session struct {
	c       *link.Conn
	m       *link.Messages
	watched func([]string)
	files   *files.App // nil: the ticket has no ability for it, and nothing about files may come
}

// Files is for a session whose ticket has an ability for copying. Call it once, before Receive, and
// Close it when Receive has ended.
func (s *Session) Files() *files.App {
	s.files = files.NewApp(s.m.Send)
	return s.files
}

// Connect logs in over a link from way.Way.ToAgent and returns when the shell runs. If the
// agent has ended the session, the error is an *Ended. Close c to give up earlier.
func Connect(c *link.Conn, o Options) (_ *Session, err error) {
	defer func() {
		if err != nil {
			c.Close()
		}
	}()
	// Once more, because the password depends on it: a hacked server could have led us
	// elsewhere.
	if c.Peer.Role != link.Agent || c.Keys != o.Device.Keys {
		return nil, errors.New("terminal: this isn't the device")
	}
	if o.User == "" || len(o.User) > MaxUser || (o.Key == nil) == (o.Password == nil) || o.Watched == nil {
		return nil, errors.New("terminal: user name, login or Watched missing")
	}
	device, err := text.Sum(o.Device)
	if err != nil {
		return nil, err
	}
	m, _, err := c.Channel()
	if err != nil {
		return nil, err
	}
	s := &Session{c: c, m: m, watched: o.Watched}
	start := Start{User: o.User, Cookie: make([]byte, kexdata.CookieLength), Term: o.Term}
	rand.Read(start.Cookie)
	start.Cols, start.Rows = size(o.Cols), size(o.Rows)
	if start.Term == "" {
		start.Term = "xterm-256color"
	}
	if o.Key != nil {
		start.PublicKey = o.Key.PublicKey().Marshal()
	}
	if err := Send(m, link.Start, start); err != nil {
		return nil, err
	}
	type message struct {
		t   link.Type
		b   []byte
		err error
	}
	next := make(chan message, 1)
	receive := func() { t, b, err := s.receive(); next <- message{t, b, err} }
	go receive()
	for asked := false; ; asked = true {
		got := <-next
		t, b, err := got.t, got.b, got.err
		switch {
		case err != nil:
			return nil, err
		case t == link.LoginWanted && !asked: // one login for each connection, also after a refusal
			l, err := Read[LoginWanted](b)
			if err != nil {
				return nil, err
			}
			// Somebody may need minutes for the password. If the connection ends meanwhile, he hears it at once.
			go receive()
			answered := make(chan error, 1)
			var answer []byte
			go func() {
				var err error
				answer, err = o.login(&l, start.Cookie, o.Device.MainKey, device)
				answered <- err
			}()
			select {
			case err := <-answered:
				if err != nil {
					return nil, fmt.Errorf("terminal: no login: %w", err)
				}
			case m := <-next:
				if m.err == nil {
					m.err = fmt.Errorf("terminal: unexpected message %04x", uint16(m.t))
				}
				return nil, m.err
			}
			if err := m.Send(link.Login, answer); err != nil {
				return nil, err
			}
		case t == link.Ready && asked:
			return s, nil
		default:
			return nil, fmt.Errorf("terminal: unexpected message %04x", uint16(t))
		}
	}
}

// receive turns the last message into an error.
func (s *Session) receive() (link.Type, []byte, error) { return receive(s.m) }

func receive(m *link.Messages) (link.Type, []byte, error) {
	t, b, err := m.Receive()
	if err != nil || t != link.End {
		return t, b, err
	}
	e, err := Read[Ended](b)
	if err != nil {
		return t, nil, err
	}
	return t, nil, &e
}

// Receive waits for the next output. The error at the end is an *Ended if the agent has said
// why, otherwise the connection broke.
func (s *Session) Receive() ([]byte, error) {
	t, b, err := s.receive()
	for err == nil && (t == link.Watched || t.Files() && s.files != nil) {
		if t == link.Watched {
			s.watched(strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' }))
		} else if err = s.files.Handle(t, b); err != nil {
			break
		}
		t, b, err = s.receive()
	}
	if err == nil && t != link.Output {
		err = fmt.Errorf("terminal: unexpected message %04x", uint16(t))
	}
	if err != nil {
		s.c.Close()
		return nil, err
	}
	return b, nil
}

func (s *Session) Input(keys []byte) error {
	for len(keys) > 0 {
		n := min(len(keys), MaxInput)
		if err := s.m.Send(link.Input, keys[:n]); err != nil {
			return err
		}
		keys = keys[n:]
	}
	return nil
}

func (s *Session) Resize(cols, rows int) error {
	return Send(s.m, link.Size, Size{size(cols), size(rows)})
}

// Close ends the session. The shell on the device gets a hang-up, like with a closed window.
func (s *Session) Close() error {
	_ = s.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = Send(s.m, link.End, Ended{Why: WhyClosed})
	return s.c.Close()
}

func size(n int) uint32 { return uint32(min(max(n, 1), MaxSize)) }
