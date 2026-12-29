package screen

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// Session is the screen of a device in the app. One goroutine calls Receive, any may call the rest.
type Session struct {
	c     *link.Conn
	m     *link.Messages
	files *files.App // nil: the ticket has no ability for it, and nothing about files may come
}

// Files is for a session whose ticket has an ability for copying. Call it once, before Receive, and
// Close it when Receive has ended.
func (s *Session) Files() *files.App {
	s.files = files.NewApp(s.m.Send)
	return s.files
}

// Watched are the names of all who watch. The page always shows them.
type Watched []string

// Connect is for a link from way.Way.ToAgent with a ticket of the kind text.SessionScreen or
// text.SessionScreenView. device are its keys, as this app has remembered them. It returns at once,
// and Receive says what happens: first the person at the device is asked.
func Connect(c *link.Conn, device text.KeyAgent) (*Session, error) {
	s, err := open(c, device)
	if err == nil {
		err = s.Show(0, false)
	}
	return s, err
}

// Watch is for a ticket of the kind text.SessionWatch, for a session whose Kind is one of a
// screen. Only Receive, Seen and Close may be called.
func Watch(c *link.Conn, device text.KeyAgent) (*Session, error) { return open(c, device) }

func open(c *link.Conn, device text.KeyAgent) (*Session, error) {
	if c.Peer.Role != link.Agent || c.Keys != device.Keys {
		c.Close()
		return nil, errors.New("screen: this isn't the device")
	}
	m, _, err := c.Channel()
	if err != nil {
		c.Close()
		return nil, err
	}
	return &Session{c: c, m: m}, nil
}

// Receive waits for the next State, Picture, Copied or Watched. The error at the end is a
// *terminal.Ended if the agent has said why, otherwise the connection broke. A Picture is checked
// from outside only: what is in its Data the page looks at, and nothing in this program.
func (s *Session) Receive() (v any, err error) {
	defer func() {
		if err != nil {
			s.c.Close()
		}
	}()
	t, b, err := s.m.Receive()
	for err == nil && t.Files() && s.files != nil {
		if err = s.files.Handle(t, b); err == nil {
			t, b, err = s.m.Receive()
		}
	}
	if err != nil {
		return nil, err
	}
	switch t {
	case link.ScreenState:
		return readState(b)
	case link.ScreenPicture:
		return ReadPicture(b)
	case link.ScreenCopied:
		c, err := terminal.Read[Copied](b)
		if err == nil {
			err = CheckText(c.Text)
		}
		return c, err
	case link.Watched:
		return Watched(strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' })), nil
	case link.End:
		e, err := terminal.Read[terminal.Ended](b)
		if err != nil {
			return nil, err
		}
		return nil, &e
	}
	return nil, fmt.Errorf("screen: unexpected message %04x", uint16(t))
}

// Show chooses a monitor, and says when the window is hidden and when it comes back.
func (s *Session) Show(monitor uint32, hidden bool) error {
	return terminal.Send(s.m, link.ScreenShow, Show{monitor, hidden})
}

// Seen is called when the last part of a picture is drawn. Without it no further ones come, and
// after a while no input counts.
func (s *Session) Seen(number uint32) error {
	return terminal.Send(s.m, link.ScreenSeen, Seen{number})
}

func (s *Session) Input(i Input) error { return terminal.Send(s.m, link.ScreenInput, i) }

func (s *Session) Paste(text string) error {
	if err := CheckText(text); err != nil {
		return err
	}
	return terminal.Send(s.m, link.ScreenPaste, Paste{text})
}

// Copy asks for the text. The answer comes as Copied, also if there is none.
func (s *Session) Copy(key uint32) error { return terminal.Send(s.m, link.ScreenCopy, Copy{key}) }

func (s *Session) Close() error {
	_ = s.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = terminal.Send(s.m, link.End, terminal.Ended{Why: terminal.WhyClosed})
	return s.c.Close()
}
