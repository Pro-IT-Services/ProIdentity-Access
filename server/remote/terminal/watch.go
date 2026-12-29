package terminal

import (
	"errors"
	"fmt"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/recording"
	"proidentity/remote/text"
)

// Watching is somebody else's terminal, live. It gives the same events as a recording.
type Watching struct {
	c *link.Conn
	m *link.Messages
}

// Watch is for a link from way.Way.ToAgent with a ticket of the kind text.SessionWatch. device
// are its keys, as this app has remembered them. The device lets in only who stands in the
// signed list of viewers.
func Watch(c *link.Conn, device text.KeyAgent) (*Watching, error) {
	if c.Peer.Role != link.Agent || c.Keys != device.Keys {
		c.Close()
		return nil, errors.New("terminal: this isn't the device")
	}
	m, _, err := c.Channel()
	if err != nil {
		c.Close()
		return nil, err
	}
	return &Watching{c, m}, nil
}

// Receive waits for the next output or size. It begins with what was shown last. The error at
// the end is an *Ended, or the connection broke. If the line was too slow, something is left
// out, and it begins like the first time.
func (w *Watching) Receive() (e recording.Event, err error) {
	t, b, err := receive(w.m)
	switch {
	case err != nil:
	case t == link.Output:
		return recording.Event{Kind: recording.Output, Data: b}, nil
	case t == link.Size:
		if _, err = Read[Size](b); err == nil {
			return recording.Event{Kind: recording.Resize, Data: b}, nil
		}
	default:
		err = fmt.Errorf("terminal: unexpected message %04x", uint16(t))
	}
	w.c.Close()
	return e, err
}

func (w *Watching) Close() error {
	_ = w.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = Send(w.m, link.End, Ended{Why: WhyClosed})
	return w.c.Close()
}
