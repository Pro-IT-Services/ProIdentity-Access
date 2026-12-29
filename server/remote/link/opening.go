package link

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"proidentity/remote/text"
)

// Opening is what somebody sends the relay right after the proofs. One link to the relay
// carries exactly one connection further.
//
//	0x01 | kind (1) | session (16) | length (4) | ticket
type Opening struct {
	Kind    byte
	Session text.ID // only ToTicket
	Ticket  []byte  // only ToTicket: the JSON of a text.Signed
}

const (
	ToControl byte = 1
	ToTicket  byte = 2 // to the other side that the ticket names

	maxTicket = 16 << 10
)

func (o Opening) Send(w io.Writer) error {
	if len(o.Ticket) > maxTicket {
		return errors.New("link: ticket too long")
	}
	b := append([]byte{1, o.Kind}, o.Session[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(o.Ticket)))
	_, err := w.Write(append(b, o.Ticket...))
	return err
}

func ReadOpening(r io.Reader) (o Opening, err error) {
	var b [1 + 1 + 16 + 4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return o, err
	}
	o.Kind, o.Session = b[1], text.ID(b[2:18])
	n := binary.BigEndian.Uint32(b[18:])
	control := o.Kind == ToControl && n == 0 && o.Session == text.ID{}
	ticket := o.Kind == ToTicket && n > 0 && n <= maxTicket && o.Session != text.ID{}
	if b[0] != 1 || !control && !ticket {
		return o, errors.New("link: this doesn't open anything")
	}
	if ticket {
		o.Ticket = make([]byte, n)
		_, err = io.ReadFull(r, o.Ticket)
	}
	return o, err
}

// Opened is the relay's answer. After Through it only passes bytes on.
type Opened byte

const (
	Through     Opened = 0
	Refused     Opened = 1
	ControlAway Opened = 2
	TooMany     Opened = 3
	NobodyCame  Opened = 4 // the other side didn't
)

func (o Opened) Error() string {
	words := map[Opened]string{Refused: "refused", ControlAway: "the server program isn't connected", TooMany: "too many connections", NobodyCame: "the other side didn't come"}
	if s, ok := words[o]; ok {
		return "relay: " + s
	}
	return fmt.Sprintf("relay: unknown answer %d", byte(o))
}

// Send also names the number of the connection, by which datagrams will belong to it.
func (o Opened) Send(w io.Writer, number [8]byte) error {
	_, err := w.Write(append([]byte{byte(o)}, number[:]...))
	return err
}

// ReadOpened returns an Opened as the error if it isn't Through.
func ReadOpened(r io.Reader) (number [8]byte, err error) {
	var b [9]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return number, err
	}
	if Opened(b[0]) != Through {
		return number, Opened(b[0])
	}
	return [8]byte(b[1:]), nil
}
