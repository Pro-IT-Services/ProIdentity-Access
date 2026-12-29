package reach

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/terminal"
)

// streams carries the connections of one session over its one link. Both sides have the same: only the
// app begins one (dial), and only the device in between accepts it (accept).
type streams struct {
	send    func(link.Type, any) error
	dialing sync.Mutex // so that Connect goes out in the order of the numbers

	mu   sync.Mutex
	more *sync.Cond // something has changed for a stream that waits
	open map[uint32]*stream
	last uint32
	over bool
}

type stream struct {
	number uint32
	c      net.Conn   // here: to the device, or to the browser
	answer chan error // of the other side, in the app
	begun  bool       // both sides know it
	room   int        // so much may still be sent
	queue  []byte     // has come and isn't written into c yet
	here   int        // the same with what is just being written
	closed bool       // the other side has said Closed
}

// lastWords is how long c may take for what has come before Closed. A browser may be slow, too.
const lastWords = 2 * time.Minute

func newStreams(send func(link.Type, any) error) *streams {
	s := &streams{send: send, open: map[uint32]*stream{}}
	s.more = sync.NewCond(&s.mu)
	return s
}

var errMany = errors.New("reach: too many connections at once")

func (s *streams) full() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open) >= MaxStreams
}

func (s *streams) add(c net.Conn) (*stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return nil, net.ErrClosed
	}
	s.last++
	x := &stream{number: s.last, c: c, answer: make(chan error, 1), room: Window}
	s.open[x.number] = x
	return x, nil
}

// say answers dial. Only the first word counts.
func (x *stream) say(err error) {
	select {
	case x.answer <- err:
	default:
	}
}

func (s *streams) remove(x *stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, x.number)
}

// begin is called when both sides know the stream. False: the session is over.
func (s *streams) begin(x *stream, c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		c.Close()
		return false
	}
	x.c, x.begun = c, true
	return true
}

func (s *streams) dial(ctx context.Context, port uint32) (net.Conn, error) {
	mine, theirs := net.Pipe()
	x, err := func() (x *stream, err error) {
		s.dialing.Lock()
		defer s.dialing.Unlock()
		if s.full() {
			return nil, errMany
		}
		if x, err = s.add(theirs); err == nil {
			err = s.send(link.ReachConnect, Connect{x.number, port})
		}
		return x, err
	}()
	if err != nil {
		return nil, err
	}
	select {
	case err = <-x.answer:
	case <-ctx.Done():
		err = ctx.Err() // if it comes after all, it ends at once
	}
	if err != nil {
		mine.Close()
		return nil, err
	}
	return mine, nil
}

// accept takes a Connect. connect may take a while, so it runs beside the rest.
func (s *streams) accept(body []byte, allowed func(port uint32) bool, connect func(port uint32) (net.Conn, error)) error {
	q, err := terminal.Read[Connect](body)
	if err != nil {
		return err
	}
	if !allowed(q.Port) {
		return fmt.Errorf("%w: port %d", ErrElsewhere, q.Port)
	}
	full := s.full()
	x, err := s.add(nil)
	if err != nil {
		return err
	}
	if q.Stream != x.number {
		return fmt.Errorf("reach: connection %d instead of %d", q.Stream, x.number)
	}
	if full { // here one may still be closing that is gone in the app already
		s.remove(x)
		return s.send(link.ReachConnected, Connected{x.number, errMany.Error()})
	}
	go func() {
		c, err := connect(q.Port)
		if err != nil {
			s.remove(x)
			_ = s.send(link.ReachConnected, Connected{x.number, err.Error()})
			return
		}
		if s.begin(x, c) && s.send(link.ReachConnected, Connected{x.number, ""}) == nil {
			s.carry(x)
		}
	}()
	return nil
}

// handle takes everything about streams that both sides may say.
func (s *streams) handle(t link.Type, body []byte) error {
	var number uint32
	var data []byte
	var count int
	var err error
	switch t {
	case link.ReachBytes:
		var b Bytes
		b, err = terminal.Read[Bytes](body)
		number, data = b.Stream, b.Data
		if err == nil && (len(data) == 0 || len(data) > MaxBytes) {
			err = errors.New("reach: a message without bytes, or with too many")
		}
	case link.ReachTaken:
		var b Taken
		b, err = terminal.Read[Taken](body)
		number, count = b.Stream, int(b.Count)
	case link.ReachClosed:
		var b Closed
		b, err = terminal.Read[Closed](body)
		number = b.Stream
	default:
		err = fmt.Errorf("reach: message %04x isn't allowed", uint16(t))
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.open[number]
	switch {
	case x == nil && number > 0 && number <= s.last: // it has just ended here
		return nil
	case x == nil || !x.begun || x.closed && t != link.ReachTaken || x.here+len(data) > Window || x.room+count > Window:
		return fmt.Errorf("reach: message %04x doesn't fit to connection %d", uint16(t), number)
	}
	x.queue, x.here, x.room = append(x.queue, data...), x.here+len(data), x.room+count
	if t == link.ReachClosed {
		x.closed = true
		_ = x.c.SetWriteDeadline(time.Now().Add(lastWords))
	}
	s.more.Broadcast()
	return nil
}

// connected takes the answer to dial.
func (s *streams) connected(body []byte) error {
	a, err := terminal.Read[Connected](body)
	if err != nil {
		return err
	}
	s.mu.Lock()
	x := s.open[a.Stream]
	s.mu.Unlock()
	if x == nil || x.begun {
		return fmt.Errorf("reach: an answer about connection %d, which nobody has asked for", a.Stream)
	}
	if a.Why != "" {
		s.remove(x)
		x.say(fmt.Errorf("reach: the device doesn't answer: %q", a.Why))
		return nil
	}
	if s.begin(x, x.c) {
		go s.carry(x)
	}
	x.say(nil)
	return nil
}

// carry moves everything between c and the other side until both have said Closed.
func (s *streams) carry(x *stream) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.write(x)
	}()
	s.read(x)
	<-done
	s.remove(x)
}

func (s *streams) read(x *stream) {
	b := make([]byte, MaxBytes)
	for {
		s.mu.Lock()
		for x.room == 0 && !x.closed && !s.over {
			s.more.Wait()
		}
		n := min(x.room, len(b))
		s.mu.Unlock()
		var err error
		if n == 0 { // nobody will ever take more
			err = net.ErrClosed
		} else {
			n, err = x.c.Read(b[:n])
		}
		if n > 0 {
			s.mu.Lock()
			x.room -= n
			s.mu.Unlock()
			if s.send(link.ReachBytes, Bytes{x.number, b[:n]}) != nil {
				return
			}
		}
		if err != nil {
			_ = s.send(link.ReachClosed, Closed{x.number})
			return
		}
	}
}

// write ends when the other side has said Closed and everything before it is written. If c takes nothing
// any more, read notices that, too, and the other side answers with its Closed.
func (s *streams) write(x *stream) {
	for {
		s.mu.Lock()
		for len(x.queue) == 0 && !x.closed && !s.over {
			s.more.Wait()
		}
		b := x.queue
		x.queue = nil
		s.mu.Unlock()
		if len(b) == 0 {
			x.c.Close()
			return
		}
		_, _ = x.c.Write(b)
		s.mu.Lock()
		x.here -= len(b)
		s.mu.Unlock()
		if s.send(link.ReachTaken, Taken{x.number, uint32(len(b))}) != nil {
			x.c.Close()
			return
		}
	}
}

// close ends all of them, at once.
func (s *streams) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.over = true
	for _, x := range s.open {
		if x.c != nil {
			x.c.Close()
		}
		x.say(net.ErrClosed)
	}
	s.more.Broadcast()
}
