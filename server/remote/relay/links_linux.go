package relay

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The limits of section 5.5 of the design.
const (
	maxConns      = 4000
	maxUnfinished = 20  // from one address, or one device in the tunnel, until both proofs are done
	maxNew        = 60  // the same, in a minute
	maxCame       = 300 // the same with those that ask for a web page (door_linux.go)
	maxEach       = 8   // of one app or device

	openingTime = 15 * time.Second
	meetingTime = 30 * time.Second // way waits a little longer
)

// key is what the relay got from Control: what it proves itself with, and whom it believes.
type key struct {
	link.Config
	working papers.Working
}

func openKey(k *local.RelayKey) (*key, error) {
	if k == nil {
		return nil, errors.New("Control has sent no key")
	}
	w, err := k.Server.Working()
	if err != nil {
		return nil, err
	}
	private, err := k.Private.Key()
	return &key{link.Config{Self: link.Identity{Role: link.Relay, ID: w.List.Relay}, PQ: k.PQ, Classic: k.Classic, Key: private, Trust: w.Trust}, w}, err
}

// visit is what the relay notes about a connection.
type visit struct {
	from  string       // an address, or the device whose tunnel it is
	ready bool         // both proofs are done
	ids   []text.ID    // the app or device, and the session. Control can cut by both
	door  string       // whose place it takes, if it is somebody without a certificate, whom the relay only passes on (door_linux.go)
	moved atomic.Int64 // the same: when he took something last
}

func (r *relay) enter(c net.Conn, device text.ID) (*key, *visit) {
	v := &visit{from: device.String()}
	r.mu.Lock()
	defer r.mu.Unlock()
	if device == (text.ID{}) {
		at, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		a := at.Addr().Unmap()
		if !(papers.Near(a) || a.IsLoopback()) || slices.Contains(r.routers, a) { // a router has sent it on from outside
			return nil, nil
		}
		v.from = a.String()
	}
	if time.Since(r.minute) > time.Minute {
		r.minute, r.recent = time.Now(), map[string]int{}
	}
	unfinished := 0
	for _, o := range r.conns {
		if o.from == v.from && !o.ready {
			unfinished++
		}
	}
	came := "came: " + v.from
	if r.key == nil || len(r.conns) >= maxConns || unfinished >= maxUnfinished || r.recent[v.from] >= maxNew || r.recent[came] >= maxCame {
		return nil, nil
	}
	r.recent[v.from]++
	r.recent[came]++
	r.conns[c] = v
	return r.key, v
}

func (r *relay) leave(c net.Conn) {
	c.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, c)
}

// link is one connection of an app or a device, from the first byte to the last. device is the app or the device whose tunnel it comes
// through, if it does. Then nobody else gets through, whatever certificate he has.
func (r *relay) link(raw net.Conn, device text.ID) {
	k, v := r.enter(raw, device)
	if v == nil {
		raw.Close()
		return
	}
	defer r.leave(raw)
	if device == (text.ID{}) {
		read, web := peek(raw)
		if web {
			r.door(read, v)
			return
		}
		raw = read
	}
	c, err := link.Server(context.Background(), raw, k.Config, func(who link.Identity) error {
		if who.Role != link.App && who.Role != link.Agent {
			return errors.New("only apps and devices connect here")
		}
		if device != (text.ID{}) && who.ID != device {
			return errors.New("this isn't the one whose tunnel it is")
		}
		return nil // whether it was removed only Control knows
	})
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(openingTime))
	o, err := link.ReadOpening(c)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	switch {
	case !r.known(v, c.Peer.ID, o.Session):
		_ = link.TooMany.Send(c, [8]byte{})
	case o.Kind == link.ToControl:
		r.toControl(c)
	default:
		r.toTicket(c, k.working, o)
	}
}

// known notes who it is, unless this one has too many connections already.
func (r *relay) known(v *visit, who, session text.ID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, o := range r.conns {
		if o.ready && slices.Contains(o.ids, who) {
			n++
		}
	}
	v.ready = true
	if n >= maxEach {
		return false
	}
	if v.ids = []text.ID{who}; session != (text.ID{}) {
		v.ids = append(v.ids, session)
	}
	return true
}

func (r *relay) toControl(c net.Conn) {
	control, err := net.Dial("unix", r.control)
	if err != nil {
		_ = link.ControlAway.Send(c, [8]byte{})
		return
	}
	defer control.Close()
	if link.Through.Send(c, number()) == nil {
		pipe(c, control)
	}
}

// meeting is one session. Each side comes once, also if a ticket is shown again.
type meeting struct {
	since   time.Time
	came    []link.Role
	first   net.Conn // waits for the other side
	running bool
	over    chan struct{}
}

func (r *relay) toTicket(c *link.Conn, w papers.Working, o link.Opening) {
	m, other := r.meet(c, w, o)
	switch {
	case m == nil:
		_ = link.Refused.Send(c, [8]byte{})
	case other != nil: // the second one passes everything on, for both
		defer close(m.over)
		if errors.Join(link.Through.Send(other, number()), link.Through.Send(c, number())) == nil {
			pipe(c, other)
		}
		other.Close()
		r.ended(m)
	default:
		select {
		case <-m.over:
		case <-time.After(meetingTime):
			if r.givesUp(m) {
				_ = link.NobodyCame.Send(c, [8]byte{})
				return
			}
			<-m.over
		}
	}
}

func (r *relay) meet(c *link.Conn, w papers.Working, o link.Opening) (m *meeting, other net.Conn) {
	var signed text.Signed
	if json.Unmarshal(o.Ticket, &signed) != nil {
		return nil, nil
	}
	t, err := papers.OpenTicket(w, signed)
	if err != nil || t.Fresh(time.Now()) != nil || !t.Names(c.Peer) || t.Session != o.Session {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, old := range r.meetings {
		if !old.running && old.first == nil && time.Since(old.since) > 2*papers.TicketAge {
			delete(r.meetings, id) // its ticket opens nothing any more
		}
	}
	m = r.meetings[t.Session]
	if m == nil {
		m = &meeting{since: time.Now(), came: []link.Role{c.Peer.Role}, first: c, over: make(chan struct{})}
		r.meetings[t.Session] = m
		return m, nil
	}
	if m.first == nil || slices.Contains(m.came, c.Peer.Role) {
		return nil, nil
	}
	m.came, other, m.first, m.running = append(m.came, c.Peer.Role), m.first, nil, true
	r.tell()
	return m, other
}

func (r *relay) givesUp(m *meeting) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	alone := m.first != nil
	m.first = nil
	return alone
}

func (r *relay) ended(m *meeting) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m.running = false
	r.tell()
}

// tell sends Control the state at once.
func (r *relay) tell() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *relay) cut(ids []text.ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c, v := range r.conns {
		if slices.ContainsFunc(ids, func(id text.ID) bool { return slices.Contains(v.ids, id) }) {
			c.Close()
		}
	}
}

func number() (n [8]byte) {
	rand.Read(n[:])
	return n
}

// pipe passes bytes on in both directions, until one side ends. Then both end.
func pipe(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		pass(a, b)
		a.Close()
		b.Close()
	}()
	pass(b, a)
	a.Close()
	b.Close()
	<-done
}

// pass doesn't use io.Copy: with network connections that asks the kernel to copy (splice),
// which the locked program may not.
func pass(to io.Writer, from io.Reader) {
	b := make([]byte, 32<<10)
	for {
		n, err := from.Read(b)
		if n > 0 {
			if _, err := to.Write(b[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
