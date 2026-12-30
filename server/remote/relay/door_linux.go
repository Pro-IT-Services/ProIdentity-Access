package relay

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"proidentity/remote/local"
	"proidentity/remote/text"
)

// The local place (papers/local.go). Whoever comes to the private port as to a web page, for example the script of an installer, isn't one of
// ours yet and has no certificate. The relay has nothing for him, as before: it shows him no certificate, and he never gets to a device, an app or
// the link with Control. It passes his bytes on unread, to the few calls of Control that everybody reaches on 443, too. Control has the key for them.
//
// Who may send has counted before: only networks that are near, and no router. Their number has limits of its own (door).

const (
	maxDoor     = 100 // at a time, so that they never take the places of devices and apps. For one more another one goes
	maxDoorEach = 20  // of one address. In a minute maxNew, counted apart from devices and apps
	stillTime   = 10 * time.Second
)

var errPeeked = errors.New("only a look")

// peek reads the first message of a connection and gives it back: web says whether somebody asks for a web page, as every browser and curl do
// (ALPN). Our own programs name no protocol here.
func peek(raw net.Conn) (c net.Conn, web bool) {
	p := &peeked{Conn: raw}
	_ = raw.SetReadDeadline(time.Now().Add(openingTime))
	_ = tls.Server(p, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		web = len(h.SupportedProtos) > 0
		return nil, errPeeked
	}}).Handshake()
	_ = raw.SetReadDeadline(time.Time{})
	return &again{raw, io.MultiReader(&p.read, raw)}, web
}

// peeked keeps what is read, and says nothing.
type peeked struct {
	net.Conn
	read bytes.Buffer
}

func (p *peeked) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	p.read.Write(b[:n])
	return n, err
}

func (p *peeked) Write(b []byte) (int, error) { return len(b), nil }

// again begins with what was read already.
type again struct {
	net.Conn
	from io.Reader
}

func (a *again) Read(b []byte) (int, error) { return a.from.Read(b) }

// door passes one on. v doesn't count any more as one whose proofs aren't done, and if it is taken here, nor as a new one of its address: many computers
// that wait behind one address keep no device there from connecting. What is refused here still counts, and all that come from one address do (maxCame).
//
// A question takes a moment. So if all places are taken, one of those goes who take nothing any more, and otherwise one of the sender who has most places:
// whoever only holds them keeps nobody out, and ends nobody's download.
func (r *relay) door(c net.Conn, v *visit) {
	r.mu.Lock()
	all, places := r.places()
	at, err := netip.ParseAddrPort(c.RemoteAddr().String())
	him := sender(at.Addr())
	asks, now := "for a web page: "+him, time.Now().UnixNano()
	takes := err == nil && places[him] < maxDoorEach && r.recent[asks] < maxNew
	if v.ready = true; takes {
		v.door = him
		v.moved.Store(now)
		r.recent[v.from]--
		r.recent[asks]++
		if len(all) >= maxDoor {
			c := r.goes(all, places, now)
			r.conns[c].door = ""
			c.Close()
		}
	}
	r.mu.Unlock()
	if !takes {
		return
	}
	control, err := net.Dial("unix", r.agents)
	if err != nil {
		return
	}
	defer control.Close()
	if local.WriteHeader(control, text.ID(at.Addr().As16())) == nil { // who it is, for the limits there
		pipe(taken{c, v}, control)
	}
}

func (r *relay) places() (all []net.Conn, of map[string]int) {
	of = map[string]int{}
	for c, v := range r.conns {
		if v.door != "" {
			all = append(all, c)
			of[v.door]++
		}
	}
	return all, of
}

// goes chooses who makes room.
func (r *relay) goes(all []net.Conn, places map[string]int, now int64) net.Conn {
	still := func(v *visit) int { return int(min((now-v.moved.Load())/int64(stillTime), 1)) }
	return slices.MaxFunc(all, func(a, b net.Conn) int {
		x, y := r.conns[a], r.conns[b]
		return cmp.Or(still(x)-still(y), places[x.door]-places[y.door], cmp.Compare(y.moved.Load(), x.moved.Load()))
	})
}

// sender is who counts as one. With IPv6 everybody has as many addresses as he likes.
func sender(a netip.Addr) string {
	if a = a.Unmap(); a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// taken notes when somebody has taken something.
type taken struct {
	net.Conn
	v *visit
}

func (t taken) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	t.v.moved.Store(time.Now().UnixNano())
	return n, err
}
