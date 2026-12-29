// Package netem is a bad network made by a small program: a UDP forwarder that loses and
// delays packets. The losses come from a fixed seed, so two runs are comparable. Nothing in
// the system is changed for it.
package netem

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"proidentity/remote/tunnel/udpbatch"
)

type Config struct {
	Listen netip.AddrPort // devices send here
	Server string
	RTT    time.Duration // half of it in each direction
	Loss   float64       // share of packets lost, in each direction
	Seed   uint64
}

// Stats counts packets. Overflow means that this program was too slow, which would spoil
// a measurement.
type Stats struct{ Up, UpLost, Down, DownLost, Overflow uint64 }

type Forwarder struct {
	cfg    Config
	server *net.UDPAddr
	in     *udpbatch.Conn

	mu    sync.Mutex
	flows map[netip.AddrPort]*flow

	Blocked atomic.Bool // true = lose everything, like a network that blocks UDP
	stop    chan struct{}
	closed  atomic.Bool

	up, upLost, down, downLost, overflow atomic.Uint64
}

type flow struct {
	client *net.UDPAddr
	out    *udpbatch.Conn
	up, dn chan packet
}

type packet struct {
	b   *[]byte
	due time.Time
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}

func Start(cfg Config) (*Forwarder, error) {
	srv, err := net.ResolveUDPAddr("udp4", cfg.Server)
	if err != nil {
		return nil, err
	}
	in, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(cfg.Listen))
	if err != nil {
		return nil, err
	}
	enlarge(in)
	f := &Forwarder{cfg: cfg, server: srv, in: udpbatch.New(in), flows: map[netip.AddrPort]*flow{}, stop: make(chan struct{})}
	go f.read(f.in, func(from netip.AddrPort) chan packet {
		if fl := f.flowFor(from); fl != nil {
			return fl.up
		}
		return nil
	})
	return f, nil
}

// enlarge asks for more room than most systems give, so that this network loses only what
// it should.
func enlarge(c *net.UDPConn) {
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
}

func (f *Forwarder) Addr() netip.AddrPort { return f.in.LocalAddr().(*net.UDPAddr).AddrPort() }

func (f *Forwarder) Stats() Stats {
	return Stats{f.up.Load(), f.upLost.Load(), f.down.Load(), f.downLost.Load(), f.overflow.Load()}
}

// Flows is the number of different device addresses seen.
func (f *Forwarder) Flows() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.flows)
}

func (f *Forwarder) Close() {
	if f.closed.Swap(true) {
		return
	}
	close(f.stop)
	_ = f.in.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, fl := range f.flows {
		_ = fl.out.Close()
	}
}

// read moves packets from one socket into the waiting line of their direction.
func (f *Forwarder) read(c *udpbatch.Conn, line func(netip.AddrPort) chan packet) {
	n := udpbatch.Size()
	held, views := make([]*[]byte, n), make([][]byte, n)
	sizes, from := make([]int, n), make([]udpbatch.Sender, n)
	for {
		for i := range held {
			if held[i] == nil {
				held[i] = bufs.Get().(*[]byte)
				views[i] = (*held[i])[:cap(*held[i])]
			}
		}
		got, err := c.ReadBatch(views, sizes, from)
		if err != nil {
			if f.closed.Load() {
				return
			}
			time.Sleep(time.Millisecond) // Windows reports ICMP answers here
			continue
		}
		due := time.Now().Add(f.cfg.RTT / 2)
		for i := range got {
			q := line(from[i].From)
			if q == nil {
				continue
			}
			b := held[i]
			*b = (*b)[:sizes[i]]
			select {
			case q <- packet{b, due}:
				held[i] = nil
			default:
				f.overflow.Add(1)
			}
		}
	}
}

func (f *Forwarder) flowFor(ap netip.AddrPort) *flow {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fl := f.flows[ap]; fl != nil {
		return fl
	}
	if f.closed.Load() {
		return nil
	}
	c, err := net.DialUDP("udp4", nil, f.server)
	if err != nil {
		return nil
	}
	enlarge(c)
	fl := &flow{
		client: net.UDPAddrFromAddrPort(ap), out: udpbatch.New(c),
		up: make(chan packet, 8192), dn: make(chan packet, 8192),
	}
	n := uint64(len(f.flows))
	f.flows[ap] = fl
	go f.deliver(fl.up, fl.out, nil, rand.New(rand.NewPCG(f.cfg.Seed, 2*n)), &f.up, &f.upLost)
	go f.deliver(fl.dn, f.in, fl.client, rand.New(rand.NewPCG(f.cfg.Seed, 2*n+1)), &f.down, &f.downLost)
	go f.read(fl.out, func(netip.AddrPort) chan packet { return fl.dn })
	return fl
}

// deliver sends the packets of one direction when their time has come. Whatever is due as
// well goes into the same system call.
func (f *Forwarder) deliver(q chan packet, c *udpbatch.Conn, to *net.UDPAddr, rnd *rand.Rand, sent, lost *atomic.Uint64) {
	var held []*[]byte
	var views [][]byte
	flush := func() {
		if len(views) > 0 {
			_ = c.WriteBatch(views, to, nil)
		}
		for _, b := range held {
			bufs.Put(b)
		}
		held, views = held[:0], views[:0]
	}
	add := func(p packet) {
		if wait := time.Until(p.due); wait > 0 {
			flush()
			time.Sleep(wait)
		}
		if rnd.Float64() < f.cfg.Loss || f.Blocked.Load() {
			lost.Add(1)
			bufs.Put(p.b)
			return
		}
		sent.Add(1)
		held, views = append(held, p.b), append(views, *p.b)
	}
	for {
		select {
		case <-f.stop:
			return
		case p := <-q:
			add(p)
		}
		for more := true; more && len(views) < udpbatch.Size(); {
			select {
			case p := <-q:
				add(p)
			default:
				more = false
			}
		}
		flush()
	}
}
