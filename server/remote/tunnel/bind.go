package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"proidentity/remote/tunnel/udpbatch"
)

const socketBuffer = 4 << 20

type endpoint struct {
	ap   netip.AddrPort
	udp  *net.UDPAddr // kept, because the system call needs it for every packet
	to   netip.Addr   // which of our addresses the other side uses, if known
	info atomic.Pointer[[]byte]
}

func newEndpoint(ap netip.AddrPort) *endpoint {
	return &endpoint{ap: ap, udp: net.UDPAddrFromAddrPort(ap)}
}

// ClearSrc is called when answers don't seem to arrive: the address may be gone.
func (e *endpoint) ClearSrc()           { e.info.Store(nil) }
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) SrcIP() netip.Addr   { return e.to }
func (e *endpoint) DstToString() string { return e.ap.String() }
func (e *endpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *endpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }

// receiver reads until the Bind is closed. Any other error concerns one packet or one
// device (Windows reports ICMP answers here, a connected socket "connection refused" while
// the server restarts). WireGuard would stop reading for good, so it never sees them.
func receiver(c *udpbatch.Conn, closed func(error) bool, find func(udpbatch.Sender) conn.Endpoint) conn.ReceiveFunc {
	from := make([]udpbatch.Sender, udpbatch.Size())
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, err := c.ReadBatch(bufs, sizes, from)
			if err == nil {
				for i := range n {
					eps[i] = find(from[i])
				}
				return n, nil
			}
			if closed(err) {
				return 0, net.ErrClosed
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// SocketBind uses exactly one socket that somebody else has opened. So the tunnel program
// needs no right to open network connections. An answer leaves from the address that the
// device has asked: a server can have several, and devices and routers drop answers from
// another one.
type SocketBind struct {
	c    *udpbatch.Conn
	mu   sync.Mutex
	open bool

	Sent atomic.Uint64 // datagrams
}

func NewSocketBind(c *net.UDPConn) *SocketBind { return &SocketBind{c: udpbatch.New(c)} }

func (b *SocketBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if err := b.c.SetReadDeadline(time.Time{}); err != nil {
		return nil, 0, err
	}
	b.open = true

	// Devices keep their address for a long time. The limit is for forged senders.
	known := make(map[udpbatch.Sender]*endpoint)
	recv := receiver(b.c, func(err error) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return !b.open || errors.Is(err, net.ErrClosed)
	}, func(from udpbatch.Sender) conn.Endpoint {
		e := known[from]
		if e == nil || e.info.Load() == nil { // or WireGuard has cleared it meanwhile
			if len(known) >= 8192 {
				clear(known)
			}
			e = newEndpoint(from.From)
			e.to = from.To
			if info := b.c.Info(from.To); info != nil {
				e.info.Store(&info)
			}
			known[from] = e
		}
		return e
	})
	return []conn.ReceiveFunc{recv}, uint16(b.c.LocalAddr().(*net.UDPAddr).Port), nil
}

// Close only stops reading. The socket belongs to whoever opened it, and WireGuard closes
// and opens its Bind again whenever settings change.
func (b *SocketBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open = false
	return b.c.SetReadDeadline(time.Unix(1, 0))
}

func (b *SocketBind) SetMark(uint32) error { return nil }
func (b *SocketBind) BatchSize() int       { return udpbatch.Size() }

func (b *SocketBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return newEndpoint(ap), nil
}

func (b *SocketBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.Sent.Add(uint64(len(bufs)))
	var info []byte
	if p := e.info.Load(); p != nil {
		info = *p
	}
	return b.c.WriteBatch(bufs, e.udp, info)
}

// DialBind is the device side: a socket connected to the server. The system then drops
// packets of everybody else, no open port exists for others and no firewall question
// comes up. The price: after a network change it has to be opened again (Client does that).
type DialBind struct {
	server *endpoint
	// From chooses the local address, nil = the system does. For tests.
	From func() *net.UDPAddr

	mu sync.Mutex
	c  *udpbatch.Conn
}

func NewDialBind(server netip.AddrPort) *DialBind { return &DialBind{server: newEndpoint(server)} }

func (b *DialBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var from *net.UDPAddr
	if b.From != nil {
		from = b.From()
	}
	u, err := net.DialUDP("udp", from, b.server.udp)
	if err != nil {
		return nil, 0, err
	}
	// As far as the system allows it.
	_ = u.SetReadBuffer(socketBuffer)
	_ = u.SetWriteBuffer(socketBuffer)
	b.c = udpbatch.New(u)
	recv := receiver(b.c, func(err error) bool { return errors.Is(err, net.ErrClosed) },
		func(udpbatch.Sender) conn.Endpoint { return b.server })
	return []conn.ReceiveFunc{recv}, uint16(u.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *DialBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	err := b.c.Close()
	b.c = nil
	return err
}

func (b *DialBind) SetMark(uint32) error                        { return nil }
func (b *DialBind) BatchSize() int                              { return udpbatch.Size() }
func (b *DialBind) ParseEndpoint(string) (conn.Endpoint, error) { return b.server, nil }

func (b *DialBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	return c.WriteBatch(bufs, nil, nil)
}

// Moved says whether the system would now choose another own address than the one in use,
// for example because another VPN or another network took over. Packets of the server can
// still arrive at the old address then, while ours get lost, so silence alone doesn't show
// it. Nothing is sent, and it needs no right and no function of a particular system.
func (b *DialBind) Moved() bool {
	used, ok := b.LocalAddr().(*net.UDPAddr)
	if !ok || b.From != nil {
		return false
	}
	c, err := net.DialUDP("udp", nil, b.server.udp)
	if err != nil {
		return false // no network at all: nothing better to change to
	}
	defer c.Close()
	return !c.LocalAddr().(*net.UDPAddr).IP.Equal(used.IP)
}

// LocalAddr is the address the system chose, or nil while there is no socket.
func (b *DialBind) LocalAddr() net.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	return b.c.LocalAddr()
}
