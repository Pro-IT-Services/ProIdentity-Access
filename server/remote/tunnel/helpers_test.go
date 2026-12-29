package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"proidentity/remote/text"
	"proidentity/remote/tunnel/netem"
)

var (
	serverInner = netip.MustParseAddr("fd70:6900::1")
	loopback    = netip.MustParseAddr("127.0.0.1")
)

const relayPort = 7443

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type world struct {
	t       *testing.T
	private Key
	sock    *net.UDPConn
	bind    *SocketBind
	srv     *Server
	net     *netem.Forwarder
	devices []Device

	mu   sync.Mutex
	from []text.ID // devices whose connections reached the relay
}

// newWorld starts a server on 127.0.0.1 with an echo in place of the relay, behind the
// forwarder that plays the internet.
func newWorld(t *testing.T, change func(*ServerConfig), rtt time.Duration, loss float64) *world {
	t.Helper()
	w := &world{t: t, private: NewPrivateKey()}
	w.sock = must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	w.sock.SetReadBuffer(socketBuffer)
	w.bind = NewSocketBind(w.sock)
	cfg := ServerConfig{Private: w.private, Bind: w.bind, Addr: serverInner, Port: relayPort,
		Handle: func(id text.ID, c net.Conn) {
			w.mu.Lock()
			w.from = append(w.from, id)
			w.mu.Unlock()
			io.Copy(c, c)
		},
	}
	if change != nil {
		change(&cfg)
	}
	w.srv = must(NewServer(cfg))
	w.net = must(netem.Start(netem.Config{Listen: netip.AddrPortFrom(loopback, 0), Server: w.sock.LocalAddr().String(), RTT: rtt, Loss: loss, Seed: 1}))
	t.Cleanup(func() { w.net.Close(); w.srv.Close(); w.sock.Close() })
	return w
}

// inner is the address of device n.
func inner(n byte) netip.Addr {
	b := serverInner.As16()
	b[8], b[15] = 1, n
	return netip.AddrFrom16(b)
}

func (w *world) config(n byte) (ClientConfig, Device) {
	priv := NewPrivateKey()
	d := Device{ID: text.ID{n}, Public: priv.Public(), Shared: NewSharedKey(), Addr: inner(n)}
	return ClientConfig{At: w.net.Addr(), Settings: Settings{Private: priv, Shared: d.Shared, Addr: d.Addr,
		Server: w.private.Public(), Relay: netip.AddrPortFrom(serverInner, relayPort)}}, d
}

func (w *world) accept(d ...Device) {
	w.t.Helper()
	w.devices = append(w.devices, d...)
	if err := w.srv.SetDevices(w.devices); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) remove(d Device) {
	w.devices = slices.DeleteFunc(slices.Clone(w.devices), func(o Device) bool { return o == d })
	if err := w.srv.SetDevices(w.devices); err != nil {
		w.t.Error(err)
	}
}

func (w *world) client(n byte, change func(*ClientConfig)) (*Client, Device) {
	w.t.Helper()
	cfg, d := w.config(n)
	if change != nil {
		change(&cfg)
	}
	w.accept(d)
	c := must(NewClient(cfg))
	w.t.Cleanup(c.Close)
	return c, d
}

func dial(c *Client, d time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return c.DialContext(ctx)
}

func echo(c net.Conn, text string, d time.Duration) error {
	c.SetDeadline(time.Now().Add(d))
	if _, err := io.WriteString(c, text); err != nil {
		return err
	}
	b := make([]byte, len(text))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != text {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// rawTun lets a test play a dishonest device: it puts any bytes into its own tunnel and
// sees every packet that comes back.
type rawTun struct {
	out    chan []byte
	mu     sync.Mutex
	got    [][]byte
	events chan tun.Event
	once   sync.Once
	stop   chan struct{}
}

func newRawTun() *rawTun {
	r := &rawTun{out: make(chan []byte, 1024), events: make(chan tun.Event, 1), stop: make(chan struct{})}
	r.events <- tun.EventUp
	return r
}

func (r *rawTun) File() *os.File           { return nil }
func (r *rawTun) MTU() (int, error)        { return 1420, nil }
func (r *rawTun) Name() (string, error)    { return "raw", nil }
func (r *rawTun) Events() <-chan tun.Event { return r.events }
func (r *rawTun) BatchSize() int           { return 1 }
func (r *rawTun) Close() error             { r.once.Do(func() { close(r.stop); close(r.events) }); return nil }

func (r *rawTun) Read(b [][]byte, sizes []int, off int) (int, error) {
	select {
	case p := <-r.out:
		sizes[0] = copy(b[0][off:], p)
		return 1, nil
	case <-r.stop:
		return 0, os.ErrClosed
	}
}

func (r *rawTun) Write(b [][]byte, off int) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range b {
		r.got = append(r.got, bytes.Clone(p[off:]))
	}
	return len(b), nil
}

func (r *rawTun) take() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.got
	r.got = nil
	return g
}

// evilDevice is an accepted device with a changed program. Its own WireGuard allows
// everything, so only the server's checks count.
func (w *world) evilDevice(cfg ClientConfig) (*rawTun, *device.Device) {
	w.t.Helper()
	r := newRawTun()
	d := device.NewDevice(r, NewDialBind(cfg.At), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	if err := d.IpcSet("private_key=" + cfg.Private.hex() + "\npublic_key=" + cfg.Settings.Server.hex() +
		"\npreshared_key=" + cfg.Shared.hex() + "\nendpoint=" + cfg.At.String() +
		"\nallowed_ip=::/0\nallowed_ip=0.0.0.0/0\n"); err != nil {
		w.t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(d.Close)
	return r, d
}

func ip6(src, dst netip.Addr, next byte, payload []byte) []byte {
	p := make([]byte, 40, 40+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	p[6], p[7] = next, 64
	s, d := src.As16(), dst.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	return append(p, payload...)
}

func ip4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	p := make([]byte, 20, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(20+len(payload)))
	p[8], p[9] = 64, proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], sum(p[:20], 0))
	return append(p, payload...)
}

func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// pseudo is the start value of the checksum of TCP, UDP and ICMPv6.
func pseudo(src, dst netip.Addr, proto byte, n int) uint32 {
	var s uint32
	for _, a := range [][]byte{src.AsSlice(), dst.AsSlice()} {
		for i := 0; i < len(a); i += 2 {
			s += uint32(binary.BigEndian.Uint16(a[i:]))
		}
	}
	return s + uint32(proto) + uint32(n)
}

func tcpPacket(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint32(h[4:], 1000)
	h[12], h[13] = 5<<4, flags
	binary.BigEndian.PutUint16(h[14:], 65535)
	binary.BigEndian.PutUint16(h[16:], sum(h, pseudo(src, dst, protoTCP, len(h))))
	return wrap(src, dst, protoTCP, h)
}

func udpPacket(src, dst netip.Addr, sport, dport uint16, data string) []byte {
	h := make([]byte, 8, 8+len(data))
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(data)))
	h = append(h, data...)
	binary.BigEndian.PutUint16(h[6:], sum(h, pseudo(src, dst, 17, len(h))))
	return wrap(src, dst, 17, h)
}

func ping(src, dst netip.Addr) []byte {
	if src.Is4() {
		h := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'x', 'x', 'x', 'x'}
		binary.BigEndian.PutUint16(h[2:], sum(h, 0))
		return ip4(src, dst, 1, h)
	}
	h := []byte{128, 0, 0, 0, 0, 1, 0, 1, 'x', 'x', 'x', 'x'}
	binary.BigEndian.PutUint16(h[2:], sum(h, pseudo(src, dst, 58, len(h))))
	return ip6(src, dst, 58, h)
}

func wrap(src, dst netip.Addr, proto byte, h []byte) []byte {
	if src.Is4() {
		return ip4(src, dst, proto, h)
	}
	return ip6(src, dst, proto, h)
}
