package tunnel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"proidentity/remote/text"
)

// The limits of section 4 of the rules. 32 connections with the buffers of newMemStack need
// at most the 16 MB that one device may use.
const (
	maxConns  = 32
	maxMemory = 512 << 20
)

// Device is one accepted device: its key, its secret and its one inner address.
type Device struct {
	ID     text.ID    `json:"id"`
	Public Key        `json:"public"`
	Shared Key        `json:"shared"`
	Addr   netip.Addr `json:"addr"`
}

type ServerConfig struct {
	Private Key
	Bind    conn.Bind
	Addr    netip.Addr // the only inner address that devices can reach
	Port    uint16     // and the only port on it

	// Handle gets every connection, with the device whose key WireGuard has verified. It must
	// end when the connection is closed.
	Handle func(from text.ID, c net.Conn)

	Memory uint64 // for the whole program, 0 = maxMemory
}

// Server is the isolated WireGuard server for devices outside.
type Server struct {
	cfg  ServerConfig
	dev  *device.Device
	mem  *memStack
	stop chan struct{}
	once sync.Once

	mu     sync.Mutex
	byKey  map[Key]*member
	byAddr map[netip.Addr]*member
	byID   map[text.ID]*member
}

type member struct {
	Device
	mu      sync.Mutex
	conns   map[*serverConn]struct{}
	pending int
	removed bool
}

// serverConn can be cut off: gonet's own Close would keep trying to deliver the rest to a
// device that no longer exists.
type serverConn struct {
	net.Conn
	ep     tcpip.Endpoint
	member *member
	once   sync.Once
}

func (c *serverConn) Close() error {
	c.member.mu.Lock()
	delete(c.member.conns, c)
	c.member.mu.Unlock()
	return c.Conn.Close()
}

func (c *serverConn) CloseWrite() error { return c.Conn.(*gonet.TCPConn).CloseWrite() }

func (c *serverConn) abort() {
	c.once.Do(func() {
		c.ep.Abort()
		_ = c.Conn.SetDeadline(time.Unix(1, 0)) // wakes up whoever is reading or writing
	})
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Memory == 0 {
		cfg.Memory = maxMemory
	}
	mem, err := newMemStack(cfg.Addr, filter{local: cfg.Addr, localPort: cfg.Port}, serverSend, serverReceive)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, mem: mem, stop: make(chan struct{}),
		byKey: map[Key]*member{}, byAddr: map[netip.Addr]*member{}, byID: map[text.ID]*member{}}
	// The forwarder decides about a connection while it is only a first packet. So a device
	// at its limit costs nothing but the refusal. It doesn't know the stack's buffer size.
	fw := tcp.NewForwarder(mem.stack, serverReceive, 4096, s.accept)
	mem.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, fw.HandlePacket)

	// WireGuard's messages name addresses of devices, so nobody gets them.
	s.dev = device.NewDevice(mem, cfg.Bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	err = s.dev.IpcSet("private_key=" + cfg.Private.hex() + "\n")
	if err == nil {
		err = s.dev.Up()
	}
	if err != nil {
		s.dev.Close()
		return nil, err
	}
	go s.limitMemory()
	return s, nil
}

// SetDevices lets exactly these devices in. One that stays as it is keeps its connections.
// It does what it can and returns what was wrong with the others.
func (s *Server) SetDevices(list []Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, m := range s.byKey {
		if !slices.Contains(list, m.Device) { // first of all, so that a new device can have its address
			s.remove(k)
		}
	}
	var errs []error
	for _, d := range list {
		if m := s.byKey[d.Public]; m == nil || m.Device != d {
			errs = append(errs, s.add(d))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) add(d Device) error {
	switch {
	case !d.Addr.Is6() || d.Addr == s.cfg.Addr:
		return fmt.Errorf("device %v: the inner address %v can't be used", d.ID, d.Addr)
	case d.Shared.IsZero():
		return fmt.Errorf("device %v has no shared secret", d.ID)
	case s.byAddr[d.Addr] != nil || s.byID[d.ID] != nil || s.byKey[d.Public] != nil:
		return fmt.Errorf("device %v: its address, ID or key belongs to another one already", d.ID)
	}
	err := s.dev.IpcSet("public_key=" + d.Public.hex() +
		"\npreshared_key=" + d.Shared.hex() +
		"\npersistent_keepalive_interval=25" + // so the device notices when we are gone
		"\nreplace_allowed_ips=true\nallowed_ip=" + d.Addr.String() + "/128\n")
	if err != nil {
		return fmt.Errorf("device %v: %w", d.ID, err)
	}
	m := &member{Device: d, conns: map[*serverConn]struct{}{}}
	s.byKey[d.Public], s.byAddr[d.Addr], s.byID[d.ID] = m, m, m
	return nil
}

// remove cuts a device off. When it returns, no byte of it is passed on any more.
func (s *Server) remove(k Key) {
	m := s.byKey[k]
	delete(s.byKey, k)
	delete(s.byAddr, m.Addr)
	delete(s.byID, m.ID)
	m.mu.Lock()
	m.removed = true
	m.mu.Unlock()
	s.dev.RemovePeer(device.NoisePublicKey(k))
	m.cut()
}

// cut ends all connections of a device.
func (m *member) cut() {
	m.mu.Lock()
	conns := m.conns
	m.conns = map[*serverConn]struct{}{}
	m.mu.Unlock()
	for c := range conns {
		c.abort()
	}
}

// admit reserves a place for a connection.
func (s *Server) admit(from tcpip.Address) *member {
	s.mu.Lock()
	m := s.byAddr[netip.AddrFrom16(from.As16())]
	s.mu.Unlock()
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.removed || len(m.conns)+m.pending >= maxConns {
		return nil
	}
	m.pending++
	return m
}

// register turns the reserved place into a connection, unless the device was removed in
// the meantime.
func (m *member) register(c *serverConn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending--
	if c != nil && !m.removed {
		m.conns[c] = struct{}{}
		return true
	}
	return false
}

func (s *Server) accept(r *tcp.ForwarderRequest) {
	m := s.admit(r.ID().RemoteAddress)
	if m == nil {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	r.Complete(false)
	if terr != nil {
		m.register(nil)
		return
	}
	setTimeouts(ep)
	c := &serverConn{Conn: gonet.NewTCPConn(&wq, ep), ep: ep, member: m}
	if !m.register(c) {
		c.abort()
		_ = c.Conn.Close()
		return
	}
	s.cfg.Handle(m.ID, c)
	_ = c.Close()
}

// setTimeouts makes a connection end by itself when the other side has disappeared.
func setTimeouts(ep tcpip.Endpoint) {
	ep.SocketOptions().SetKeepAlive(true)
	idle, interval := tcpip.KeepaliveIdleOption(20*time.Second), tcpip.KeepaliveIntervalOption(10*time.Second)
	ep.SetSockOpt(&idle)
	ep.SetSockOpt(&interval)
	ep.SetSockOptInt(tcpip.KeepaliveCountOption, 4)
	limit := tcpip.TCPUserTimeoutOption(60 * time.Second)
	ep.SetSockOpt(&limit)
}

// limitMemory ends the connections of the device that has the most, while the program needs
// more memory than it may. So a few hacked devices can't lock out the others. What gVisor
// holds for a single connection can't be asked, but all of them have the same limit.
func (s *Server) limitMemory() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		for liveMemory() > s.cfg.Memory && s.cutBiggest() {
			time.Sleep(100 * time.Millisecond) // gVisor lets go of a connection a little later
			debug.FreeOSMemory()
			debug.FreeOSMemory() // buffers that wait to be used again survive the first one
		}
	}
}

// liveMemory is what the last garbage collection has found in use.
func liveMemory() uint64 {
	m := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(m)
	return m[0].Value.Uint64()
}

func (s *Server) cutBiggest() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var biggest *member
	most := 0
	for _, m := range s.byKey {
		if n := m.open(); n > most {
			biggest, most = m, n
		}
	}
	if biggest == nil {
		return false
	}
	biggest.cut()
	return true
}

func (m *member) open() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.conns)
}

// Counters shows what passed the filter and what didn't.
func (s *Server) Counters() Counters { return s.mem.counters() }

// DeviceState is how a device is doing. Handshake is zero if there never was one.
type DeviceState struct {
	ID        text.ID   `json:"id"`
	Handshake time.Time `json:"handshake,omitzero"`
	Received  uint64    `json:"received"`
	Sent      uint64    `json:"sent"`
	Conns     int       `json:"conns"`
}

func (s *Server) States() ([]DeviceState, error) {
	peers, err := peerStates(s.dev)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeviceState, 0, len(s.byKey))
	for k, m := range s.byKey {
		p := peers[k]
		out = append(out, DeviceState{m.ID, p.Handshake, p.Received, p.Sent, m.open()})
	}
	return out, nil
}

// peerState is what WireGuard knows about the other side.
type peerState struct {
	Endpoint       string
	Handshake      time.Time
	Received, Sent uint64
}

func peerStates(d *device.Device) (map[Key]peerState, error) {
	list, err := d.IpcGet()
	if err != nil {
		return nil, err
	}
	out := map[Key]peerState{}
	var k Key
	var sec int64
	for line := range strings.Lines(list) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if name == "public_key" {
			var pk device.NoisePublicKey
			if err := pk.FromHex(value); err != nil {
				return nil, err
			}
			k = Key(pk)
		}
		p := out[k]
		switch name {
		case "endpoint":
			p.Endpoint = value
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(value, 10, 64)
		case "last_handshake_time_nsec":
			if ns, _ := strconv.ParseInt(value, 10, 64); sec != 0 || ns != 0 {
				p.Handshake = time.Unix(sec, ns)
			}
		case "rx_bytes":
			p.Received, _ = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			p.Sent, _ = strconv.ParseUint(value, 10, 64)
		}
		out[k] = p
	}
	delete(out, Key{}) // the lines about ourselves
	return out, nil
}

func (s *Server) Close() {
	s.once.Do(func() {
		close(s.stop)
		_ = s.SetDevices(nil)
		s.dev.Close()
	})
}
