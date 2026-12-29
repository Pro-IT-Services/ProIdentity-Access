package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"proidentity/remote/text"
)

func TestConnectionReachesRelay(t *testing.T) {
	before := must(net.Interfaces())
	w := newWorld(t, nil, 0, 0)
	c, d := w.client(1, nil)
	conn, err := dial(c, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := echo(conn, "hello", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(w.from) != 1 || w.from[0] != d.ID {
		t.Fatalf("the relay was told %v", w.from)
	}
	// Neither side may leave anything visible to other programs.
	if after := must(net.Interfaces()); !reflect.DeepEqual(before, after) {
		t.Fatalf("network interfaces changed: %v -> %v", before, after)
	}
}

// A wrong shared secret must not be enough, even with the right key pair.
func TestSharedSecretIsNeeded(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	c, _ := w.client(1, func(c *ClientConfig) { c.Shared = NewSharedKey() })
	if conn, err := dial(c, 2*time.Second); err == nil {
		conn.Close()
		t.Fatal("connected with a wrong shared secret")
	}
}

func TestIsolation(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	cfgA, a := w.config(1)
	cfgB, b := w.config(2)
	w.accept(a, b)
	evil, _ := w.evilDevice(cfgA)
	victim, _ := w.evilDevice(cfgB) // sees everything that would arrive at another device

	// Both tunnels are up, and the one allowed thing works.
	wait := func(r *rawTun, src netip.Addr) {
		t.Helper()
		for range 50 {
			r.out <- tcpPacket(src, serverInner, 1111, relayPort, 0x02)
			time.Sleep(50 * time.Millisecond)
			if len(r.take()) > 0 {
				// End the half-open connection, or its repeated answers would look like leaks.
				rst := tcpPacket(src, serverInner, 1111, relayPort, 0x04)
				binary.BigEndian.PutUint32(rst[44:], 1001)
				binary.BigEndian.PutUint16(rst[56:], 0)
				binary.BigEndian.PutUint16(rst[56:], sum(rst[40:], pseudo(src, serverInner, protoTCP, 20)))
				r.out <- rst
				return
			}
		}
		t.Fatal("the relay's port doesn't answer")
	}
	wait(evil, a.Addr)
	wait(victim, b.Addr)
	time.Sleep(1500 * time.Millisecond)
	evil.take()
	victim.take()

	v4a, v4s := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")
	host := netip.MustParseAddr("fe80::1")
	fragment := ip6(a.Addr, serverInner, 44, append([]byte{6, 0, 0, 1, 0, 0, 0, 7}, tcpPacket(a.Addr, serverInner, 5, relayPort, 2)[40:]...))
	options := ip6(a.Addr, serverInner, 0, append([]byte{6, 0, 1, 4, 0, 0, 0, 0}, tcpPacket(a.Addr, serverInner, 5, relayPort, 2)[40:]...))
	routing := ip6(a.Addr, serverInner, 43, append(append([]byte{6, 2, 0, 1, 0, 0, 0, 0}, b.Addr.AsSlice()...), tcpPacket(a.Addr, serverInner, 5, relayPort, 2)[40:]...))
	inner := tcpPacket(a.Addr, b.Addr, 5, 6, 2)
	cases := map[string][]byte{
		"other device, TCP":                  tcpPacket(a.Addr, b.Addr, 5, relayPort, 2),
		"other device, UDP":                  udpPacket(a.Addr, b.Addr, 5, 6, "x"),
		"other device, ping":                 ping(a.Addr, b.Addr),
		"other device with forged source":    tcpPacket(serverInner, b.Addr, relayPort, 6, 2),
		"relay as another device":            tcpPacket(b.Addr, serverInner, 7, relayPort, 2),
		"relay as itself":                    tcpPacket(serverInner, serverInner, 7, relayPort, 2),
		"relay from loopback":                tcpPacket(netip.IPv6Loopback(), serverInner, 7, relayPort, 2),
		"relay from nowhere":                 tcpPacket(netip.IPv6Unspecified(), serverInner, 7, relayPort, 2),
		"relay, ping":                        ping(a.Addr, serverInner),
		"relay, UDP on another port":         udpPacket(a.Addr, serverInner, 5, relayPort+1, "x"),
		"relay as fragment":                  fragment,
		"relay behind an option header":      options,
		"relay with routing to another":      routing,
		"packet in a packet":                 ip6(a.Addr, serverInner, 41, inner),
		"server's loopback":                  tcpPacket(a.Addr, netip.IPv6Loopback(), 5, relayPort, 2),
		"server's loopback, IPv4 in IPv6":    tcpPacket(a.Addr, netip.MustParseAddr("::ffff:127.0.0.1"), 5, relayPort, 2),
		"link-local":                         tcpPacket(a.Addr, host, 5, relayPort, 2),
		"everybody (multicast)":              ping(a.Addr, netip.MustParseAddr("ff02::1")),
		"internet IPv6":                      tcpPacket(a.Addr, netip.MustParseAddr("2001:db8::1"), 5, 443, 2),
		"IPv4 to the server":                 tcpPacket(v4a, v4s, 5, relayPort, 2),
		"IPv4 loopback":                      tcpPacket(v4a, netip.MustParseAddr("127.0.0.1"), 5, relayPort, 2),
		"IPv4 internet":                      ping(v4a, netip.MustParseAddr("192.0.2.1")),
		"length field too small":             func() []byte { p := tcpPacket(a.Addr, serverInner, 5, relayPort, 2); p[5] = 8; return p }(),
		"length field too large":             func() []byte { p := tcpPacket(a.Addr, serverInner, 5, relayPort, 2); p[4] = 9; return p }(),
		"only a header":                      ip6(a.Addr, serverInner, 6, nil),
		"other device, ICMP error (forged)":  ip6(a.Addr, b.Addr, 58, append([]byte{1, 0, 0, 0, 0, 0, 0, 0}, inner...)),
		"relay, ICMP error":                  ip6(a.Addr, serverInner, 58, append([]byte{2, 0, 0, 0, 0, 0, 5, 0}, inner...)),
		"router advertisement to the server": ip6(a.Addr, serverInner, 58, []byte{134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0}),
	}
	for name, p := range cases {
		evil.out <- p
		time.Sleep(30 * time.Millisecond)
		if g := evil.take(); len(g) != 0 {
			t.Errorf("%s: got %d answers, first %x", name, len(g), g[0])
		}
		if g := victim.take(); len(g) != 0 {
			t.Errorf("%s: %d packets arrived at another device", name, len(g))
		}
	}

	// Every port, one packet each.
	for p := 1; p < 65536; p++ {
		evil.out <- tcpPacket(a.Addr, serverInner, 40000, uint16(p), 0x02)
		if p%64 == 0 {
			time.Sleep(time.Millisecond) // slower than the queues, so that nothing gets lost
		}
	}
	time.Sleep(500 * time.Millisecond)
	open := map[uint16]bool{}
	answers := evil.take()
	for _, g := range answers {
		open[uint16(g[40])<<8|uint16(g[41])] = true
	}
	if len(open) != 1 || !open[relayPort] {
		t.Fatalf("ports that answer: %v", open)
	}
	if g := victim.take(); len(g) != 0 {
		t.Fatalf("%d packets arrived at another device", len(g))
	}
	t.Logf("%d forged packets and 65535 ports: only port %d answers (%d packets). Filter: %+v", len(cases), relayPort, len(answers), w.srv.Counters())
}

// The numbers belong in the README: what a stranger can get out of the open port.
func TestStrangersGetNoAnswer(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	answers := func() uint64 { time.Sleep(300 * time.Millisecond); return w.net.Stats().Down }

	// Doesn't know the server's public key.
	u := must(net.Dial("udp", w.net.Addr().String()))
	defer u.Close()
	for _, p := range [][]byte{{}, []byte("GET / HTTP/1.1\r\n\r\n"), append([]byte{1, 0, 0, 0}, make([]byte, 144)...),
		append([]byte{2, 0, 0, 0}, make([]byte, 88)...), append([]byte{3, 0, 0, 0}, make([]byte, 60)...),
		append([]byte{4, 0, 0, 0}, make([]byte, 60)...), make([]byte, 1400)} {
		u.Write(p)
	}
	if n := answers(); n != 0 {
		t.Fatalf("%d answers to garbage", n)
	}

	// Knows the public key, but its own key was never accepted.
	cfg, d := w.config(9)
	c := must(NewClient(cfg))
	defer c.Close()
	if _, err := dial(c, 2*time.Second); err == nil {
		t.Fatal("unknown key connected")
	}
	if n := answers(); n != 0 {
		t.Fatalf("%d answers to an unknown key", n)
	}
	w.accept(d)
	if err := c.Reconnect(); err != nil {
		t.Fatal(err)
	}
	conn, err := dial(c, 8*time.Second)
	if err != nil {
		t.Fatalf("after acceptance: %v", err)
	}
	conn.Close()
}

// Under a flood WireGuard answers with a cookie, but only to somebody who knows the
// server's public key.
func TestFloodAnswers(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	flood := func(server Key) uint64 {
		before := w.net.Stats().Down
		// Handshakes of keys that were never accepted, made by real WireGuard code.
		var packets [][]byte
		for range 64 {
			cfg, _ := w.config(1)
			cfg.Settings.Server = server
			catch := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
			cfg.At = catch.LocalAddr().(*net.UDPAddr).AddrPort()
			_, d := w.evilDevice(cfg)
			d.LookupPeer(device.NoisePublicKey(server)).SendHandshakeInitiation(false)
			b := make([]byte, 2048)
			catch.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := catch.Read(b)
			if err != nil {
				t.Fatal(err)
			}
			packets = append(packets, b[:n])
			catch.Close()
			d.Close()
		}
		u := must(net.Dial("udp", w.net.Addr().String()))
		defer u.Close()
		for i := range 20000 {
			u.Write(packets[i%len(packets)])
		}
		time.Sleep(500 * time.Millisecond)
		return w.net.Stats().Down - before
	}
	other := NewPrivateKey().Public()
	if n := flood(other); n != 0 {
		t.Fatalf("%d answers although the public key was wrong", n)
	}
	t.Logf("20000 handshakes of unknown keys that know the server's public key: %d answers (cookies)", flood(w.private.Public()))
}

func TestRemovedDeviceIsCut(t *testing.T) {
	w := newWorld(t, nil, 40*time.Millisecond, 0)
	c, d := w.client(1, nil)
	other, _ := w.client(2, nil)
	conn := must(dial(c, 5*time.Second))
	keep := must(dial(other, 5*time.Second))
	if err := echo(conn, "before", 3*time.Second); err != nil {
		t.Fatal(err)
	}
	// Under load, so that packets are on their way in every queue.
	go func() {
		b := make([]byte, 16<<10)
		for {
			if _, err := conn.Write(b); err != nil {
				return
			}
		}
	}()
	go io.Copy(io.Discard, conn)
	time.Sleep(500 * time.Millisecond)

	start := time.Now()
	w.remove(d)
	took := time.Since(start)
	in, out := w.srv.Counters().In, w.bind.Sent.Load()
	time.Sleep(time.Second)
	in, out = w.srv.Counters().In-in, w.bind.Sent.Load()-out
	// The other device is idle, so everything counted here belongs to the removed one.
	t.Logf("Removing took %v; in the second after it %d packets came in, %d datagrams were sent", took, in, out)
	if took > time.Second || in > 0 || out > 0 {
		t.Error("the removed device was still served")
	}
	if _, err := dial(c, 2*time.Second); err == nil {
		t.Error("the removed device connected again")
	}
	if err := echo(keep, "still here", 3*time.Second); err != nil {
		t.Errorf("the other device was disturbed: %v", err)
	}
}

func TestConnectionLimitPerDevice(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	c, _ := w.client(1, nil)
	other, _ := w.client(2, nil)
	var open []net.Conn
	for range maxConns + 5 {
		if conn, err := dial(c, 2*time.Second); err == nil {
			open = append(open, conn)
		}
	}
	if len(open) != maxConns {
		t.Fatalf("%d connections open, the limit is %d", len(open), maxConns)
	}
	if conn, err := dial(other, 2*time.Second); err != nil {
		t.Fatalf("another device was disturbed: %v", err)
	} else {
		conn.Close()
	}
	open[0].Close()
	time.Sleep(300 * time.Millisecond)
	if conn, err := dial(c, 2*time.Second); err != nil {
		t.Fatalf("no new connection after one was closed: %v", err)
	} else {
		conn.Close()
	}
}

func TestRoaming(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	// Only Linux passes packets between different loopback addresses. Elsewhere only the
	// port changes, which is the same thing for WireGuard.
	from := []string{"127.0.0.1", "127.0.0.1", "127.0.0.1"}
	if runtime.GOOS == "linux" {
		from = []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}
	}
	i := 0
	cfg, d := w.config(1)
	cfg.At = w.sock.LocalAddr().(*net.UDPAddr).AddrPort() // directly, so the server sees the addresses
	bind := NewDialBind(cfg.At)
	bind.From = func() *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(from[i])} }
	cfg.Bind = bind
	w.accept(d)
	c := must(NewClient(cfg))
	defer c.Close()
	conn := must(dial(c, 5*time.Second))
	for i = range from {
		if i > 0 {
			// WireGuard ignores a second handshake within 20 ms as a flood, and then the
			// next one comes only after 5 s.
			time.Sleep(50 * time.Millisecond)
		}
		start := time.Now()
		if i > 0 {
			if err := c.Reconnect(); err != nil {
				t.Fatal(err)
			}
		}
		if err := echo(conn, "same connection", 5*time.Second); err != nil {
			t.Fatalf("address %d: %v", i, err)
		}
		p := must(peerStates(w.srv.dev))[d.Public]
		if p.Endpoint != bind.LocalAddr().String() {
			t.Fatalf("server sees %s, device uses %s", p.Endpoint, bind.LocalAddr())
		}
		t.Logf("device at %s: the same connection works after %v", p.Endpoint, time.Since(start).Round(100*time.Microsecond))
	}
}

// Sleep, seen from WireGuard: the device still has keys that the server has deleted.
func TestWakeUp(t *testing.T) {
	measure := func(reconnect bool) time.Duration {
		w := newWorld(t, nil, 40*time.Millisecond, 0)
		c, d := w.client(1, func(c *ClientConfig) { c.unwatched = true })
		conn := must(dial(c, 5*time.Second))
		if err := echo(conn, "before", 3*time.Second); err != nil {
			t.Fatal(err)
		}
		p := w.srv.dev.LookupPeer(device.NoisePublicKey(d.Public))
		p.ZeroAndFlushAll()
		start := time.Now()
		if reconnect {
			if err := c.Reconnect(); err != nil {
				t.Fatal(err)
			}
		}
		if err := echo(conn, "after", 40*time.Second); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	t.Logf("server has deleted the keys: with Reconnect %v", measure(true).Round(time.Millisecond))
	if testing.Short() {
		return
	}
	t.Logf("server has deleted the keys: WireGuard alone %v", measure(false).Round(time.Millisecond))
}

func TestBlockedNetwork(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	w.net.Blocked.Store(true)
	c, _ := w.client(1, func(c *ClientConfig) { c.SilentAfter = 2 * time.Second })
	if _, err := dial(c, 3*time.Second); err == nil {
		t.Fatal("connected although everything is lost")
	}
	if !c.Handshake().IsZero() {
		t.Fatal("handshake although everything is lost")
	}
	w.net.Blocked.Store(false)
	start := time.Now()
	conn, err := dial(c, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("connected %v after the network let UDP through", time.Since(start).Round(10*time.Millisecond))

	// Blocked in the middle of a connection, for example a change of Wi-Fi.
	w.net.Blocked.Store(true)
	time.Sleep(5 * time.Second)
	w.net.Blocked.Store(false)
	start = time.Now()
	if err := echo(conn, "again", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Logf("the same connection works %v after 5 s without network", time.Since(start).Round(10*time.Millisecond))
}

// The server is restarted: same key, same port, no memory of the device's session.
func TestServerRestart(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	c, d := w.client(1, func(c *ClientConfig) { c.SilentAfter = 3 * time.Second })
	conn := must(dial(c, 5*time.Second))
	if err := echo(conn, "before", 3*time.Second); err != nil {
		t.Fatal(err)
	}
	addr := w.sock.LocalAddr().(*net.UDPAddr)
	w.srv.Close()
	w.sock.Close()
	time.Sleep(time.Second)
	sock := must(net.ListenUDP("udp4", addr))
	defer sock.Close()
	srv := must(NewServer(ServerConfig{Private: w.private, Bind: NewSocketBind(sock), Addr: serverInner, Port: relayPort,
		Handle: func(_ text.ID, c net.Conn) { io.Copy(c, c) }}))
	defer srv.Close()
	if err := srv.SetDevices([]Device{d}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		n, err := dial(c, 2*time.Second)
		if err == nil {
			n.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
	}
	t.Logf("new connection %v after the server was back", time.Since(start).Round(10*time.Millisecond))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("old"))
	if _, err := conn.Read(make([]byte, 3)); err == nil {
		t.Fatal("a connection of the old server still works")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the old connection hangs instead of ending")
	}
}

// Closing while data flows. A panic there would end the whole agent.
func TestCloseUnderLoad(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	for i := range byte(40) {
		cfg, d := w.config(i + 1)
		w.accept(d)
		c := must(NewClient(cfg))
		conn := must(dial(c, 5*time.Second))
		for range 2 {
			go func() {
				b := make([]byte, 32<<10)
				for {
					if _, err := conn.Write(b); err != nil {
						return
					}
				}
			}()
		}
		go io.Copy(io.Discard, conn)
		time.Sleep(20 * time.Millisecond)
		done := make(chan struct{})
		go func() { c.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("closing hangs")
		}
	}
}

// A connection must not stop because of losses, whether it always has something to send or
// only a little 30 times a second. Too much for a desktop PC in use, so these run only when
// asked for: LOSS_TEST=1, and not with the race detector, which is ten times slower.
func TestNoHangWithLoss(t *testing.T) { lossTest(t, 0, 0, 5*time.Second) }

func TestNoPauseOfThinStream(t *testing.T) {
	lossTest(t, 40*time.Millisecond, 2600, 2500*time.Millisecond)
}

func lossTest(t *testing.T, rtt time.Duration, thin int, limit time.Duration) {
	if os.Getenv("LOSS_TEST") == "" {
		t.Skip("set LOSS_TEST=1")
	}
	type stream struct {
		n    atomic.Uint64
		last uint64
		at   time.Time
	}
	perDevice := 1
	if thin > 0 {
		perDevice = 8 // the fault needs unlucky losses, so it takes many streams to see it
	}
	var mu sync.Mutex
	var streams []*stream
	w := newWorld(t, func(c *ServerConfig) {
		c.Handle = func(_ text.ID, c net.Conn) {
			s := &stream{at: time.Now()}
			mu.Lock()
			streams = append(streams, s)
			mu.Unlock()
			b := make([]byte, 64<<10)
			for {
				n, err := c.Read(b)
				if err != nil {
					return
				}
				s.n.Add(uint64(n))
			}
		}
	}, rtt, 0.01)
	var clients []*Client
	for i := range 25 {
		c, _ := w.client(byte(i+1), nil)
		clients = append(clients, c)
	}
	for i := range len(clients) * perDevice {
		conn := must(dial(clients[i%len(clients)], 10*time.Second))
		go func() {
			b := make([]byte, 64<<10)
			if thin > 0 {
				b = b[:thin]
			}
			for {
				if _, err := conn.Write(b); err != nil {
					return
				}
				if thin > 0 {
					time.Sleep(33 * time.Millisecond)
				}
			}
		}()
	}
	longest := time.Duration(0)
	for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		for _, s := range streams {
			if n := s.n.Load(); n != s.last {
				s.last, s.at = n, time.Now()
			}
			longest = max(longest, time.Since(s.at))
		}
		mu.Unlock()
	}
	t.Logf("longest time without progress: %v", longest)
	if longest > limit {
		t.Error("a connection stands still")
	}
}

func FuzzFilter(f *testing.F) {
	a := inner(1)
	f.Add(tcpPacket(a, serverInner, 5, relayPort, 2))
	f.Add(udpPacket(a, serverInner, 5, relayPort, "x"))
	f.Add(ping(a, serverInner))
	rule := filter{local: serverInner, localPort: relayPort}
	f.Fuzz(func(t *testing.T, p []byte) {
		if rule.allow(p, true) {
			if p[6] != protoTCP || netip.AddrFrom16([16]byte(p[24:40])) != serverInner || int(p[42])<<8|int(p[43]) != relayPort {
				t.Fatalf("passed: %x", p)
			}
		}
	})
}
