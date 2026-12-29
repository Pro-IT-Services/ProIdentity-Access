package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"proidentity/remote/text"
)

func TestFilter(t *testing.T) {
	a, b := inner(1), inner(2)
	sctp := tcpPacket(a, serverInner, 5, relayPort, 2) // has its ports at the same place
	sctp[6] = 132
	short, long := tcpPacket(a, serverInner, 5, relayPort, 2), tcpPacket(a, serverInner, 5, relayPort, 2)
	short[5]--
	long[5]++
	server := filter{local: serverInner, localPort: relayPort}
	client := filter{local: a, remote: serverInner, remotePort: relayPort, acceptsNothing: true}
	for name, c := range map[string]struct {
		f       filter
		inbound bool
		packet  []byte
		want    bool
	}{
		"server: a new connection":                    {server, true, tcpPacket(a, serverInner, 5, relayPort, 2), true},
		"server: a datagram":                          {server, true, udpPacket(a, serverInner, 5, relayPort, "x"), false},
		"server: another protocol":                    {server, true, sctp, false},
		"server: shorter than it says":                {server, true, long, false},
		"server: longer than it says":                 {server, true, short, false},
		"server: half a TCP header":                   {server, true, ip6(a, serverInner, protoTCP, tcpPacket(a, serverInner, 5, relayPort, 2)[40:52]), false},
		"server: IPv4 with the same bytes":            {server, true, func() []byte { p := tcpPacket(a, serverInner, 5, relayPort, 2); p[0] = 0x45; return p }(), false},
		"server: another port":                        {server, true, tcpPacket(a, serverInner, 5, 22, 2), false},
		"server: another address":                     {server, true, tcpPacket(a, b, 5, relayPort, 2), false},
		"server: its answer":                          {server, false, tcpPacket(serverInner, a, relayPort, 5, 0x12), true},
		"server: from another port of its own":        {server, false, tcpPacket(serverInner, a, 40000, 5, 2), false},
		"server: from an address that isn't its own":  {server, false, tcpPacket(b, a, relayPort, 5, 2), false},
		"server: its ping":                            {server, false, ping(serverInner, a), false},
		"device: an answer of the relay":              {client, true, tcpPacket(serverInner, a, relayPort, 5, 0x12), true},
		"device: a datagram of the relay":             {client, true, udpPacket(serverInner, a, relayPort, 5, "x"), false},
		"device: a new connection from the relay":     {client, true, tcpPacket(serverInner, a, relayPort, 5, 2), false},
		"device: an answer from another inner sender": {client, true, tcpPacket(b, a, relayPort, 5, 0x12), false},
		"device: from another port of the server":     {client, true, tcpPacket(serverInner, a, 22, 5, 0x12), false},
		"device: for somebody else":                   {client, true, tcpPacket(serverInner, b, relayPort, 5, 0x12), false},
		"device: its own connection":                  {client, false, tcpPacket(a, serverInner, 5, relayPort, 2), true},
		"device: to somebody else":                    {client, false, tcpPacket(a, b, 5, relayPort, 2), false},
		"device: with another sender":                 {client, false, tcpPacket(b, serverInner, 5, relayPort, 2), false},
	} {
		if got := c.f.allow(c.packet, c.inbound); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The other way round: a hacked server must not reach anything on a device.
func TestDeviceAnswersNoNewConnection(t *testing.T) {
	sock := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	defer sock.Close()
	server, priv, shared := NewPrivateKey(), NewPrivateKey(), NewSharedKey()
	raw := newRawTun()
	d := device.NewDevice(raw, NewSocketBind(sock), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer d.Close()
	if err := errors.Join(d.IpcSet("private_key="+server.hex()+"\npublic_key="+priv.Public().hex()+
		"\npreshared_key="+shared.hex()+"\nallowed_ip=::/0\n"), d.Up()); err != nil {
		t.Fatal(err)
	}
	c := must(NewClient(ClientConfig{At: sock.LocalAddr().(*net.UDPAddr).AddrPort(), Settings: Settings{Private: priv, Shared: shared,
		Addr: inner(1), Server: server.Public(), Relay: netip.AddrPortFrom(serverInner, relayPort)}}))
	defer c.Close()

	// The device's own connection arrives, so everything else would, too.
	go dial(c, 2*time.Second)
	for deadline := time.Now().Add(5 * time.Second); len(raw.take()) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no tunnel")
		}
	}
	time.Sleep(2500 * time.Millisecond) // until the device has given up
	raw.take()
	for _, p := range [][]byte{
		tcpPacket(serverInner, inner(1), relayPort, 7443, 2),
		tcpPacket(serverInner, inner(1), 5, 22, 2),
		udpPacket(serverInner, inner(1), relayPort, 53, "x"),
		udpPacket(serverInner, inner(1), 5, relayPort, "x"),
		ping(serverInner, inner(1)),
	} {
		raw.out <- p
	}
	time.Sleep(500 * time.Millisecond)
	if got := raw.take(); len(got) != 0 {
		t.Errorf("%d answers, first %x", len(got), got[0])
	}
}

// A hacked relay can make the tunnel program send, but only from the relay's port.
func TestServerOpensNothingToADevice(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	cfg, d := w.config(1)
	w.accept(d)
	evil, _ := w.evilDevice(cfg)
	evil.out <- tcpPacket(d.Addr, serverInner, 9, relayPort, 0x10) // brings the tunnel up, and gets one refusal
	for deadline := time.Now().Add(5 * time.Second); len(evil.take()) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no tunnel")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = gonet.DialContextTCP(ctx, w.srv.mem.stack, fullAddr(netip.AddrPortFrom(d.Addr, 22)), ipv6.ProtocolNumber)
	if got := evil.take(); len(got) != 0 {
		t.Errorf("%d packets reached the device, first %x", len(got), got[0])
	}
}

// gVisor's own settings make connections stand still. LOSS_TEST=1 shows it, this is quick.
func TestSettingsOfTCP(t *testing.T) {
	m := must(newMemStack(serverInner, filter{}, serverSend, serverReceive))
	defer m.Close()
	var (
		sack       tcpip.TCPSACKEnabled
		recovery   tcpip.TCPRecovery
		congestion tcpip.CongestionControlOption
		longest    tcpip.TCPMaxRTOOption
		repeats    tcpip.TCPMaxRetriesOption
		send       tcpip.TCPSendBufferSizeRangeOption
		receive    tcpip.TCPReceiveBufferSizeRangeOption
	)
	for _, o := range []tcpip.GettableTransportProtocolOption{&sack, &recovery, &congestion, &longest, &repeats, &send, &receive} {
		if err := m.stack.TransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			t.Fatalf("%T: %v", o, err)
		}
	}
	if !sack || recovery != 0 || congestion != "reno" || time.Duration(longest) != time.Second || repeats != 120 ||
		send.Max > 256<<10 || send.Default != send.Max || receive.Max > 512<<10 || receive.Default != receive.Max {
		t.Error(sack, recovery, congestion, longest, repeats, send, receive)
	}
}

func liveMB() float64 {
	runtime.GC()
	runtime.GC()
	return float64(liveMemory()) / (1 << 20)
}

// flood opens all connections a device may have. Nobody takes what they send, neither here
// nor there.
func flood(c *Client) (open int) {
	for range maxConns {
		conn, err := dial(c, 5*time.Second)
		if err != nil {
			continue
		}
		open++
		go func() {
			b := make([]byte, 16<<10)
			for {
				if _, err := conn.Write(b); err != nil {
					return
				}
			}
		}()
	}
	return open
}

// stuck is a relay that takes nothing and sends as much as it can.
func stuck(_ text.ID, c net.Conn) {
	b := make([]byte, 32<<10) // the program has two buffers for each connection
	for {
		if _, err := c.Write(b[:16<<10]); err != nil {
			return
		}
	}
}

func TestMemoryOfADevice(t *testing.T) {
	w := newWorld(t, func(c *ServerConfig) { c.Handle = stuck }, 0, 0)
	var clients []*Client
	const n = 4
	for i := range byte(n) {
		c, _ := w.client(i+1, nil)
		must(dial(c, 5*time.Second)).Close() // what the bad line of the test needs isn't the server's
		clients = append(clients, c)
	}
	time.Sleep(300 * time.Millisecond)
	before := liveMB()
	for _, c := range clients {
		if got := flood(c); got != maxConns {
			t.Fatalf("%d connections", got)
		}
	}
	time.Sleep(4 * time.Second)
	for _, c := range clients { // what is left belongs to the server
		c.dev.Close()
		for _, e := range c.mem.stack.RegisteredEndpoints() {
			e.Abort()
		}
	}
	time.Sleep(300 * time.Millisecond)
	clients = nil
	each := (liveMB() - before) / n
	t.Logf("one device with %d connections that nobody reads: %.1f MB", maxConns, each)
	if each > 16 {
		t.Error("more than 16 MB")
	}
}

// Several hacked devices together: the ones that use most lose their connections, the
// others go on.
func TestMemoryOfAll(t *testing.T) {
	const limit = 100
	w := newWorld(t, func(c *ServerConfig) {
		c.Memory = limit << 20
		c.Handle = func(id text.ID, c net.Conn) {
			if id == (text.ID{9}) {
				b := make([]byte, 100)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					c.Write(b[:n])
				}
			}
			stuck(id, c)
		}
	}, 0, 0)
	honest, _ := w.client(9, nil)
	conn := must(dial(honest, 5*time.Second))
	most := 0.0
	stop := time.After(10 * time.Second)
	for i := range byte(6) { // with their own sides in this process, far more than the limit
		c, _ := w.client(i+1, nil)
		flood(c)
	}
	for loop := true; loop; time.Sleep(500 * time.Millisecond) {
		select {
		case <-stop:
			loop = false
		default:
		}
		most = max(most, liveMB())
		if err := echo(conn, "still here", 3*time.Second); err != nil {
			t.Fatalf("the honest device: %v", err)
		}
	}
	end := liveMB()
	t.Logf("at most %.0f MB, at the end %.0f MB, limit %d MB", most, end, limit)
	if end > limit {
		t.Error("nobody lost anything")
	}
}

func TestSetDevices(t *testing.T) {
	w := newWorld(t, nil, 0, 0)
	c, a := w.client(1, nil)
	conn := must(dial(c, 5*time.Second))
	_, b := w.config(2)
	set := func(want string, d ...Device) {
		t.Helper()
		if err := w.srv.SetDevices(d); (err == nil) != (want == "") {
			t.Errorf("%s: %v", want, err)
		}
	}
	set("", a, b)
	if err := echo(conn, "same connection", 3*time.Second); err != nil {
		t.Errorf("a device that stayed as it was: %v", err)
	}
	change := func(f func(*Device)) Device { d := b; f(&d); return d }
	set("no shared secret", a, change(func(d *Device) { d.Shared = Key{} }))
	set("the relay's address", a, change(func(d *Device) { d.Addr = serverInner }))
	set("an IPv4 address", a, change(func(d *Device) { d.Addr = netip.MustParseAddr("10.0.0.1") }))
	set("no address", a, change(func(d *Device) { d.Addr = netip.Addr{} }))
	set("the address of another device", a, change(func(d *Device) { d.Addr = a.Addr }))
	set("the ID of another device", a, change(func(d *Device) { d.ID = a.ID }))
	set("the key of another device", a, change(func(d *Device) { d.Public = a.Public }))
	if err := echo(conn, "same connection", 3*time.Second); err != nil {
		t.Errorf("after refused devices: %v", err)
	}
	// A new device may have the address of one that goes at the same time.
	set("", change(func(d *Device) { d.Addr = a.Addr }))
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte("x"))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("a device that isn't in the list any more is still served")
	}
}

// Whoever holds a connection of a removed device is woken up, or it would stay for good.
func TestRemovingEndsOpenConnections(t *testing.T) {
	ended := make(chan struct{})
	w := newWorld(t, func(c *ServerConfig) {
		c.Handle = func(_ text.ID, c net.Conn) { c.Read(make([]byte, 1)); close(ended) }
	}, 0, 0)
	c, d := w.client(1, nil)
	must(dial(c, 5*time.Second))
	time.Sleep(100 * time.Millisecond)
	w.remove(d)
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Error("the relay still waits for a removed device")
	}
}
