package program

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/local"
	"proidentity/remote/local/fakecontrol"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

func TestMain(m *testing.M) {
	if run := os.Getenv("RUN"); run != "" {
		if os.Getenv("NO_SANDBOX") != "" {
			fakecontrol.NoSandbox()
		}
		if err := Run(run); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

var relayAt = netip.MustParseAddrPort("[fd70:6900::1]:7443")

type device struct {
	tunnel.Device
	private tunnel.Key
}

func newDevice(n byte) device {
	p := tunnel.NewPrivateKey()
	a := relayAt.Addr().As16()
	a[8], a[15] = 1, n
	return device{tunnel.Device{ID: text.ID{n}, Public: p.Public(), Shared: tunnel.NewSharedKey(), Addr: netip.AddrFrom16(a)}, p}
}

func (d device) connect(t *testing.T, server tunnel.Key, at netip.AddrPort) *tunnel.Client {
	t.Helper()
	c, err := tunnel.NewClient(tunnel.ClientConfig{At: at, Settings: tunnel.Settings{Private: d.private, Shared: d.Shared, Addr: d.Addr,
		Server: server.Public(), Relay: relayAt}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func dial(t *testing.T, c *tunnel.Client, wait time.Duration) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return c.DialContext(ctx)
}

// says sends a text over a connection and expects it back.
func says(c net.Conn, text string) error {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, text); err != nil {
		return err
	}
	b := make([]byte, len(text))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != text {
		return fmt.Errorf("%q came back: %w", b, err)
	}
	return nil
}

// standIn is a relay that answers with the name of the device in front.
func standIn(t *testing.T, run string) {
	t.Helper()
	streams, err := local.ListenAny("unix", local.RelayPath(run))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { streams.Close() })
	go func() {
		for {
			c, err := streams.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if id, err := local.ReadHeader(c); err == nil {
					fmt.Fprintf(c, "device %d", id[0])
					io.Copy(c, c)
				}
			}()
		}
	}()
}

func openPort(t *testing.T) (int, local.Socket) {
	t.Helper()
	fd, err := local.Open(local.Socket{Net: "udp", Addr: netip.MustParseAddrPort("127.0.0.1:0")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	s, err := local.Check(fd)
	if err != nil {
		t.Fatal(err)
	}
	return fd, s
}

func greeting(t *testing.T, c *tunnel.Client, want string) net.Conn {
	t.Helper()
	conn, err := dial(t, c, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(want))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != want {
		t.Fatalf("%q: %v", b, err)
	}
	return conn
}

func TestTunnel(t *testing.T) {
	c := fakecontrol.Start(t, fakecontrol.TunnelUser)
	if m, fds := c.Hello(); len(fds) != 0 || len(m.Sockets) != 0 || m.Build == "" {
		t.Error("a program that has just started holds nothing:", m)
	}
	if !c.Locked() {
		t.Error("it hasn't locked itself before it got anything")
	}
	standIn(t, c.Run)
	key := tunnel.NewPrivateKey()
	fd, s := openPort(t)
	a, b := newDevice(1), newDevice(2)
	c.Say(local.Message{Do: "hello"})
	c.Say(local.Message{Do: "key", Key: &local.Key{Private: key, Addr: relayAt.String()}})
	if m := c.Say(local.Message{Do: "listen", Sockets: []local.Socket{s}}, fd); !slices.Equal(m.Sockets, []local.Socket{s}) {
		t.Fatal(m)
	}
	c.Say(local.Message{Do: "devices", Devices: []tunnel.Device{a.Device, b.Device}})

	ca, cb := a.connect(t, key, s.Addr), b.connect(t, key, s.Addr)
	conn := greeting(t, ca, "device 1")
	greeting(t, cb, "device 2")
	if err := says(conn, "hello"); err != nil {
		t.Error(err)
	}
	// Control has started again. It gets the port back, and nothing ends.
	c.Conn.Close()
	m, fds := c.Hello()
	defer local.CloseAll(fds)
	if len(fds) != 1 || !slices.Equal(m.Sockets, []local.Socket{s}) {
		t.Fatal("the port doesn't come back:", m)
	}
	if again, err := local.Check(fds[0]); err != nil || again != s {
		t.Error(again, err)
	}
	c.Say(local.Message{Do: "key", Key: &local.Key{Private: key, Addr: relayAt.String()}})
	extra, _ := openPort(t)
	c.Say(local.Message{Do: "listen", Sockets: []local.Socket{s}}, extra) // it has one already
	c.Say(local.Message{Do: "devices", Devices: []tunnel.Device{a.Device, b.Device}})
	if err := says(conn, "still the same connection"); err != nil {
		t.Error(err)
	}
	if m := c.Say(local.Message{Do: "hello"}); len(m.States) != 2 || m.States[0].Handshake.IsZero() || m.States[0].Conns+m.States[1].Conns != 2 {
		t.Error("state:", m.States)
	}

	// Idle: the port is closed, the keys are gone, and it goes on afterwards.
	if m := c.Say(local.Message{Do: "idle"}); len(m.Sockets)+len(m.States) != 0 {
		t.Error("after idle:", m)
	}
	conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	conn.Write([]byte("x"))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the connection goes on after idle")
	}
	fd, s = openPort(t)
	if err := c.Conn.Send(local.Message{Do: "listen", Sockets: []local.Socket{s}}, fd); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Conn.Receive(); err == nil {
		t.Error("it opens its port without a key, or with the one from before idle")
	}
	c.Hello()
	other := tunnel.NewPrivateKey()
	c.Say(local.Message{Do: "key", Key: &local.Key{Private: other, Addr: relayAt.String()}})
	c.Say(local.Message{Do: "listen", Sockets: []local.Socket{s}}, fd)
	c.Say(local.Message{Do: "devices", Devices: []tunnel.Device{a.Device}})
	greeting(t, a.connect(t, other, s.Addr), "device 1")
	// A new key closes the port: Control opens another one for it.
	if m := c.Say(local.Message{Do: "key", Key: &local.Key{Private: key, Addr: relayAt.String()}}); len(m.Sockets) != 0 {
		t.Error("a new key on the old port")
	}

	if err := c.Conn.Send(local.Message{Do: "restart"}); err != nil {
		t.Fatal(err)
	}
	if code := c.Ended(); code != 0 {
		t.Error("exit code", code)
	}
}

// In Docker it opens its port itself, but only when Control says so, and then it is locked.
func TestTunnelInAContainer(t *testing.T) {
	free, s := openPort(t)
	unix.Close(free)
	c := fakecontrol.Start(t, fakecontrol.TunnelUser, "PROIDENTITY_TUNNEL_LISTEN="+s.Addr.String())
	c.Hello()
	own := []local.Socket{{Net: "udp", Own: true}}
	c.Say(local.Message{Do: "hello"})
	if m := c.Say(local.Message{Do: "idle"}); len(m.Sockets) != 0 { // it stays, or it would start again for ever
		t.Error(m)
	}
	if fd, err := local.Open(s); err != nil {
		t.Error("its port is open before Control has said so")
	} else {
		unix.Close(fd)
	}
	key := tunnel.NewPrivateKey()
	c.Say(local.Message{Do: "key", Key: &local.Key{Private: key, Addr: relayAt.String()}})
	if m := c.Say(local.Message{Do: "listen", Sockets: own}); !slices.Equal(m.Sockets, own) {
		t.Fatal(m)
	}
	if !c.Locked() {
		t.Error("its port is open, and it hasn't locked itself")
	}
	standIn(t, c.Run)
	d := newDevice(1)
	c.Say(local.Message{Do: "devices", Devices: []tunnel.Device{d.Device}})
	greeting(t, d.connect(t, key, s.Addr), "device 1")

	c.Conn.Close()
	if m, fds := c.Hello(); len(fds)+len(m.Sockets) != 0 {
		t.Error("Control can't use this port, it lies in another network:", m)
	}
	c.Conn.Send(local.Message{Do: "idle"})
	if code := c.Ended(); code != 0 {
		t.Error("exit code", code)
	}
}

// If the kernel doesn't take the sandbox, the program ends.
func TestNoSandboxNoTunnel(t *testing.T) {
	free, s := openPort(t)
	unix.Close(free)
	c := fakecontrol.Start(t, fakecontrol.TunnelUser, "NO_SANDBOX=1", "PROIDENTITY_TUNNEL_LISTEN="+s.Addr.String())
	c.Hello()
	c.Say(local.Message{Do: "key", Key: &local.Key{Private: tunnel.NewPrivateKey(), Addr: relayAt.String()}})
	if err := c.Conn.Send(local.Message{Do: "listen", Sockets: []local.Socket{{Net: "udp", Own: true}}}); err != nil {
		t.Fatal(err)
	}
	if code := c.Ended(); code != 1 {
		t.Error("exit code", code)
	}
}

func TestOneSideEnds(t *testing.T) {
	a1, a2 := socketPair(t)
	b1, b2 := socketPair(t)
	done := make(chan struct{})
	go func() { both(a2, b1); close(done) }()
	// One direction ends, the other goes on.
	a1.CloseWrite()
	if _, err := io.ReadAll(b2); err != nil {
		t.Error(err)
	}
	b2.Write([]byte("answer"))
	b2.Close()
	if got, _ := io.ReadAll(a1); string(got) != "answer" {
		t.Errorf("%q", got)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("it never ends")
	}
}

func socketPair(t *testing.T) (a, b *net.UnixConn) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	one := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "pair")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	return one(fds[0]), one(fds[1])
}
