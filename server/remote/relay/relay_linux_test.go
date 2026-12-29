package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/link"
	"proidentity/remote/local"
	"proidentity/remote/local/child"
	"proidentity/remote/local/fakecontrol"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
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

func openPort(t *testing.T, network string) (int, local.Socket) {
	t.Helper()
	fd, err := local.Open(local.Socket{Net: network, Addr: netip.MustParseAddrPort("127.0.0.1:0")})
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

// dialAs connects as another user: the kernel notes the one of the thread that connects.
func dialAs(user int, path string) (net.Conn, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	become := func(user int) {
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, ^uintptr(0), uintptr(user), ^uintptr(0)); e != 0 {
			panic(e)
		}
	}
	become(user)
	defer become(0)
	return net.Dial("unix", path)
}

// through says whether w gets to Control through the tunnel of this device.
func through(t *testing.T, w way.Way, run string, user int, device text.ID) error {
	t.Helper()
	w.Dial = func(context.Context) (net.Conn, error) {
		c, err := dialAs(user, local.RelayPath(run))
		if err == nil {
			err = local.WriteHeader(c, device)
		}
		return c, err
	}
	c, err := w.ToControl(t.Context())
	if err != nil {
		return err
	}
	defer c.Close()
	if got := exchange(c, "hello"); got != "hello" {
		return errors.New(got)
	}
	return nil
}

// server has keys for the relay, and Control's end of the links: it sends everything back.
func server(t *testing.T, c *fakecontrol.Control) *waytest.Server {
	t.Helper()
	s := waytest.New(t)
	l, err := local.ListenAny("unix", local.LinkPath(c.Run))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				if conn, err := link.Server(context.Background(), raw, s.ControlSide, func(link.Identity) error { return nil }); err == nil {
					pass(conn, conn)
					conn.Close()
				}
			}()
		}
	}()
	return s
}

func keyOf(s *waytest.Server) local.Message {
	return local.Message{Do: "key", Relay: &local.RelayKey{Server: s.Server, Private: s.Private.Relay, PQ: s.RelaySide.PQ, Classic: s.RelaySide.Classic}}
}

// reaches says whether an app gets through to Control at this port.
func reaches(t *testing.T, s *waytest.Server, at netip.AddrPort) error {
	s.Address = at.String()
	app, _ := s.App("PC-1")
	c, err := app.ToControl(t.Context())
	if err != nil {
		return err
	}
	defer c.Close()
	if got := exchange(c, "hello"); got != "hello" {
		return errors.New(got)
	}
	return nil
}

// session is one between a new app and a new device.
func session(t *testing.T, s *waytest.Server) (a, d net.Conn, ticket papers.Ticket) {
	t.Helper()
	app, appKeys := s.App("PC-1")
	agent, keys := s.Agent()
	ticket = s.Ticket(app, appKeys, agent, keys, text.Random{1})
	ready := make(chan net.Conn, 1)
	go func() {
		c, err := agent.ToApp(context.Background(), ticket)
		if err != nil {
			t.Error(err)
		}
		ready <- c
	}()
	c, err := app.ToAgent(t.Context(), ticket, keys)
	if err != nil {
		t.Fatal(err)
	}
	d = <-ready
	go pass(d, d)
	t.Cleanup(func() { c.Close(); d.Close() })
	if got := exchange(c, "x"); got != "x" {
		t.Fatal(got)
	}
	return c, d, ticket
}

func exchange(c net.Conn, text string) string {
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(c, text); err != nil {
		return "closed"
	}
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil {
		return "nothing"
	}
	return string(b[:n])
}

func TestRelay(t *testing.T) {
	c := fakecontrol.Start(t, fakecontrol.RelayUser)
	if m, fds := c.Hello(); len(fds)+len(m.Sockets) != 0 {
		t.Error("a program that has just started holds nothing:", m)
	}
	if !c.Locked() {
		t.Error("it hasn't locked itself before it got anything")
	}
	srv := server(t, c)
	c.Say(keyOf(srv))
	device, _ := srv.Agent()
	id := device.Self.ID
	if through(t, device, c.Run, fakecontrol.TunnelUser, id) == nil {
		t.Error("the tunnel gets through before Control has named its user")
	}
	c.Say(local.Message{Do: "hello", Tunnel: fakecontrol.TunnelUser})
	if err := through(t, device, c.Run, fakecontrol.TunnelUser, id); err != nil {
		t.Error("a device outside:", err)
	}
	for _, user := range []int{0, fakecontrol.RelayUser, 65534} {
		if through(t, device, c.Run, user, id) == nil {
			t.Errorf("user %d passes for the tunnel", user)
		}
	}
	other, _ := srv.Agent()
	app, _ := srv.App("PC-1")
	if through(t, device, c.Run, fakecontrol.TunnelUser, other.Self.ID) == nil {
		t.Error("a device comes through the tunnel of another one")
	}
	if err := through(t, app, c.Run, fakecontrol.TunnelUser, app.Self.ID); err != nil {
		t.Error("an app through its own tunnel:", err)
	}
	if through(t, app, c.Run, fakecontrol.TunnelUser, id) == nil || through(t, device, c.Run, fakecontrol.TunnelUser, app.Self.ID) == nil {
		t.Error("an app comes through the tunnel of a device, or a device through that of an app")
	}
	if through(t, device, c.Run, fakecontrol.TunnelUser, text.ID{}) == nil {
		t.Error("the tunnel brings a connection of nobody")
	}

	var fds []int
	var sockets []local.Socket
	for range 2 {
		fd, s := openPort(t, "tcp")
		fds, sockets = append(fds, fd), append(sockets, s)
	}
	if m := c.Say(local.Message{Do: "listen", Sockets: sockets}, fds...); len(m.Sockets) != 2 {
		t.Fatal(m)
	}
	for _, s := range sockets {
		if err := reaches(t, srv, s.Addr); err != nil {
			t.Errorf("%v: %v", s, err)
		}
	}

	conn, _, _ := session(t, srv)
	// Control has started again. All ports come back, nothing ends.
	c.Conn.Close()
	m, back := c.Hello()
	defer local.CloseAll(back)
	if len(back) != 2 || len(m.Sockets) != 2 {
		t.Fatal(m)
	}
	for i, fd := range back {
		if s, err := local.Check(fd); err != nil || s != m.Sockets[i] {
			t.Error(s, m.Sockets[i], err)
		}
	}
	if got := exchange(conn, "y"); got != "y" {
		t.Error("the connection hasn't survived:", got)
	}
	if m := c.Say(local.Message{Do: "hello", Tunnel: fakecontrol.TunnelUser}); m.Conns != 2 {
		t.Error(m.Conns, "connections")
	}

	m = c.Say(local.Message{Do: "unlisten", Sockets: sockets[:1]})
	if !slices.Equal(m.Sockets, sockets[1:]) {
		t.Error("after unlisten:", m.Sockets)
	}
	if got := exchange(conn, "z"); got != "z" {
		t.Error("closing a port has ended a connection:", got)
	}
	if m := c.Say(local.Message{Do: "idle"}); len(m.Sockets) != 0 {
		t.Error("after idle:", m)
	}
	if got := exchange(conn, "z"); got == "z" {
		t.Error("a connection goes on after idle")
	}
	c.Conn.Send(local.Message{Do: "restart"})
	if code := c.Ended(); code != 0 {
		t.Error("exit code", code)
	}
}

// Who may open what, and Control can end it.
func TestSessions(t *testing.T) {
	c := fakecontrol.Start(t, fakecontrol.RelayUser)
	c.Hello()
	s := server(t, c)
	c.Say(keyOf(s))
	fd, port := openPort(t, "tcp")
	c.Say(local.Message{Do: "listen", Sockets: []local.Socket{port}}, fd)
	s.Address = port.Addr.String()

	a, _, ticket := session(t, s)
	big := strings.Repeat("0123456789", 100_000)
	go io.WriteString(a, big)
	a.SetDeadline(time.Now().Add(10 * time.Second))
	if got, err := io.ReadAll(io.LimitReader(a, int64(len(big)))); err != nil || string(got) != big {
		t.Error(len(got), err)
	}
	ask := local.Message{Do: "hello", Tunnel: fakecontrol.TunnelUser} // changes nothing
	if m := c.Say(ask); !slices.Equal(m.Sessions, []text.ID{ticket.Session}) {
		t.Error("sessions:", m.Sessions)
	}

	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, link.Refused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	app, appKeys := s.App("PC-2")
	agent, keys := s.Agent()
	other, _ := s.Agent()
	_, err := other.ToApp(t.Context(), s.Ticket(app, appKeys, agent, keys, text.Random{1}))
	refused("a ticket for another device", err)
	old := s.Ticket(app, appKeys, agent, keys, text.Random{1})
	signed, _ := app.Key.Sign(old.TicketSession)
	_, err = agent.ToApp(t.Context(), papers.Ticket{TicketSession: old.TicketSession, Signed: signed})
	refused("a ticket that somebody else has signed", err)
	old.Made -= 120
	tickets, _ := s.Private.Tickets.Key()
	signed, _ = tickets.Sign(old.TicketSession)
	_, err = agent.ToApp(t.Context(), papers.Ticket{TicketSession: old.TicketSession, Signed: signed})
	refused("an old ticket", err)
	// The same side twice: the second one doesn't meet the first one.
	twice := s.Ticket(app, appKeys, agent, keys, text.Random{1})
	go func() { _, _ = agent.ToApp(context.Background(), twice) }()
	time.Sleep(500 * time.Millisecond)
	_, err = agent.ToApp(t.Context(), twice)
	refused("one side twice", err)
	// Somebody with certificates of the same authority, but in another role.
	pretends := app
	pretends.Config = s.ControlSide
	if _, err := pretends.ToControl(t.Context()); err == nil {
		t.Error("a server program connects at the relay")
	}

	c.Say(local.Message{Do: "cut", IDs: []text.ID{ticket.App}})
	if got := exchange(a, "x"); got == "x" {
		t.Error("the session goes on after a cut")
	}
	b, _, second := session(t, s)
	c.Say(local.Message{Do: "cut", IDs: []text.ID{second.Session}})
	if got := exchange(b, "x"); got == "x" {
		t.Error("the session goes on after a cut")
	}
	for end := time.Now().Add(5 * time.Second); len(c.Say(ask).Sessions) != 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the relay still names sessions")
		}
	}

	// Eight connections of one app are enough.
	for i := range 9 {
		conn, err := app.ToControl(t.Context())
		if err == nil {
			defer conn.Close()
		}
		if i == 8 && !errors.Is(err, link.TooMany) || i < 8 && err != nil {
			t.Errorf("connection %d: %v", i+1, err)
		}
	}
}

// If the kernel doesn't take the sandbox, the program ends, also in a container, where it locks itself only when it has
// its ports.
func TestNoSandboxNoRelay(t *testing.T) {
	free, own := openPort(t, "tcp")
	unix.Close(free)
	c := fakecontrol.Start(t, fakecontrol.RelayUser, "NO_SANDBOX=1", "PROIDENTITY_RELAY_LISTEN="+own.Addr.String(), "PROIDENTITY_REMOTE_BIND=192.168.1.10")
	c.Hello()
	if err := c.Conn.Send(local.Message{Do: "listen", Sockets: []local.Socket{{Net: "tcp", Own: true}}}); err != nil {
		t.Fatal(err)
	}
	if code := c.Ended(); code != 1 {
		t.Error("exit code", code)
	}
}

func TestRelayInAContainer(t *testing.T) {
	free, own := openPort(t, "tcp")
	unix.Close(free)
	c := fakecontrol.Start(t, fakecontrol.RelayUser, "PROIDENTITY_RELAY_LISTEN="+own.Addr.String(), "PROIDENTITY_REMOTE_BIND=192.168.1.10")
	c.Hello()
	c.Say(local.Message{Do: "hello", Tunnel: fakecontrol.TunnelUser})
	if c.Locked() {
		t.Error("locked already, so it can't open its ports any more")
	}
	if _, err := net.Dial("tcp", own.Addr.String()); err == nil {
		t.Error("its port is open before Control has said so")
	}
	// A port from the VPN's side alone: it isn't locked yet, so it doesn't take it.
	fd, vpn := openPort(t, "tcp")
	if err := c.Conn.Send(local.Message{Do: "listen", Sockets: []local.Socket{vpn}}, fd); err != nil {
		t.Fatal(err)
	}
	if m, _, err := c.Conn.Receive(); err == nil {
		t.Error("it takes a port before it is locked:", m)
	}
	c.Hello()
	all := []local.Socket{{Net: "tcp", Own: true}, vpn}
	if m := c.Say(local.Message{Do: "listen", Sockets: all}, fd); len(m.Sockets) != 2 {
		t.Fatal(m)
	}
	if !c.Locked() {
		t.Error("it hasn't locked itself")
	}
	srv := server(t, c)
	c.Say(keyOf(srv))
	for _, s := range []local.Socket{own, vpn} {
		if err := reaches(t, srv, s.Addr); err != nil {
			t.Errorf("%v: %v", s, err)
		}
	}
	c.Conn.Close()
	m, back := c.Hello()
	local.CloseAll(back)
	if len(back) != 1 || !slices.Equal(m.Sockets, []local.Socket{vpn}) {
		t.Error("only the port of Control's network comes back:", m)
	}
	c.Conn.Send(local.Message{Do: "idle"})
	if code := c.Ended(); code != 0 {
		t.Error("exit code", code)
	}
}

func TestAddressForTheLocalNetwork(t *testing.T) {
	for a, ok := range map[string]bool{
		"192.168.1.10": true, "10.0.0.1": true, "172.16.0.1": true, "100.64.3.4": true, "127.0.0.1": true, "fd12::1": true,
		"": false, "0.0.0.0": false, "::": false, "203.0.113.5": false, "2001:db8::1": false, "server": false, "100.128.0.1": false,
	} {
		if err := checkBind(a); (err == nil) != ok {
			t.Errorf("%q: %v", a, err)
		}
	}
	cmd := child.Command(t, "RUN=/nowhere", "PROIDENTITY_RELAY_LISTEN=0.0.0.0:7443", "PROIDENTITY_REMOTE_BIND=0.0.0.0")
	out, err := cmd.Output()
	if _, ended := err.(*exec.ExitError); !ended || !strings.Contains(string(out), "PROIDENTITY_REMOTE_BIND must be") {
		t.Errorf("it starts: %s", out)
	}
}
