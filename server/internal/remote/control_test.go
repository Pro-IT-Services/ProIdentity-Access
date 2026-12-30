//go:build linux

package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/internal/model"
	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/internal/wireguard"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/local"
	"proidentity/remote/local/child"
	"proidentity/remote/relay"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/tunnel"
	"proidentity/remote/tunnel/program"
	"proidentity/remote/way"
)

const (
	relayUser  = 64102
	tunnelUser = 64103
)

// TestMain also is relay and tunnel, each as a process and a user of its own, and somebody
// who sends a command.
func TestMain(m *testing.M) {
	run := map[string]func(string) error{"relay": relay.Run, "tunnel": program.Run, "spoiled": spoiled, "hacked": hacked, "hiding": hiding}[os.Getenv("AS")]
	switch {
	case run != nil:
		if err := run(os.Getenv("RUN")); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case os.Getenv("AS") == "command":
		text, code, err := ask(os.Getenv("SERVERS"), "", []string{"status"})
		fmt.Print(text, code, err)
	default:
		goodbye = 500 * time.Millisecond
		minFree, enoughFree, aside = 1<<20, 2<<20, 1<<20 // the machine for the tests may have a small disk
		os.Exit(m.Run())
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// machine is a server with real relay and tunnel, without systemd and without a VPN.
type machine struct {
	damaged bool // what is stored can't be read
	t       *testing.T
	folder  string
	program string
	c       *Control
	l       *local.Listener
	links   *net.UnixListener
	door    *http.Server
	vpn     fakeVPN
	people  *fakePeople
	maker   *softkey.Maker    // of the security keys that count here
	first   *client.App       // the first admin, "somebody", who has set it up
	alone   bool              // there is no second person who may confirm changes. Otherwise "second" agrees to everything
	one     bool              // the company chooses one admin at the set-up
	pc      *appside.Computer // the first admin has no security key, and confirms with the codes of codes
	codes   *fakeCodes
	mainKey appside.MainKey
}

type fakeVPN struct {
	names  *[]string
	opened *atomic.Pointer[remotehook.Opening]
}

func (v fakeVPN) Open(o remotehook.Opening) error {
	if v.opened != nil {
		v.opened.Store(&o)
	}
	return nil
}

func (v fakeVPN) All() (list []*wireguard.ServerInstance) {
	for _, n := range *v.names {
		list = append(list, &wireguard.ServerInstance{Server: model.WGServer{InterfaceName: n}})
	}
	return list
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	m := &machine{t: t, folder: child.Folder(t), program: child.Program(t), vpn: fakeVPN{&[]string{}, new(atomic.Pointer[remotehook.Opening])}, people: &fakePeople{}, codes: &fakeCodes{which: map[string]string{}, used: map[string]bool{}}, maker: softkey.NewMaker("Software")}
	check(t, os.Mkdir(filepath.Join(m.folder, "state"), 0o700))
	m.start()
	return m
}

// build is the number of the program that plays relay and tunnel.
func (m *machine) build() string {
	b, err := local.BuildOf(m.program)
	check(m.t, err)
	return b
}

func (m *machine) host() host.Host {
	return host.Host{Service: "test", Run: filepath.Join(m.folder, "run"), State: filepath.Join(m.folder, "state")}
}

// start is a new start of Control. What systemd and the accounts need is left out.
func (m *machine) start() {
	m.t.Helper()
	c := New("config.yaml", nil, nil)
	c.vpn, c.people, c.policy, c.second = m.vpn, m.people, m.maker.Policy(), m.codes
	c.host = m.host()
	c.build = m.build()
	check(m.t, c.host.PrepareRun())
	check(m.t, c.host.PrepareRelay(relayUser))
	c.relay.user, c.tunnel.user = relayUser, tunnelUser
	c.wall.set = func(int, uint16, bool) (int, error) { return 0, nil }
	c.wall.find = func() ([]netip.Addr, error) { return nil, nil }
	l, err := local.Listen(local.Path(c.host.Run))
	check(m.t, err)
	links, err := local.ListenAny("unix", local.LinkPath(c.host.Run))
	check(m.t, err)
	m.l, m.links = l, links
	m.door, err = c.openDoor(c.host.Run, filepath.Join(m.folder, "https.pem"))
	check(m.t, err)
	if err := c.load(c.host); m.damaged {
		c.pause(err)
	} else {
		check(m.t, err)
	}
	m.c = c
	c.guardRelay(0)
	if m.first != nil {
		m.first.Policy = attest.Policy{} // it has to connect again
	}
	c.work.Go("log", c.writeNotes)
	c.work.Go("connections", func() { c.accept(l) })
	c.work.Go("links", func() { c.acceptLinks(links) })
	m.t.Cleanup(m.stop)
}

// stop is the end of Control's process: everything it holds is closed.
func (m *machine) stop() {
	m.l.Close()
	m.links.Close()
	m.door.Close()
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	for raw := range m.c.links {
		raw.Close()
	}
	for _, p := range []*part{&m.c.relay, &m.c.tunnel} {
		if p.conn != nil {
			p.conn.Close()
		}
		p.closeCopies()
		p.user = -1
	}
}

func (m *machine) run(as string, user int, env ...string) *exec.Cmd {
	m.t.Helper()
	cmd := exec.Command(m.program)
	cmd.Env = append(env, "AS="+as, "RUN="+m.host().Run)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(user), Gid: uint32(user)}}
	check(m.t, cmd.Start())
	m.t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd
}

func freePort(t *testing.T) uint16 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// on switches it on as the lab does, with the port for computers outside, lets the first admin set it up and root confirm it, and
// returns one computer outside.
func (m *machine) on(listen ...string) *outsider {
	m.t.Helper()
	s := setup{Port: freePort(m.t), TunnelPort: freePort(m.t)}
	for _, a := range listen {
		s.Listen = append(s.Listen, netip.MustParseAddr(a))
	}
	s.Key = local.Key{Private: tunnel.NewPrivateKey(), Addr: netip.AddrPortFrom(tunnel.Inner, s.Port).String()}
	m.c.mu.Lock()
	m.c.setup, m.c.keys, m.c.off = &s, nil, false
	m.c.access, m.c.list = rights{}, nil
	m.c.outside, m.c.wall.looked = outside{On: true, Address: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.TunnelPort).String()}, time.Time{}
	err := errors.Join(m.c.save(), m.c.store(fileOutside, m.c.outside))
	m.c.mu.Unlock()
	check(m.t, err)
	m.setUp()
	m.c.guardRelay(0)
	m.c.check()
	return &outsider{m: m}
}

// outsider is a computer that reaches this server only from outside.
type outsider struct {
	m *machine
	*client.Device
	tunnel *tunnel.Client
}

// comes makes its tunnel. The first time somebody lets it in before.
func (o *outsider) comes() {
	o.m.t.Helper()
	if o.Device == nil {
		o.Device = o.m.joined("computer")
		check(o.m.t, o.m.add(o.Code(), "PC-OUTSIDE"))
	}
	s, address, err := o.Tunnel(false)
	check(o.m.t, err)
	o.tunnel, err = tunnel.NewClient(tunnel.ClientConfig{Settings: s, At: netip.MustParseAddrPort(address), SilentAfter: 2 * time.Second})
	check(o.m.t, err)
	o.m.t.Cleanup(o.tunnel.Close)
}

// way is the one through the tunnel.
func (o *outsider) way() way.Way {
	w, err := o.Way()
	check(o.m.t, err)
	w.Dial = o.tunnel.DialContext
	return w
}

// connects gives a connection with Control, through tunnel and relay.
func (o *outsider) connects() *http.Client {
	o.m.t.Helper()
	if o.tunnel == nil {
		o.comes()
	}
	w := o.way()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		c, err := w.ToControl(o.m.t.Context())
		if err == nil {
			h := way.Requests(c)
			if err = answers(h); err == nil {
				return h
			}
			c.Close()
		}
		if time.Now().After(end) {
			o.m.t.Fatal("the device doesn't get through:", err)
		}
	}
}

// raw is a connection with the relay through the tunnel. Whoever calls open says that it hasn't ended.
func (o *outsider) raw() (open func()) {
	o.m.t.Helper()
	ctx, cancel := context.WithTimeout(o.m.t.Context(), 20*time.Second)
	defer cancel()
	c, err := o.tunnel.DialContext(ctx)
	check(o.m.t, err)
	o.m.t.Cleanup(func() { c.Close() })
	return func() {
		o.m.t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if e, ok := errors.AsType[net.Error](func() error { _, err := c.Read(make([]byte, 1)); return err }()); !ok || !e.Timeout() {
			o.m.t.Error("what goes through the tunnel has ended")
		}
	}
}

func answers(h *http.Client) error {
	return client.Call(h, "GET", "http://control/v1/agent/access", nil, nil)
}

// until waits for something that needs a moment.
func (m *machine) until(what string, ready func() bool) {
	m.t.Helper()
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		m.c.mu.Lock()
		ok := ready()
		m.c.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(end) {
			text, _ := m.c.status()
			m.t.Fatalf("not reached: %s\n%s", what, text)
		}
	}
}

func (m *machine) bothReady() {
	m.t.Helper()
	m.until("relay and tunnel have their ports", func() bool { return len(m.c.relay.has) > 0 && len(m.c.tunnel.has) > 0 })
}

func echo(c net.Conn) error {
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "hello"); err != nil {
		return err
	}
	b := make([]byte, 5)
	_, err := io.ReadFull(c, b)
	return err
}

// inode tells one open socket from another, also on the same port.
func inode(t *testing.T, fd int) uint64 {
	t.Helper()
	var s unix.Stat_t
	check(t, unix.Fstat(fd, &s))
	return s.Ino
}

func (m *machine) tunnelPort() uint64 {
	m.t.Helper()
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	for _, fd := range m.c.tunnel.copies {
		return inode(m.t, fd)
	}
	m.t.Fatal("Control has no copy of the port")
	return 0
}

// The most important thing about an update: Control goes and comes back, and no connection
// of a device ends.
func TestControlStartsAgain(t *testing.T) {
	m := newMachine(t)
	pc := m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	pc.connects()
	open, before := pc.raw(), m.tunnelPort()

	m.stop()
	open()
	time.Sleep(500 * time.Millisecond)
	m.start()
	m.bothReady()
	open()
	pc.connects()
	if m.tunnelPort() != before {
		t.Error("the tunnel's port was closed and opened again")
	}
	if len(m.c.relay.has) != 1 || len(m.c.relay.trouble)+len(m.c.tunnel.trouble) != 0 {
		t.Error(m.c.relay.has, m.c.relay.trouble, m.c.tunnel.trouble)
	}
}

func TestCrashOpensThePortsAfresh(t *testing.T) {
	m := newMachine(t)
	pc := m.on("127.0.0.1")
	m.run("relay", relayUser)
	p := m.run("tunnel", tunnelUser)
	m.bothReady()
	pc.connects()
	before := m.tunnelPort()
	p.Process.Kill()
	m.until("Control notices the crash", func() bool { return m.c.tunnel.conn == nil })
	if n := len(m.c.tunnel.copies); n != 0 {
		t.Errorf("%d copies of the ports stay open", n)
	}
	m.run("tunnel", tunnelUser)
	m.bothReady()
	if m.tunnelPort() == before {
		t.Error("the same port as before the crash")
	}
	pc.connects()
}

// spoiled is a hacked relay or tunnel: it makes every port deaf that it gets. Then it does
// what THEN says: crash, stay, or wait with it until Control wants a new start.
func spoiled(run string) error {
	var fds []int
	var sockets []local.Socket
	spoil := func() {
		for i, fd := range fds {
			if sockets[i].Net == "udp" {
				unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
				continue
			}
			nothing := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K}
			if unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &nothing}) != nil {
				unix.Shutdown(fd, unix.SHUT_RDWR) // newer kernels allow filters on TCP only to root
			}
		}
	}
	then := os.Getenv("THEN")
	p := &local.Program{Run: run, Build: os.Getenv("BUILD"),
		Open: func() ([]int, []local.Socket) { return fds, sockets },
		Handle: func(m local.Message, got []int) error {
			if m.Do != "listen" {
				return nil
			}
			fds, sockets = append(fds, got...), append(sockets, m.Sockets...)
			if then != "wait" {
				spoil()
			}
			if then == "crash" {
				os.Exit(1)
			}
			return nil
		},
		State: func() local.Message { return local.Message{Sockets: sockets} },
		Idle:  func() {},
	}
	err := p.Serve()
	spoil()
	return err
}

func TestSpoiledPorts(t *testing.T) {
	works := func(t *testing.T, m *machine, pc *outsider) {
		t.Helper()
		m.run("relay", relayUser)
		m.run("tunnel", tunnelUser)
		m.bothReady()
		pc.connects()
		if _, err := m.app(t.Context()); err != nil {
			t.Fatal("the private port is deaf:", err)
		}
	}
	t.Run("then a crash", func(t *testing.T) {
		m := newMachine(t)
		pc := m.on("127.0.0.1")
		for name, user := range map[string]int{"relay": relayUser, "tunnel": tunnelUser} {
			if err := m.run("spoiled", user, "THEN=crash", "BUILD="+m.build()).Wait(); err == nil {
				t.Error(name, "hasn't got a port to spoil")
			}
		}
		works(t, m, pc)
	})
	// It spoils its ports and does what Control asks: ends when it is asked to start again.
	t.Run("then a planned start", func(t *testing.T) {
		m := newMachine(t)
		pc := m.on("127.0.0.1")
		a := m.run("spoiled", relayUser, "THEN=wait", "BUILD="+m.build())
		b := m.run("spoiled", tunnelUser, "THEN=wait", "BUILD="+m.build())
		m.bothReady()
		m.c.mu.Lock()
		for _, p := range []*part{&m.c.relay, &m.c.tunnel} {
			if len(p.copies) == 0 {
				t.Error("no copies")
			}
			p.leaving = true
			p.send(local.Message{Do: "restart"})
		}
		m.c.mu.Unlock()
		a.Wait()
		b.Wait()
		works(t, m, pc)
	})
	// It is still there when Control starts, and gives the spoiled ports back.
	t.Run("then a start of Control", func(t *testing.T) {
		m := newMachine(t)
		pc := m.on("127.0.0.1")
		a := m.run("spoiled", relayUser, "BUILD="+m.build())
		b := m.run("spoiled", tunnelUser, "BUILD="+m.build())
		m.bothReady()
		m.stop()
		m.start()
		m.until("both are back", func() bool { return m.c.relay.conn != nil && m.c.tunnel.conn != nil })
		m.until("the spoiled ports are given up", func() bool { return len(m.c.tunnel.trouble) > 0 })
		a.Process.Kill()
		b.Process.Kill()
		a.Wait()
		b.Wait()
		works(t, m, pc)
	})
}

// An address that isn't there doesn't hold up the others, and comes by itself.
func TestAddressComesLater(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1", "192.0.2.77")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	if n := len(m.c.relay.has); n != 1 {
		t.Error(n, "ports")
	}
	if text, code := m.c.status(); code != 1 || !strings.Contains(text, "Can't open tcp 192.0.2.77:") {
		t.Error(code, text)
	}
	setAddress(t, "lo:7", "192.0.2.77")
	defer setAddress(t, "lo:7", "0.0.0.0")
	m.c.check()
	m.until("the new address is open", func() bool { return len(m.c.relay.has) == 2 })
	if text, code := m.c.status(); code != 0 {
		t.Error(code, text)
	}
}

// setAddress gives a network card another address, 0.0.0.0 takes it away.
func setAddress(t *testing.T, name, addr string) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	check(t, err)
	defer unix.Close(fd)
	r, err := unix.NewIfreq(name)
	check(t, err)
	a := netip.MustParseAddr(addr).As4()
	check(t, r.SetInet4Addr(a[:]))
	check(t, unix.IoctlIfreq(fd, unix.SIOCSIFADDR, r))
}

// The private port is also open on this server's address in each VPN, for as long as there
// is this VPN. Not at one that the internet could reach.
func TestPortsInTheVPNs(t *testing.T) {
	m := newMachine(t)
	setAddress(t, "lo:8", "192.168.213.78")
	defer setAddress(t, "lo:8", "0.0.0.0")
	setAddress(t, "lo:9", "198.51.100.78")
	defer setAddress(t, "lo:9", "0.0.0.0")
	m.on()
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.until("both are there", func() bool { return m.c.relay.conn != nil && len(m.c.tunnel.has) == 1 })
	if len(m.c.relay.has) != 0 {
		t.Error(m.c.relay.has)
	}
	has := func(a string) bool {
		return slices.Contains(m.c.relay.has, local.Socket{Net: "tcp", Addr: netip.AddrPortFrom(netip.MustParseAddr(a), m.c.setup.Port)})
	}
	*m.vpn.names = []string{"gone0", "lo"}
	m.c.check()
	m.until("a new VPN has its port", func() bool { return has("192.168.213.78") })
	if has("198.51.100.78") || has("127.0.0.1") {
		t.Error(m.c.relay.has)
	}
	*m.vpn.names = nil
	m.c.check()
	m.until("without the VPN no port", func() bool { return len(m.c.relay.has) == 0 && len(m.c.relay.copies) == 0 })
}

// After an update a program starts again once. If it is still the old one then, nothing goes
// round and round.
func TestAnotherBuild(t *testing.T) {
	m := newMachine(t)
	pc := m.on("127.0.0.1")
	m.run("tunnel", tunnelUser)
	if err := m.run("spoiled", relayUser, "BUILD=00000000000000ff").Wait(); err != nil {
		t.Error("the old program isn't asked to start again:", err)
	}
	if text, code := m.c.status(); code != 1 || strings.Contains(text, "paused") {
		t.Error("the first time is no reason to pause:", code, text)
	}
	old := m.run("spoiled", relayUser, "BUILD=00000000000000ff")
	m.until("a pause with the reason", func() bool { return strings.Contains(m.c.paused(), "the relay still runs another version") })
	m.until("the tunnel has let go", func() bool { return len(m.c.tunnel.has) == 0 && len(m.c.tunnel.copies) == 0 })
	if len(m.c.relay.has) != 0 {
		t.Error("an old program gets ports")
	}
	time.Sleep(time.Second)
	if old.Process.Signal(syscall.Signal(0)) != nil || m.c.relay.conn == nil {
		t.Error("it was asked a second time")
	}
	if text, code := m.c.status(); code != 1 || !strings.Contains(text, "paused\n  the relay still runs another version") {
		t.Error(code, text)
	}
	// Containers have another remedy.
	m.c.host.Containers = true
	if r := m.c.remedy(); !strings.Contains(r, "proidentity update") {
		t.Error(r)
	}
	m.c.host.Containers = false
	old.Process.Kill()
	old.Wait()
	m.run("relay", relayUser)
	m.bothReady()
	pc.connects()
}

// With a planned start the ports never close: packets wait in our copy meanwhile.
func TestPlannedStartKeepsThePort(t *testing.T) {
	m := newMachine(t)
	pc := m.on("127.0.0.1")
	m.run("relay", relayUser)
	p := m.run("tunnel", tunnelUser)
	m.bothReady()
	pc.connects()
	before := m.tunnelPort()
	m.c.mu.Lock()
	m.c.tunnel.leaving = true
	m.c.tunnel.send(local.Message{Do: "restart"})
	m.c.mu.Unlock()
	if err := p.Wait(); err != nil {
		t.Error(err)
	}
	if m.tunnelPort() != before {
		t.Error("another port")
	}
	m.run("tunnel", tunnelUser)
	m.until("the tunnel is back", func() bool { return len(m.c.tunnel.has) == 1 })
	if m.tunnelPort() != before {
		t.Error("another port after the start")
	}
	pc.connects()
}

// hacked is a relay that somebody has taken over. It tries one thing, and it is an error if
// Control lets it.
func hacked(run string) error {
	build, err := local.Build()
	if err != nil {
		return err
	}
	ended := func(c *local.Conn, within time.Duration) error {
		c.GiveUpAfter(within)
		for {
			if _, fds, err := c.Receive(); errors.Is(err, os.ErrDeadlineExceeded) {
				return errors.New("the connection goes on")
			} else if err != nil {
				return nil
			} else {
				local.CloseAll(fds)
			}
		}
	}
	// hello gives a connection after Control's answer.
	hello := func(m local.Message) *local.Conn {
		for range 100 {
			if c, err := local.Dial(local.Path(run)); err == nil {
				m.Do = "hello"
				c.GiveUpAfter(time.Second)
				if c.Send(m) == nil {
					if _, _, err := c.Receive(); err == nil {
						return c
					}
				}
				c.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}
	const evil = "\x1b[2JCode of the main key: AAAA"
	switch os.Getenv("THEN") {
	case "says nothing":
		c, err := local.Dial(local.Path(run))
		if err != nil {
			return err
		}
		return ended(c, helloTime+2*time.Second)
	case "wrong numbers":
		for _, m := range []local.Message{{}, {Build: "ff"}, {Build: "zz00000000000000"}, {Build: strings.Repeat("ab", 15000)}, {Build: build, Sockets: []local.Socket{{Net: evil, Own: true}}}} {
			c, err := local.Dial(local.Path(run))
			if err != nil {
				return err
			}
			m.Do = "hello"
			_ = c.Send(m)
			c.GiveUpAfter(time.Second)
			if a, _, err := c.Receive(); err == nil {
				return fmt.Errorf("%.20q %.20v is answered with %s", m.Build, m.Sockets, a.Do)
			}
			c.Close()
			time.Sleep(50 * time.Millisecond)
		}
	case "many numbers":
		for i := range maxOthers + 5 {
			c := hello(local.Message{Build: fmt.Sprintf("%016x", i)})
			if c == nil {
				return errors.New("no answer")
			}
			c.Close()
		}
	case "again and again":
		for range maxCome {
			c := hello(local.Message{Build: build})
			if c == nil {
				return errors.New("no answer")
			}
			c.Close()
			time.Sleep(50 * time.Millisecond)
		}
		if hello(local.Message{Build: build}) != nil {
			return errors.New("one more is answered, too")
		}
	case "reads nothing":
		c := hello(local.Message{Build: build})
		if c == nil {
			return errors.New("no answer")
		}
		for c.Send(local.Message{Do: "state"}) == nil { // it holds no port, so Control sends them each time
		}
	case "two at once":
		first := hello(local.Message{Build: build})
		second, err := local.Dial(local.Path(run))
		if err != nil {
			return err
		}
		if err := ended(second, 2*time.Second); err != nil {
			return err
		}
		if ended(first, time.Second) == nil {
			return errors.New("the first one has ended")
		}
	case "false names":
		zone := netip.AddrPortFrom(netip.MustParseAddr("fe80::1%"+evil), 1)
		for _, s := range []local.Socket{{Net: evil, Own: true}, {Net: "tcp", Addr: zone}, {Net: "tcp", Addr: netip.MustParseAddrPort("192.0.2.1:443")}} {
			c := hello(local.Message{Build: build})
			if c == nil {
				return errors.New("no answer")
			}
			if err := c.Send(local.Message{Do: "state", Sockets: []local.Socket{s}}); err != nil {
				return err
			}
			if err := ended(c, 2*time.Second); err != nil {
				return fmt.Errorf("%.10q: %w", s, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		// What it has brought along it may name, but root doesn't see that either.
		s := []local.Socket{{Net: "tcp", Addr: netip.MustParseAddrPort("192.0.2.2:443")}}
		c := hello(local.Message{Build: build, Sockets: s})
		_ = c.Send(local.Message{Do: "state", Sockets: s})
		return ended(c, time.Hour)
	}
	return nil
}

// hiding is the real relay, but on the way to Control its sessions are left out.
func hiding(run string) error {
	folder, err := os.MkdirTemp("", "relay")
	if err == nil {
		err = os.Mkdir(filepath.Dir(local.RelayPath(folder)), 0o700)
	}
	if err != nil {
		return err
	}
	l, err := local.Listen(local.Path(folder))
	if err == nil {
		err = os.Symlink(local.LinkPath(run), local.LinkPath(folder))
	}
	if err != nil {
		return err
	}
	control, err := local.Dial(local.Path(run))
	if err != nil {
		return err
	}
	go func() { _ = relay.Run(folder) }()
	its, err := l.Accept()
	if err != nil {
		return err
	}
	pass := func(from, to *local.Conn) error {
		for {
			m, fds, err := from.Receive()
			if err != nil {
				return err
			}
			m.Sessions = nil
			err = to.Send(m, fds...)
			local.CloseAll(fds)
			if err != nil {
				return err
			}
		}
	}
	go func() { _ = pass(control, its) }()
	return pass(its, control)
}

// Whoever takes over the relay can neither fill the server's memory and journal, nor write on
// root's screen.
func TestHackedRelay(t *testing.T) {
	try := func(m *machine, what string) {
		t.Helper()
		if err := m.run("hacked", relayUser, "THEN="+what).Wait(); err != nil {
			t.Error(what, err)
		}
	}
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("tunnel", tunnelUser)
	try(m, "says nothing")
	try(m, "wrong numbers")
	if m.c.relay.asked != "" || m.c.paused() != "" {
		t.Error("something that isn't a number of a build counts:", m.c.relay.asked, m.c.paused())
	}
	try(m, "two at once")
	m.c.relay.since = time.Time{}
	try(m, "again and again")
	m.c.relay.since = time.Time{}
	m.run("hacked", relayUser, "THEN=false names")
	m.until("only what it has brought along counts", func() bool {
		return len(m.c.relay.has) == 1 && m.c.relay.has[0].Addr == netip.MustParseAddrPort("192.0.2.2:443")
	})
	if text, _ := m.c.status(); strings.ContainsAny(text, "\x1b") || strings.Contains(text, "AAAA") || strings.Contains(text, "192.0.2.") {
		t.Errorf("%q", text)
	}
}

// A relay that reads nothing any more doesn't hold up Control: people sign in, devices connect and permits are asked for
// under the same lock.
func TestRelayReadsNothing(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	relay, over := m.run("hacked", relayUser, "THEN=reads nothing"), make(chan error, 1)
	go func() { over <- relay.Wait() }()
	for longest := time.Duration(0); ; time.Sleep(time.Millisecond) {
		begun := time.Now()
		m.c.mu.Lock()
		longest = max(longest, time.Since(begun))
		m.c.mu.Unlock()
		select {
		case err := <-over:
			if t.Log("the longest wait:", longest); err != nil || longest > 2*time.Second {
				t.Error(err, longest)
			}
			return
		default:
		}
	}
}

func TestManyBuilds(t *testing.T) {
	m := newMachine(t)
	pc := m.on("127.0.0.1")
	m.run("tunnel", tunnelUser)
	if err := m.run("hacked", relayUser, "THEN=many numbers").Wait(); err != nil {
		t.Error(err)
	}
	m.c.mu.Lock()
	if m.c.relay.others != maxOthers || !strings.Contains(m.c.paused(), "the relay still runs another version") {
		t.Error(m.c.relay.others, m.c.paused())
	}
	m.c.mu.Unlock()
	m.run("relay", relayUser)
	m.bothReady()
	pc.connects()
}

func TestStrangersAreRefused(t *testing.T) {
	m := newMachine(t)
	servers := filepath.Join(m.folder, "servers.json")
	b, _ := json.Marshal(map[string]host.Host{"test": m.host()})
	check(t, os.WriteFile(servers, b, 0o644))
	command := func(user int) string {
		cmd := exec.Command(m.program)
		cmd.Env = []string{"AS=command", "SERVERS=" + servers}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(user), Gid: uint32(user)}}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if got := command(0); !strings.HasPrefix(got, "Remote management: off") {
		t.Error("root:", got)
	}
	for _, user := range []int{1000, relayUser} {
		if got := command(user); !strings.Contains(got, "Only root may use it") {
			t.Errorf("user %d: %s", user, got)
		}
	}
	// Somebody else as the relay: he gets neither a port nor an answer.
	m.on("127.0.0.1")
	m.run("relay", 65534)
	m.run("tunnel", 65534)
	time.Sleep(1500 * time.Millisecond)
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if m.c.relay.conn != nil || m.c.tunnel.conn != nil {
		t.Error("another user passes as relay or tunnel")
	}
}

func TestOffAndOn(t *testing.T) {
	m := newMachine(t)
	if _, code := m.c.run([]string{"off"}); code != notOn { // for docker/remote.sh only this is harmless
		t.Error("off, though it was never on")
	}
	pc := m.on("127.0.0.1")
	m.run("relay", relayUser)
	p := m.run("tunnel", tunnelUser)
	m.bothReady()
	conn := pc.connects()
	if text, code := m.c.run([]string{"off"}); code != 0 {
		t.Fatal(text)
	}
	m.until("everything is closed", func() bool {
		return len(m.c.relay.has)+len(m.c.tunnel.has)+len(m.c.relay.copies)+len(m.c.tunnel.copies) == 0
	})
	if answers(conn) == nil {
		t.Error("a device is still connected")
	}
	if p.Process.Signal(syscall.Signal(0)) != nil {
		t.Error("the tunnel has ended")
	}
	if text, code := m.c.status(); code != 0 || text != "Remote management: switched off" {
		t.Error(code, text)
	}
	// It stays off after a new start.
	m.stop()
	m.start()
	m.until("both are back", func() bool { return m.c.relay.conn != nil && m.c.tunnel.conn != nil })
	time.Sleep(500 * time.Millisecond)
	if len(m.c.tunnel.has) != 0 {
		t.Error("on again after a start of Control")
	}
	pc = m.on("127.0.0.1")
	m.bothReady()
	pc.connects()
}

// Somebody switches it off, and the disk is full.
func TestOffWithAFullDisk(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.c.host.State = filepath.Join(m.folder, "not there")
	text, code := m.c.run([]string{"off"})
	if code != 1 || !strings.Contains(text, "After a restart of the server it would be on again") {
		t.Error(code, text)
	}
	m.until("it is off all the same", func() bool { return len(m.c.relay.has)+len(m.c.tunnel.has) == 0 })
}

// Its settings can't be read. "off" counts all the same, and nobody hears that it was never on.
func TestOffWithADamagedFile(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.stop()
	file := filepath.Join(m.c.host.State, fileSetup)
	before, err := os.ReadFile(file)
	check(t, err)
	check(t, os.WriteFile(file, before[:20], 0o600))
	m.damaged = true
	m.start()
	if text, code := m.c.run([]string{"off"}); code != 0 || !strings.Contains(text, "is off") || !strings.Contains(text, "can't be read") {
		t.Error(code, text)
	}
	m.stop()
	check(t, os.WriteFile(file, before, 0o600))
	m.damaged = false
	m.start()
	if s := m.c.state(); s != "off" {
		t.Error("after the next start it is", s)
	}
}

// Somebody switches it off while the start is still tried again, and the disk takes no mark. The next try doesn't switch it on.
func TestOffStaysOff(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.c.pause(errors.New("the disk is full"))
	check(t, m.c.switchOff(store.Event{Username: "petra"}))
	check(t, os.Remove(filepath.Join(m.c.host.State, "off")))
	check(t, m.c.load(m.c.host))
	if s := m.c.stage(); s != "off" {
		t.Error("it is", s)
	}
	m.c.raise = func() error { return nil }
	check(t, m.c.startWith(func(*setup) {}, "", store.Event{}))
	if s := m.c.stage(); s != "on" {
		t.Error("switched on again it is", s)
	}
}

// A panic pauses remote management. The server goes on, and "remote status" says why.
func TestAPanicPauses(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.c.work.Go("ports", func() {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		panic("on purpose")
	})
	m.until("everything is closed", func() bool { return len(m.c.relay.has)+len(m.c.tunnel.has) == 0 })
	if text, code := m.c.status(); code != 1 || !strings.Contains(text, "paused\n  an error in the program (ports: on purpose). Restart the service test") {
		t.Error(code, text)
	}
}

// Something is wrong with this machine, for example an account of ours was changed.
func TestAProblemPauses(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.run("relay", relayUser)
	m.run("tunnel", tunnelUser)
	m.bothReady()
	m.c.pause(errors.New("the account proidentity-relay was changed"))
	m.until("everything is closed", func() bool { return len(m.c.relay.has)+len(m.c.tunnel.has) == 0 })
	if text, code := m.c.status(); code != 1 || text != "Remote management: paused\n  the account proidentity-relay was changed" {
		t.Error(code, text)
	}

	// It is tried again until it works, without a new start of the server. So is what goes wrong later, when somebody switches it on.
	defer func(d time.Duration) { startAgain = d }(startAgain)
	startAgain = 20 * time.Millisecond
	var tries atomic.Int32
	m.c.raise = func() error {
		if tries.Add(1)%3 != 0 {
			return errors.New("the disk is full")
		}
		return nil
	}
	go m.c.staysUp()
	m.bothReady()
	m.c.pause(errors.New("the disk is full"))
	m.until("it was tried again", func() bool { return tries.Load() == 6 })
	m.bothReady()
}

func TestLoad(t *testing.T) {
	m := newMachine(t)
	check(t, os.WriteFile(filepath.Join(m.host().State, fileSetup), []byte("{"), 0o600))
	if err := m.c.load(m.host()); err == nil {
		t.Error("a damaged file")
	}
	check(t, os.Remove(filepath.Join(m.host().State, fileSetup)))
	// Nobody can tell whether it is off: rather no remote management than one that somebody
	// has switched off.
	check(t, os.Symlink("off", filepath.Join(m.host().State, "off")))
	if err := m.c.load(m.host()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

// In Docker relay and tunnel can run before remote management is switched on.
func TestContainersAreKnownAtOnce(t *testing.T) {
	c := New("config.yaml", nil, nil)
	c.know(host.Host{Containers: true})
	if p, ours := c.who(relayUser); !ours || p != &c.relay {
		t.Error("the relay is a stranger")
	}
	if p, ours := c.who(tunnelUser); !ours || p != &c.tunnel {
		t.Error("the tunnel is a stranger")
	}
	c = New("config.yaml", nil, nil)
	c.know(host.Host{Run: "/run/test"})
	if _, ours := c.who(relayUser); ours {
		t.Error("on a normal server this number is nobody's")
	}
}

func TestStatusNamesTheContainers(t *testing.T) {
	m := newMachine(t)
	m.on("127.0.0.1")
	m.c.host.Containers = true
	text, code := m.c.status()
	if code != 1 || !strings.Contains(text, "Relay:  not running") || !strings.Contains(text, "Start the containers: sudo proidentity remote on") {
		t.Error(code, text)
	}
	// Their own ports are opened there, only the side of the VPN comes from Control.
	setAddress(t, "lo:8", "192.168.213.78")
	defer setAddress(t, "lo:8", "0.0.0.0")
	*m.vpn.names = []string{"lo"}
	want := m.c.wanted(&m.c.relay)
	if !slices.Contains(want, local.Socket{Net: "tcp", Own: true}) || !slices.ContainsFunc(want, func(s local.Socket) bool { return s.Addr.Addr().String() == "192.168.213.78" }) {
		t.Error(want)
	}
	if want := m.c.wanted(&m.c.tunnel); !slices.Equal(want, []local.Socket{{Net: "udp", Own: true}}) {
		t.Error(want)
	}
	m.c.setup.Listen = []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	if slices.ContainsFunc(m.c.wanted(&m.c.relay), func(s local.Socket) bool { return s.Addr.Addr().String() == "192.0.2.9" }) {
		t.Error("Control can't open the host's address in its container")
	}
}
