package local

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/local/child"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestMain also plays another user of this machine.
func TestMain(m *testing.M) {
	if path := os.Getenv("SAY_HELLO"); path != "" {
		c := must(Dial(path))
		c.Send(Message{Do: "hello"})
		c.Receive()
		return
	}
	os.Exit(m.Run())
}

func pair(t *testing.T) (a, b *Conn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	l := must(Listen(path))
	a = must(Dial(path))
	b = must(l.Accept())
	t.Cleanup(func() { a.Close(); b.Close(); l.Close() })
	return a, b
}

func open(t *testing.T, network, addr string) (int, Socket) {
	t.Helper()
	s := Socket{Net: network, Addr: netip.MustParseAddrPort(addr)}
	fd, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	s, err = Check(fd)
	if err != nil || s.Net != network || s.Addr.Port() == 0 {
		t.Fatalf("a new socket is %v: %v", s, err)
	}
	return fd, s
}

// More sockets and devices than one packet can hold.
func TestLongLists(t *testing.T) {
	a, b := pair(t)
	m := Message{Do: "hello", Build: "x"}
	var fds []int
	for i := range 450 {
		if i%3 == 0 {
			m.Sockets = append(m.Sockets, Socket{Net: "tcp", Own: true})
			continue
		}
		fd, s := open(t, []string{"tcp", "udp"}[i%2], "127.0.0.1:0")
		m.Sockets, fds = append(m.Sockets, s), append(fds, fd)
	}
	for i := range 1000 {
		m.Devices = append(m.Devices, tunnel.Device{ID: text.ID{byte(i), byte(i >> 8), 1}, Public: tunnel.NewSharedKey(), Shared: tunnel.NewSharedKey(), Addr: netip.MustParseAddr("fd12:3456:789a:0:1234:5678:9abc:def0")})
	}
	go a.Send(m, fds...)
	got, came, err := b.Receive()
	defer CloseAll(came)
	if err != nil || got.Do != "hello" || got.Build != "x" || !slices.Equal(got.Sockets, m.Sockets) || !slices.Equal(got.Devices, m.Devices) {
		t.Fatal(err, len(got.Sockets), len(got.Devices))
	}
	if len(came) != len(fds) {
		t.Fatalf("%d of %d sockets arrived", len(came), len(fds))
	}
	i := 0
	for _, s := range got.Sockets {
		if s.Own {
			continue
		}
		if real, err := Check(came[i]); err != nil || real != s {
			t.Fatalf("socket %d is %v, not %v: %v", i, real, s, err)
		}
		i++
	}
}

func TestReceiveRefuses(t *testing.T) {
	a, b := pair(t)
	fd, _ := open(t, "udp", "127.0.0.1:0")
	a.c.WriteMsgUnix([]byte("x"), unix.UnixRights(fd), nil)
	_, fds, err := b.Receive()
	if err == nil {
		t.Error("no JSON")
	}
	if len(fds) != 1 {
		t.Error("the caller doesn't get the socket, so nobody closes it")
	}
	CloseAll(fds)

	// Three bytes for each one would become a hundred times as much here.
	a.c.Write([]byte(`{"do":"x","devices":[` + strings.Repeat("{},", perPart) + `{}]}`))
	if _, _, err := b.Receive(); err == nil || !strings.Contains(err.Error(), "more in one packet") {
		t.Error("a long list in one packet:", err)
	}

	go func() {
		for err := error(nil); err == nil; {
			_, err = a.c.Write([]byte(`{"do":"x","more":true}`))
		}
	}()
	b.GiveUpAfter(5 * time.Second)
	if _, _, err := b.Receive(); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Error("parts without an end:", err)
	}
	b.Close()
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
}

func TestUserComesFromTheKernel(t *testing.T) {
	needRoot(t)
	path := filepath.Join(child.Folder(t), "s")
	l := must(Listen(path))
	defer l.Close()
	for _, want := range []int{0, 64103} {
		cmd := child.Command(t, "SAY_HELLO="+path)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(want), Gid: uint32(want)}}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		c := must(l.Accept())
		if got, err := c.User(); err != nil || got != want {
			t.Errorf("user %d is %d: %v", want, got, err)
		}
		c.Close()
		cmd.Wait()
	}
}

func TestListenTakesThePlaceOfAnOldSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	must(Listen(path)).l.SetUnlinkOnClose(false)
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestHeader(t *testing.T) {
	var b strings.Builder
	WriteHeader(&b, text.ID{7})
	if id, err := ReadHeader(strings.NewReader(b.String())); err != nil || id != (text.ID{7}) {
		t.Error(id, err)
	}
	if _, err := ReadHeader(strings.NewReader("\x02" + b.String()[1:])); err == nil {
		t.Error("another kind of connection")
	}
}

func TestLimitMemory(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "system.slice/x.service"), 0o755)
	write := func(s string) {
		os.WriteFile(filepath.Join(root, "system.slice/x.service/memory.max"), []byte(s), 0o644)
	}
	write("805306368\n")
	if got := limitMemory("0::/system.slice/x.service\n", root); got != 768<<20 {
		t.Error(got)
	}
	write("max\n")
	if got := limitMemory("0::/system.slice/x.service\n", root); got != 0 {
		t.Error(got)
	}
	if got := limitMemory("1:name=systemd:/x\n0::/\n", root); got != 0 {
		t.Error(got)
	}
}

func TestProgram(t *testing.T) {
	run := t.TempDir()
	clockNow := now
	defer func() { now = clockNow }()
	var ahead atomicDuration
	now = func() time.Duration { return clockNow() + ahead.Load() }

	calls := make(chan string, 100)
	p := &Program{Run: run, Build: "b",
		Open:   func() ([]int, []Socket) { return nil, nil },
		Handle: func(m Message, fds []int) error { calls <- m.Do; return nil },
		State:  func() Message { return Message{Conns: 5} },
		Idle:   func() { calls <- "idle" },
	}
	ended := make(chan error, 1)
	go func() { ended <- p.Serve() }()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-calls:
			if got != want {
				t.Errorf("%q instead of %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("no %q", want)
		}
	}
	hear := func(c *Conn) Message {
		t.Helper()
		c.GiveUpAfter(5 * time.Second)
		m, _, err := c.Receive()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	l := must(Listen(Path(run)))
	c := must(l.Accept())
	first := hear(c)
	if first.Do != "hello" || first.Build != "b" || first.Start == "" {
		t.Error(first)
	}
	c.Send(Message{Do: "listen"})
	expect("listen")
	if m := hear(c); m.Do != "state" || m.Conns != 5 {
		t.Error("no state after a message:", m)
	}
	c.Send(Message{Do: "idle"})
	expect("idle")

	// Control goes away and comes back: the program is still the same.
	c.Close()
	c = must(l.Accept())
	if m := hear(c); m.Start != first.Start {
		t.Error("another start number without a start")
	}
	// Control stays away for two minutes.
	c.Close()
	l.Close()
	time.Sleep(1500 * time.Millisecond)
	select {
	case got := <-calls:
		t.Errorf("%q although Control was away only for a moment", got)
	default:
	}
	ahead.Store(alone + time.Second)
	expect("idle")

	l = must(Listen(Path(run)))
	defer l.Close()
	c = must(l.Accept())
	hear(c)
	c.Send(Message{Do: "restart"})
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("it doesn't end")
	}
}

func TestBuildIsTheProgramFile(t *testing.T) {
	a, b := must(Build()), must(Build())
	if a != b || len(a) != 16 {
		t.Error(a, b)
	}
	if other := must(BuildOf("/bin/sh")); other == a {
		t.Error("two files with the same number")
	}
}

// What a hacked relay or tunnel sends must not end Control.
func FuzzReceive(f *testing.F) {
	for _, m := range []string{`{"do":"hello","build":"x","sockets":[{"net":"udp","addr":"[::]:51850"},{"net":"tcp","own":true}]}`,
		`{"do":"state","states":[{"id":"00000000000000000000000000000001","received":1}],"more":true}`, `{}`, `[]`, `x`} {
		f.Add([]byte(m))
	}
	path := filepath.Join(f.TempDir(), "s")
	l := must(Listen(path))
	f.Fuzz(func(t *testing.T, b []byte) {
		a := must(Dial(path))
		c := must(l.Accept())
		defer c.Close()
		a.c.Write(b)
		a.Close()
		if m, fds, err := c.Receive(); err == nil && (len(fds) != 0 || len(m.Sockets) > perPart*maxParts) {
			t.Error(m, fds)
		}
	})
}
