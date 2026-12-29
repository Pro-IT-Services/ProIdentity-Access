package local

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type atomicDuration struct{ v atomic.Int64 }

func (a *atomicDuration) Load() time.Duration   { return time.Duration(a.v.Load()) }
func (a *atomicDuration) Store(d time.Duration) { a.v.Store(int64(d)) }

// Everything that a hacked program could do to a port so that it stays useless for the next
// one.
func TestCheckFindsSpoiledSockets(t *testing.T) {
	nothing := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	filter := func(fd int) error {
		return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &nothing[0]})
	}
	card := func(fd int) error { return unix.BindToDevice(fd, "lo") }
	for _, c := range []struct {
		name, network, want string
		spoil               func(fd int) error
	}{
		{"UDP with a fixed partner", "udp", "fixed partner", func(fd int) error {
			return unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
		}},
		{"UDP with a filter", "udp", "filter", filter},
		{"TCP with a filter", "tcp", "filter", filter},
		{"UDP on one card", "udp", "network card", card},
		{"TCP on one card", "tcp", "network card", card},
		{"UDP closed for reading", "udp", "one side", func(fd int) error { unix.Shutdown(fd, unix.SHUT_RD); return nil }},
		{"UDP closed for writing", "udp", "one side", func(fd int) error { unix.Shutdown(fd, unix.SHUT_WR); return nil }},
		{"TCP no longer listening", "tcp", "listens", func(fd int) error { return unix.Shutdown(fd, unix.SHUT_RDWR) }},
	} {
		fd, s := open(t, c.network, "127.0.0.1:0")
		// The kernel says it of the same socket under another number: what the program does to
		// its own also happens to the copy.
		theirs := must(unix.Dup(fd))
		defer unix.Close(theirs)
		if err := c.spoil(theirs); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got, err := Check(fd)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if got.Net != s.Net {
			t.Errorf("%s: it is called %v", c.name, got)
		}
	}
	for name, make := range map[string]func() (int, error){
		"a local socket": func() (int, error) { return unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0) },
		"a local socket that listens": func() (int, error) {
			fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err == nil {
				err = errors.Join(unix.Bind(fd, &unix.SockaddrUnix{Name: "@pi-test"}), unix.Listen(fd, 1))
			}
			return fd, err
		},
		"a raw socket": func() (int, error) { return unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP) },
		"a TCP socket that never listened": func() (int, error) {
			return unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		},
	} {
		fd, err := make()
		if err != nil {
			t.Logf("%s: %v", name, err)
			continue
		}
		if s, err := Check(fd); err == nil {
			t.Errorf("%s counts as %v", name, s)
		}
		unix.Close(fd)
	}
}

// The test itself: an empty packet to itself is all that Check sends.
func TestCheckLeavesAGoodSocketAlone(t *testing.T) {
	fd, s := open(t, "udp", "127.0.0.1:0")
	c := must(UDP(must(unix.Dup(fd))))
	defer c.Close()
	b := make([]byte, 10)
	c.SetReadDeadline(time.Now().Add(time.Second))
	if n, from, err := c.ReadFromUDPAddrPort(b); err != nil || n != 0 || from != s.Addr {
		t.Error(n, from, err)
	}
	must(net.Dial("udp", s.Addr.String())).Write([]byte("hello"))
	if n, _, err := c.ReadFromUDPAddrPort(b); err != nil || string(b[:n]) != "hello" {
		t.Error(string(b[:n]), err)
	}
}

func TestCheckRefusesASocketOfAnotherNetwork(t *testing.T) {
	needRoot(t)
	fd := -1
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // and never back: this thread stays in its own network
		err := unix.Unshare(unix.CLONE_NEWNET)
		if err == nil {
			fd, err = Open(Socket{Net: "udp", Addr: netip.MustParseAddrPort("0.0.0.0:0")})
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Skip("no second network here:", err)
	}
	defer unix.Close(fd)
	if _, err := Check(fd); err == nil || !strings.Contains(err.Error(), "network") {
		t.Error(err)
	}
}

func TestOpen(t *testing.T) {
	if fd, err := Open(Socket{Net: "tcp", Addr: netip.MustParseAddrPort("192.0.2.77:7443")}); err == nil {
		unix.Close(fd)
		t.Error("opened on an address that isn't there")
	}
	// The port is free again at once, although a connection is still ending.
	fd, s := open(t, "tcp", "127.0.0.1:0")
	l := must(TCP(must(unix.Dup(fd))))
	client := must(net.Dial("tcp", s.Addr.String()))
	server := must(l.Accept())
	server.Close()
	client.Close()
	l.Close()
	unix.Shutdown(fd, unix.SHUT_RDWR)
	if again, err := Open(s); err != nil {
		t.Error(err)
	} else {
		unix.Close(again)
	}

	// [::] takes both, and tells which address was asked.
	fd, s = open(t, "udp", "[::]:0")
	c := must(UDP(must(unix.Dup(fd))))
	defer c.Close()
	must(net.Dial("udp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), s.Addr.Port()).String())).Write([]byte("x"))
	c.SetReadDeadline(time.Now().Add(time.Second))
	for {
		b, oob := make([]byte, 10), make([]byte, 100)
		n, oobSize, _, _, err := c.ReadMsgUDP(b, oob)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			continue // from Check
		}
		if !strings.Contains(string(oob[:oobSize]), "\x7f\x00\x00\x03") {
			t.Errorf("%x", oob[:oobSize])
		}
		break
	}
}

// A connection of the relay doesn't try for longer than a minute to reach somebody who has gone.
func TestGone(t *testing.T) {
	fd, s := open(t, "tcp", "127.0.0.1:0")
	l := must(TCP(must(unix.Dup(fd))))
	defer l.Close()
	defer must(net.Dial("tcp", s.Addr.String())).Close()
	c := must(l.AcceptTCP())
	defer c.Close()
	got := 0
	if err := must(c.SyscallConn()).Control(func(fd uintptr) { got, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT) }); err != nil || got != 60_000 {
		t.Errorf("%d ms, %v", got, err)
	}
}
