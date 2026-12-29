package local

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"proidentity/remote/tunnel/udpbatch"
)

// Socket names an open port. Own means that the program opens it itself, where its
// environment says: in Docker each program has a network of its own.
type Socket struct {
	Net  string         `json:"net"` // tcp or udp
	Addr netip.AddrPort `json:"addr,omitzero"`
	Own  bool           `json:"own,omitempty"`
}

func (s Socket) String() string {
	if s.Own {
		return s.Net + " in its container"
	}
	return s.Net + " " + s.Addr.String()
}

// Valid is for a name that another program has sent. A person reads it (String), and even an
// address can have any characters in its zone.
func (s Socket) Valid() bool {
	return (s.Net == "tcp" || s.Net == "udp") && s.Addr.IsValid() != s.Own && s.Addr.Addr().Zone() == ""
}

// Open opens a port without Go's own network code. That would note every packet that
// arrives, also on the copy that Control only keeps.
func Open(s Socket) (fd int, err error) {
	domain, kind := unix.AF_INET6, unix.SOCK_STREAM
	if s.Addr.Addr().Is4() {
		domain = unix.AF_INET
	}
	if s.Net == "udp" {
		kind = unix.SOCK_DGRAM
	}
	if fd, err = unix.Socket(domain, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0); err != nil {
		return -1, err
	}
	defer func() {
		if err != nil {
			unix.Close(fd)
			fd = -1
		}
	}()
	set := func(level, name, value int) {
		if err == nil {
			err = unix.SetsockoptInt(fd, level, name, value)
		}
	}
	if domain == unix.AF_INET6 { // [::] also takes IPv4
		set(unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
	}
	if s.Net == "tcp" {
		set(unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) // old connections don't stand in the way
		// An app whose computer has left the network says nothing any more. Otherwise Linux would try for 15 minutes to
		// send it the rest, and its sessions would go on so long. Each connection takes this over.
		set(unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 60_000)
	} else {
		if err == nil {
			err = udpbatch.WantInfo(fd, domain == unix.AF_INET6)
		}
		enlarge(fd)
	}
	if err != nil {
		return fd, err
	}
	var at unix.Sockaddr = &unix.SockaddrInet6{Port: int(s.Addr.Port()), Addr: s.Addr.Addr().As16()}
	if domain == unix.AF_INET {
		at = &unix.SockaddrInet4{Port: int(s.Addr.Port()), Addr: s.Addr.Addr().As4()}
	}
	if err = unix.Bind(fd, at); err == nil && s.Net == "tcp" {
		err = unix.Listen(fd, 1024)
	}
	return fd, err
}

// enlarge asks for more room than the 208 KB of most systems, which bursts fill. Control may
// go beyond the system's limit, the programs in Docker get what is allowed.
func enlarge(fd int) {
	const size = 4 << 20
	for _, o := range [][2]int{{unix.SO_RCVBUFFORCE, unix.SO_RCVBUF}, {unix.SO_SNDBUFFORCE, unix.SO_SNDBUF}} {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, o[0], size) != nil {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, o[1], size)
		}
	}
}

// Check asks the kernel what an open socket is. It is an error if it can't be used here: it
// belongs to another network, or somebody has made it deaf or dumb. Everything that a hacked
// program does to its socket also happens to Control's copy.
func Check(fd int) (Socket, error) {
	number := func(level, name int) int {
		n, err := unix.GetsockoptInt(fd, level, name)
		if err != nil {
			return -1
		}
		return n
	}
	s := Socket{Net: "tcp"}
	switch kind := number(unix.SOL_SOCKET, unix.SO_TYPE); {
	case kind == unix.SOCK_DGRAM && number(unix.SOL_SOCKET, unix.SO_PROTOCOL) == unix.IPPROTO_UDP:
		s.Net = "udp"
	case kind != unix.SOCK_STREAM || number(unix.SOL_SOCKET, unix.SO_PROTOCOL) != unix.IPPROTO_TCP:
		return s, errors.New("neither TCP nor UDP") // also a local one
	}
	at, err := unix.Getsockname(fd)
	if err != nil {
		return s, err
	}
	switch at := at.(type) {
	case *unix.SockaddrInet4:
		s.Addr = netip.AddrPortFrom(netip.AddrFrom4(at.Addr), uint16(at.Port))
	case *unix.SockaddrInet6:
		s.Addr = netip.AddrPortFrom(netip.AddrFrom16(at.Addr), uint16(at.Port))
	}

	if err := sameNetwork(fd); err != nil {
		return s, err
	}
	if s.Net == "tcp" && number(unix.SOL_SOCKET, unix.SO_ACCEPTCONN) != 1 {
		return s, errors.New("it no longer listens")
	}
	if _, err := unix.Getpeername(fd); err == nil {
		return s, errors.New("it has a fixed partner")
	}
	if n, err := filterLength(fd); err != nil || n != 0 {
		return s, errors.New("it has a filter")
	}
	if number(unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX) != 0 {
		return s, errors.New("it is tied to one network card")
	}
	if s.Net == "udp" && closedHalf(fd) {
		return s, errors.New("it is closed on one side")
	}
	return s, nil
}

// sameNetwork compares the network that the socket was opened in with the present one. In
// Docker a new container of Control has a new network, and the old addresses lead nowhere.
func sameNetwork(fd int) error {
	n, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGSKNS, 0)
	if e != 0 {
		return fmt.Errorf("its network can't be asked: %w", e)
	}
	defer unix.Close(int(n))
	var its, ours unix.Stat_t
	if err := errors.Join(unix.Fstat(int(n), &its), unix.Stat("/proc/thread-self/ns/net", &ours)); err != nil {
		return err
	}
	if its.Ino != ours.Ino || its.Dev != ours.Dev {
		return errors.New("it belongs to another network")
	}
	return nil
}

// filterLength is the length of the filter program, 0 without one. One of the newer kind is
// an error.
func filterLength(fd int) (int, error) {
	var n uint32
	_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_GET_FILTER, 0, uintptr(unsafe.Pointer(&n)), 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

// closedHalf finds a UDP socket on which somebody has called shutdown. For reading the kernel
// says so. For writing only an attempt shows it: an empty packet to itself.
func closedHalf(fd int) bool {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
	if _, err := unix.Poll(p, 0); err != nil || p[0].Revents&(unix.POLLRDHUP|unix.POLLHUP) != 0 {
		return true
	}
	at, err := unix.Getsockname(fd)
	if err != nil {
		return true
	}
	return errors.Is(unix.Sendto(fd, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, at), syscall.EPIPE)
}

// Build is another one for every program file. It is asked at the start, because an update
// can replace the file at any time.
func Build() (string, error) { return BuildOf("/proc/self/exe") }

func BuildOf(program string) (string, error) {
	f, err := os.Open(program)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)[:8]), nil
}

// UDP and TCP make a socket usable for Go. The number belongs to them afterwards.
func UDP(fd int) (*net.UDPConn, error) {
	f := os.NewFile(uintptr(fd), "port")
	defer f.Close()
	c, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := c.(*net.UDPConn)
	if !ok {
		c.Close()
		return nil, errors.New("not a UDP socket")
	}
	return u, nil
}

func TCP(fd int) (*net.TCPListener, error) {
	f := os.NewFile(uintptr(fd), "port")
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	t, ok := l.(*net.TCPListener)
	if !ok {
		l.Close()
		return nil, errors.New("not a TCP socket")
	}
	return t, nil
}

// Number is the open socket behind c. It is good as long as c is open.
func Number(c syscall.Conn) (n int) {
	n = -1
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { n = int(fd) })
	}
	return n
}
