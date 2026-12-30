// Package local is how Control, relay and tunnel talk to each other on one server: single
// packets of JSON over a local socket. Open network sockets travel with them, so relay and
// tunnel need no right to open any. Who the other side is, the kernel says.
package local

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

const (
	maxPacket = 64 << 10
	maxParts  = 100
	// The kernel passes at most 253 sockets with one packet, and a device needs up to 250 bytes.
	perPart = 200
)

// Message is one text of Control, relay or tunnel. Do says what it is about.
//
//	Control to both: hello, listen, unlisten, idle, restart, key. To the tunnel also: devices,
//	to the relay: cut, routers
//	Both to Control: hello, state
//	Root to Control: command, and in Docker guard. Control answers with: answer, or restart
type Message struct {
	Do   string `json:"do"`
	More bool   `json:"more,omitempty"` // the next packet goes on with the same lists

	// hello of relay or tunnel: which program file it is, and another number after each start.
	Build string `json:"build,omitempty"`
	Start string `json:"start,omitempty"`
	// hello of Control to the relay: the tunnel's user number.
	Tunnel int `json:"tunnel,omitempty"`

	// hello, state: the network sockets it holds. listen, unlisten: the ones it gets or shall
	// close. With hello and listen they travel with the packet, in this order.
	Sockets []Socket `json:"sockets,omitempty"`

	Key     *Key                 `json:"key,omitempty"`
	Devices []tunnel.Device      `json:"devices,omitempty"` // all that may connect
	States  []tunnel.DeviceState `json:"states,omitempty"`

	Relay    *RelayKey `json:"relay,omitempty"`
	IDs      []text.ID `json:"ids,omitempty"`      // cut: devices, apps or sessions whose connections end now
	Conns    int       `json:"conns,omitempty"`    // of the relay
	Sessions []text.ID `json:"sessions,omitempty"` // that go through the relay now

	// routers: from these addresses the relay takes no connection. guard: those of the Docker host, with Args for
	// address and port of the relay there, and Text for what is wrong with its firewall rules.
	Routers []netip.Addr `json:"routers,omitempty"`

	Args []string `json:"args,omitempty"`
	Text string   `json:"text,omitempty"`
	Code int      `json:"code,omitempty"`
}

// Key is what the tunnel needs to know about itself.
type Key struct {
	Private tunnel.Key `json:"private"`
	Addr    string     `json:"addr"` // the relay's inner address and port
}

// RelayKey is all that the relay knows: what it proves itself with, and the server's papers,
// which decide about the certificates and tickets that it is shown.
type RelayKey struct {
	Server  papers.Server `json:"server"`
	Private sign.Seeds    `json:"private"`
	PQ      papers.Bytes  `json:"pq"` // its certificates
	Classic papers.Bytes  `json:"classic"`
}

type Conn struct {
	c    *net.UnixConn
	w    sync.Mutex
	wait time.Duration // for Send. 0: 10 seconds
}

// Path is the socket on which Control listens in its run folder.
func Path(run string) string { return filepath.Join(run, "control.sock") }

// LinkPath is where Control takes the links of apps and devices that the relay passes on.
func LinkPath(run string) string { return filepath.Join(run, "link.sock") }

// DoorPath is where it takes those who come to the relay's port without a certificate (relay/door_linux.go).
func DoorPath(run string) string { return filepath.Join(run, "door.sock") }

func Dial(path string) (*Conn, error) {
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	return &Conn{c: c}, nil
}

type Listener struct{ l *net.UnixListener }

// Listen takes the place of a socket that was left behind. Everybody may connect: who may
// do what is decided by the user number (Conn.User).
func Listen(path string) (*Listener, error) {
	l, err := ListenAny("unixpacket", path)
	if err != nil {
		return nil, err
	}
	return &Listener{l}, nil
}

// ListenAny is Listen for another kind of socket.
func ListenAny(network, path string) (*net.UnixListener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *Listener) Accept() (*Conn, error) {
	c, err := l.l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	return &Conn{c: c}, nil
}

func (l *Listener) Close() error { return l.l.Close() }

func (c *Conn) Close() error { return c.c.Close() }

// Hurry is for whoever holds a lock while it sends. The kernel takes in what the other side hasn't read yet, with room
// for each message of ours, and then Send fails after a quarter of a second.
func (c *Conn) Hurry() error {
	raw, err := c.c.SyscallConn()
	if err != nil {
		return err
	}
	c.wait = 250 * time.Millisecond
	return raw.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4<<20) != nil { // some containers have only less
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 4<<20)
		}
	})
}

// GiveUpAfter ends the wait of Receive.
func (c *Conn) GiveUpAfter(d time.Duration) { _ = c.c.SetReadDeadline(time.Now().Add(d)) }

// User is the number of the user who has opened the other side. The kernel noted it then.
func (c *Conn) User() (int, error) { return User(c.c) }

func User(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var e error
	if err := raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if e != nil {
		return 0, e
	}
	return int(cred.Uid), nil
}

// Send writes a message in as many packets as its lists need. fds belong to the sockets of
// a message, except to the ones with Own. They stay open here.
func (c *Conn) Send(m Message, fds ...int) error {
	c.w.Lock()
	defer c.w.Unlock()
	// Whoever doesn't read for so long is stuck.
	if err := c.c.SetWriteDeadline(time.Now().Add(cmp.Or(c.wait, 10*time.Second))); err != nil {
		return err
	}
	sockets, devices, states, sessions := m.Sockets, m.Devices, m.States, m.Sessions
	for {
		m.Sockets, sockets = part(sockets)
		m.Devices, devices = part(devices)
		m.States, states = part(states)
		m.Sessions, sessions = part(sessions)
		m.More = len(sockets)+len(devices)+len(states)+len(sessions) > 0
		var with []int
		for _, s := range m.Sockets {
			if len(fds) > 0 && !s.Own {
				with, fds = append(with, fds[0]), fds[1:]
			}
		}
		b, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if len(b) > maxPacket {
			return fmt.Errorf("message %s has %d bytes", m.Do, len(b))
		}
		var oob []byte
		if len(with) > 0 {
			oob = unix.UnixRights(with...)
		}
		if _, _, err := c.c.WriteMsgUnix(b, oob, nil); err != nil {
			return err
		}
		if !m.More {
			return nil
		}
	}
}

func part[T any](list []T) (now, later []T) {
	n := min(len(list), perPart)
	return list[:n], list[n:]
}

// Receive waits for a whole message. The sockets that came with it belong to the caller,
// also if it returns an error.
func (c *Conn) Receive() (m Message, fds []int, err error) { return c.receive(maxParts) }

// Hello is Receive for the first message of a program: one packet, within this time.
func (c *Conn) Hello(within time.Duration) (m Message, fds []int, err error) {
	c.GiveUpAfter(within)
	if m, fds, err = c.receive(1); err == nil {
		err = c.c.SetReadDeadline(time.Time{})
	}
	if err == nil && m.Do != "hello" {
		err = fmt.Errorf("%q isn't a hello", m.Do)
	}
	return m, fds, err
}

func (c *Conn) receive(parts int) (m Message, fds []int, err error) {
	b, oob := make([]byte, maxPacket), make([]byte, unix.CmsgSpace(253*4))
	for n := 1; ; n++ {
		size, oobSize, flags, _, err := c.c.ReadMsgUnix(b, oob)
		if oobSize > 0 {
			got, e := rights(oob[:oobSize])
			fds = append(fds, got...)
			err = errors.Join(err, e)
		}
		if err != nil {
			return m, fds, err
		}
		if size == 0 {
			return m, fds, net.ErrClosed
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			return m, fds, errors.New("a message is too long")
		}
		var next Message
		if err := json.Unmarshal(b[:size], &next); err != nil {
			return m, fds, err
		}
		if max(len(next.Sockets), len(next.Devices), len(next.States), len(next.Sessions)) > perPart {
			return m, fds, errors.New("more in one packet than we ever send")
		}
		next.Sockets = append(m.Sockets, next.Sockets...)
		next.Devices = append(m.Devices, next.Devices...)
		next.States = append(m.States, next.States...)
		next.Sessions = append(m.Sessions, next.Sessions...)
		if m = next; !m.More {
			return m, fds, nil
		}
		if n == parts {
			return m, fds, errors.New("a message is too long")
		}
	}
}

func rights(oob []byte) (fds []int, err error) {
	list, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	for i := range list {
		got, e := unix.ParseUnixRights(&list[i])
		fds, err = append(fds, got...), errors.Join(err, e)
	}
	return fds, err
}

func CloseAll(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}
