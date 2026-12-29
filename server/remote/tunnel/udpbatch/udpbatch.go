// Package udpbatch reads and writes several datagrams per system call where the system can
// do that (Linux), and one at a time elsewhere.
package udpbatch

import (
	"net"
	"net/netip"
	"runtime"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const onLinux = runtime.GOOS == "linux"

// Size is the useful number of packets per call.
func Size() int {
	if onLinux {
		return 32
	}
	return 1
}

type ipv4Conn = ipv4.PacketConn

type batcher interface {
	ReadBatch([]ipv6.Message, int) (int, error)
	WriteBatch([]ipv6.Message, int) (int, error)
}

type Conn struct {
	*net.UDPConn
	pc    batcher // nil where batches don't exist
	state sync.Pool
}

// Sender is where a packet comes from, and which of our addresses it was sent to. To is
// known only if the socket was opened for it (WantInfo).
type Sender struct {
	From netip.AddrPort
	To   netip.Addr
}

func New(c *net.UDPConn) *Conn {
	b := &Conn{UDPConn: c}
	if onLinux {
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP.To4() != nil {
			b.pc = ipv4.NewPacketConn(c)
		} else {
			b.pc = ipv6.NewPacketConn(c)
		}
	}
	b.state.New = func() any {
		m := make([]ipv6.Message, Size())
		for i := range m {
			m[i].Buffers = make([][]byte, 1)
			m[i].OOB = make([]byte, infoSpace)
		}
		return &m
	}
	return b
}

// ReadBatch fills bufs and reports the size and sender of each packet.
func (c *Conn) ReadBatch(bufs [][]byte, sizes []int, from []Sender) (int, error) {
	if c.pc == nil {
		n, ap, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], from[0] = n, Sender{From: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
	mp := c.state.Get().(*[]ipv6.Message)
	defer c.state.Put(mp)
	m := (*mp)[:min(len(bufs), len(*mp))]
	for i := range m {
		m[i].Buffers[0], m[i].Addr, m[i].OOB = bufs[i], nil, m[i].OOB[:infoSpace]
	}
	n, err := c.pc.ReadBatch(m, 0)
	if err != nil {
		return 0, err
	}
	for i := range m[:n] {
		sizes[i] = m[i].N
		from[i] = Sender{To: readInfo(m[i].OOB[:m[i].NN])}
		if u, ok := m[i].Addr.(*net.UDPAddr); ok {
			ap := u.AddrPort()
			from[i].From = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
	}
	return n, nil
}

// WriteBatch sends all bufs. to is nil for a connected socket. info says which of our
// addresses they leave from (Info), nil lets the system choose.
func (c *Conn) WriteBatch(bufs [][]byte, to *net.UDPAddr, info []byte) error {
	if c.pc == nil {
		for _, b := range bufs {
			var err error
			if to == nil {
				_, err = c.Write(b)
			} else {
				_, err = c.WriteToUDP(b, to)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	mp := c.state.Get().(*[]ipv6.Message)
	defer c.state.Put(mp)
	for len(bufs) > 0 {
		m := (*mp)[:min(len(bufs), len(*mp))]
		for i := range m {
			m[i].Buffers[0], m[i].Addr, m[i].OOB = bufs[i], nil, append(m[i].OOB[:0], info...)
			if to != nil { // not simply "= to": that would be a non-nil interface
				m[i].Addr = to
			}
		}
		for sent := 0; sent < len(m); {
			n, err := c.pc.WriteBatch(m[sent:], 0)
			if err != nil {
				return err
			}
			sent += n
		}
		bufs = bufs[len(m):]
	}
	return nil
}
