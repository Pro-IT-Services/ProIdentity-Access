package udpbatch

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// infoSpace is enough for one address and what the system may put beside it.
const infoSpace = 128

// WantInfo makes the system tell with each packet which of our addresses it was sent to. It
// has to be done before the program locks itself.
func WantInfo(fd int, is6 bool) error {
	if is6 { // it also tells IPv4 addresses then
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
}

func readInfo(b []byte) netip.Addr {
	for len(b) > 0 {
		h, data, rest, err := unix.ParseOneSocketControlMessage(b)
		if err != nil {
			break
		}
		switch {
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(data) >= 16:
			return netip.AddrFrom16([16]byte(data)).Unmap()
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			return netip.AddrFrom4([4]byte(data[8:]))
		}
		b = rest
	}
	return netip.Addr{}
}

// Info says that a packet shall leave from this address of ours. The network card stays
// open: the way back may be another one.
func (c *Conn) Info(from netip.Addr) []byte {
	switch _, only4 := c.pc.(*ipv4Conn); {
	case !from.IsValid():
		return nil
	case only4:
		return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: from.As4()})
	default:
		return unix.PktInfo6(&unix.Inet6Pktinfo{Addr: from.As16()})
	}
}
