package direct

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var classNet = "/sys/class/net" // tests have others

// cardTo asks the kernel by which card it sends what belongs to this very connection. A rule can be for a single port.
func cardTo(local, server netip.AddrPort) (card string, ok bool) {
	index, ok := route(local, server)
	if !ok {
		return "", false
	}
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return "", false
	}
	return i.Name, whole(local, server, i.MTU)
}

func route(from, to netip.AddrPort) (index int, ok bool) {
	local, server := from.Addr(), to.Addr()
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, false
	}
	defer unix.Close(s)
	family := byte(unix.AF_INET)
	if server.Is6() {
		family = unix.AF_INET6
	}
	native := binary.NativeEndian
	attribute := func(b []byte, kind uint16, value ...byte) []byte {
		b = native.AppendUint16(b, uint16(unix.SizeofRtAttr+len(value)))
		b = append(native.AppendUint16(b, kind), value...)
		return append(b, make([]byte, -len(value)&3)...)
	}
	b := make([]byte, unix.SizeofNlMsghdr, 128)
	b = append(b, family, byte(server.BitLen()), byte(local.BitLen()), 0, 0, 0, 0, 0, 0, 0, 0, 0) // rtmsg
	b = attribute(b, unix.RTA_DST, server.AsSlice()...)
	b = attribute(b, unix.RTA_SRC, local.AsSlice()...)
	b = attribute(b, unix.RTA_IP_PROTO, unix.IPPROTO_TCP)
	b = attribute(b, unix.RTA_SPORT, binary.BigEndian.AppendUint16(nil, from.Port())...)
	b = attribute(b, unix.RTA_DPORT, binary.BigEndian.AppendUint16(nil, to.Port())...)
	*(*unix.NlMsghdr)(unsafe.Pointer(&b[0])) = unix.NlMsghdr{Len: uint32(len(b)), Type: unix.RTM_GETROUTE, Flags: unix.NLM_F_REQUEST, Seq: 1}
	limit := unix.NsecToTimeval(int64(2 * time.Second))
	if unix.SetsockoptTimeval(s, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &limit) != nil || unix.Sendto(s, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return 0, false
	}
	a := make([]byte, 8<<10)
	n, _, err := unix.Recvfrom(s, a, 0)
	const head = unix.SizeofNlMsghdr + unix.SizeofRtMsg
	if err != nil || n < head || native.Uint16(a[4:]) != unix.RTM_NEWROUTE || a[unix.SizeofNlMsghdr+7] != unix.RTN_UNICAST {
		return 0, false
	}
	for a = a[head:min(n, int(native.Uint32(a)))]; len(a) >= unix.SizeofRtAttr; {
		size, kind := int(native.Uint16(a)), native.Uint16(a[2:])
		if size < unix.SizeofRtAttr || size > len(a) {
			return 0, false
		}
		switch value := a[unix.SizeofRtAttr:size]; {
		case kind == unix.RTA_OIF && len(value) == 4:
			index = int(native.Uint32(value))
		case kind == unix.RTA_ENCAP || kind == unix.RTA_ENCAP_TYPE: // the route itself packs everything into something else
			return 0, false
		}
		a = a[min(len(a), (size+3)&^3):]
	}
	return index, index > 0
}

// whole says whether the packets of this connection have the full size of the card. An IPsec connection has no card of its own, and may be for these two
// ports only, but it makes them smaller. Only the socket itself knows that, and it is one of this program. If there is none, the connection has ended, and
// nobody is warned of it any more.
func whole(local, server netip.AddrPort, mtu int) bool {
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false
	}
	for _, f := range files {
		s, err := strconv.Atoi(f.Name())
		if err != nil {
			return false
		}
		from, e1 := unix.Getsockname(s)
		to, e2 := unix.Getpeername(s)
		if e1 != nil || e2 != nil || end(from) != local || end(to) != server {
			continue
		}
		size := 0
		if server.Addr().Is6() {
			size, err = unix.GetsockoptInt(s, unix.IPPROTO_IPV6, unix.IPV6_MTU)
		} else {
			size, err = unix.GetsockoptInt(s, unix.IPPROTO_IP, unix.IP_MTU)
		}
		return err == nil && size >= mtu
	}
	return true
}

func end(s unix.Sockaddr) netip.AddrPort {
	switch s := s.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(s.Addr), uint16(s.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(s.Addr).Unmap(), uint16(s.Port))
	}
	return netip.AddrPort{}
}

// real says whether a card is one: a device on a bus of this machine, which also those of a virtual machine are. What only stands before cards
// (bridge, bond, VLAN) is as real as all of them: behind a single other one in a bridge the server could be at the end of a VPN.
func real(card string) bool { return isReal(card, 0) }

func isReal(card string, deep int) bool {
	at := filepath.Join(classNet, card)
	there := func(what string) bool { _, err := os.Stat(filepath.Join(at, what)); return err == nil }
	kind, err := os.ReadFile(filepath.Join(at, "uevent"))
	if err != nil || deep > 3 || there("tun_flags") {
		return false
	}
	what := ""
	for l := range strings.Lines(string(kind)) {
		if k, ok := strings.CutPrefix(strings.TrimSpace(l), "DEVTYPE="); ok {
			what = k
		}
	}
	behind := func(pattern string) (all []string) {
		found, _ := filepath.Glob(filepath.Join(at, pattern))
		for _, f := range found {
			all = append(all, strings.TrimPrefix(filepath.Base(f), "lower_"))
		}
		return all
	}
	switch what {
	case "bridge", "bond", "vlan", "macvlan", "ipvlan":
		cards := append(behind("lower_*"), behind("brif/*")...)
		for _, c := range cards {
			if !isReal(c, deep+1) {
				return false
			}
		}
		return len(cards) > 0
	case "", "wlan", "dsa": // an ordinary card says nothing
		return there("device")
	}
	return false // also "wwan": there everybody is in the network of a provider
}
