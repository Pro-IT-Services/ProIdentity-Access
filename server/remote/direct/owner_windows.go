package direct

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// HeldBy says whether this very connection stands now, and belongs to this process. The service asks that itself: the agent, which has the network,
// names only the two ends.
func (p Path) HeldBy(process uint32) bool {
	local, server := p.parts()
	if !local.IsValid() || !server.IsValid() || local.Addr().Unmap().Is4() != server.Addr().Unmap().Is4() {
		return false
	}
	// The rows, as Windows has them: state, local address and port, the other end, process. With IPv6 each address has 16 bytes and a scope, and the state
	// stands behind them.
	const established = 5
	type row struct{ size, state, local, localPort, server, serverPort, process int }
	at, family, size := row{24, 0, 4, 8, 12, 16, 20}, uintptr(windows.AF_INET), 4
	if local.Addr().Unmap().Is6() {
		at, family, size = row{56, 48, 0, 20, 24, 44, 52}, windows.AF_INET6, 16
	}
	var b []byte
	n := uint32(64 << 10)
	for range 5 { // it may have grown meanwhile
		b = make([]byte, n)
		const connectionsWithProcess = 4
		r, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, family, connectionsWithProcess, 0)
		if r == 0 {
			break
		}
		b = nil
		if windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return false
		}
	}
	if len(b) < 4 {
		return false
	}
	end := func(r []byte, address, port int) netip.AddrPort {
		a, _ := netip.AddrFromSlice(r[address : address+size])
		return netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(r[port:]))
	}
	same := func(a, b netip.AddrPort) bool {
		return a.Port() == b.Port() && a.Addr().Unmap().WithZone("") == b.Addr()
	}
	count := binary.LittleEndian.Uint32(b)
	for rest := b[4:]; count > 0 && len(rest) >= at.size; rest, count = rest[at.size:], count-1 {
		if binary.LittleEndian.Uint32(rest[at.state:]) == established && binary.LittleEndian.Uint32(rest[at.process:]) == process &&
			same(local, end(rest, at.local, at.localPort)) && same(server, end(rest, at.server, at.serverPort)) {
			return true
		}
	}
	return false
}
