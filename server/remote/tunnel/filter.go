package tunnel

import (
	"encoding/binary"
	"net/netip"
)

const protoTCP = 6

// filter is all that a decrypted packet can pass to get to the TCP/IP stack, and all that
// an answer can pass on its way out. WireGuard has already checked that the sender's address
// belongs to the key. The filter makes sure that nothing but the relay's port exists: no
// ping, no other port, no other protocol than TCP, no fragments.
type filter struct {
	local, remote         netip.Addr // remote is invalid on the server: any device
	localPort, remotePort uint16     // 0 on the side that has no fixed port
	acceptsNothing        bool       // the device: nobody may open a connection to it
}

// allow checks one whole packet. Only plain IPv6 passes, with TCP right behind the fixed
// header. Without extension headers there are no fragments, and nothing to parse.
func (f *filter) allow(p []byte, inbound bool) bool {
	if len(p) < 40+20 || p[0]>>4 != 6 || p[6] != protoTCP || int(binary.BigEndian.Uint16(p[4:6])) != len(p)-40 {
		return false
	}
	src := netip.AddrFrom16([16]byte(p[8:24]))
	dst := netip.AddrFrom16([16]byte(p[24:40]))
	sport := binary.BigEndian.Uint16(p[40:42])
	dport := binary.BigEndian.Uint16(p[42:44])
	if !inbound { // an outgoing packet is looked at as if it came in
		src, dst, sport, dport = dst, src, dport, sport
	}
	if dst != f.local || (f.remote.IsValid() && src != f.remote) {
		return false
	}
	if (f.localPort != 0 && dport != f.localPort) || (f.remotePort != 0 && sport != f.remotePort) {
		return false
	}
	const syn, ack = 0x02, 0x10
	return !(inbound && f.acceptsNothing && p[53]&(syn|ack) == syn)
}
