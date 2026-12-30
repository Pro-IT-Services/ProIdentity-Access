// Package direct says whether a connection leads to its other end directly in a local network: to a private address, and out through a real
// network card, never through a VPN. Then nobody at this computer is warned of a server without a permit (package warning), because whoever has
// it is in the same network. A fraudster on the phone isn't. He may well bring his victim into a VPN of his own first, and there his server has a private
// address, too. So only the card tells: this computer's own system names it, never the server, and whatever isn't sure isn't direct.
//
// What it can't tell: who else is in the same network, for example of a hotel for its guests, or of a provider that gives its customers private
// addresses at which they reach each other. A router in between is fine, because companies have their servers in another network than their
// computers. So whoever runs that router could lead a private address to somewhere else. And a program with the rights of an administrator can bend connections in the system without any
// card. Whoever can install one doesn't need us.
package direct

import (
	"net"
	"net/netip"
	"strings"
)

// Path is the two ends of a connection of this computer: "192.168.1.20:50123 192.168.1.10:7443". "" is never direct.
type Path string

// Of gives that of a connection. c may be one that runs through it, for example with TLS.
func Of(c net.Conn) Path {
	if c == nil || c.LocalAddr() == nil || c.RemoteAddr() == nil {
		return ""
	}
	return Path(c.LocalAddr().String() + " " + c.RemoteAddr().String())
}

// Direct asks the system now.
func (p Path) Direct() bool {
	from, to := p.ends()
	local, server := from.Addr(), to.Addr()
	// Private are 10/8, 172.16/12, 192.168/16 and fc00::/7. Not 100.64/10: VPNs and providers use it between their customers.
	if !local.IsValid() || !server.IsPrivate() || local == server {
		return false
	}
	card, ok := cardTo(from, to)
	return ok && own(card, local) && real(card)
}

func (p Path) parts() (local, server netip.AddrPort) {
	from, to, _ := strings.Cut(string(p), " ")
	local, _ = netip.ParseAddrPort(from)
	server, _ = netip.ParseAddrPort(to)
	return local, server
}

func (p Path) ends() (local, server netip.AddrPort) {
	a, b := p.parts()
	return unmapped(a), unmapped(b)
}

func unmapped(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

// own says whether a card has this address, in a network with others. VPNs give an address that stands alone.
func own(card string, a netip.Addr) bool {
	i, err := net.InterfaceByName(card)
	if err != nil {
		return false
	}
	all, _ := i.Addrs()
	for _, x := range all {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a {
			return p.Bits() < p.Addr().BitLen()
		}
	}
	return false
}
