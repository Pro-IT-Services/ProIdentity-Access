//go:build !windows

package localnet

import (
	"net"
	"net/netip"
	"strings"
)

func systemInterfaces() ([]Iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(ifs))
	for _, i := range ifs {
		ifc := Iface{
			Name:     i.Name,
			Up:       i.Flags&net.FlagUp != 0,
			Loopback: i.Flags&net.FlagLoopback != 0,
			// utun/ppp/ipsec are point-to-point; also go by name.
			Tunnel: i.Flags&net.FlagPointToPoint != 0 || tunnelNamePrefix(i.Name) || vpnAdapterText(i.Name),
			DialUp: strings.HasPrefix(i.Name, "ppp"),
		}
		addrs, err := i.Addrs()
		if err == nil {
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if na, ok := netip.AddrFromSlice(ip); ok {
					ifc.Addrs = append(ifc.Addrs, na.Unmap())
				}
			}
		}
		out = append(out, ifc)
	}
	return out, nil
}
