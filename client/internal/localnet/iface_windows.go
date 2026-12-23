//go:build windows

package localnet

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemInterfaces lists the adapters with GetAdaptersAddresses, which also
// gives the description and type needed to tell VPN adapters apart (the
// Wintun adapter of a WireGuard tunnel is named after the tunnel).
func systemInterfaces() ([]Iface, error) {
	size := uint32(15 * 1024)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER|windows.GAA_FLAG_INCLUDE_GATEWAYS,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || i == 3 {
			return nil, err
		}
	}
	var out []Iface
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		tunnel, dialUp := adapterKind(aa.IfType, name, desc)
		ifc := Iface{
			Name:      name,
			Up:        aa.OperStatus == windows.IfOperStatusUp,
			Loopback:  aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
			Tunnel:    tunnel,
			DialUp:    dialUp,
			NoGateway: aa.FirstGatewayAddress == nil,
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if a, ok := netip.AddrFromSlice(ua.Address.IP()); ok {
				ifc.Addrs = append(ifc.Addrs, a.Unmap())
			}
		}
		out = append(out, ifc)
	}
	return out, nil
}

// adapterKind returns Iface's Tunnel and DialUp for an adapter.
func adapterKind(ifType uint32, name, desc string) (tunnel, dialUp bool) {
	vpn := ifType == windows.IF_TYPE_TUNNEL || vpnAdapterText(name) || vpnAdapterText(desc)
	ppp := ifType == windows.IF_TYPE_PPP
	return vpn || ppp, ppp && !vpn
}
