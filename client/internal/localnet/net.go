package localnet

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

func dialTCP(ctx context.Context, ap netip.AddrPort, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		return err
	}
	return conn.Close()
}

// vpnAdapterText: adapter names and descriptions of VPN adapters: this
// app's WireGuard (Wintun) and OpenVPN (ovpn-dco, tap-windows6, named
// "ProIdentity OpenVPN ...") adapters, and other VPN clients' ones.
func vpnAdapterText(s string) bool {
	s = strings.ToLower(s)
	for _, k := range []string{"wireguard", "wintun", "openvpn", "ovpn-dco", "tap-windows", "tap0901", "data channel offload"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// tunnelNamePrefix: interface names of tunnels on macOS and other unix
// systems (utun is also what the system VPN and this app use on macOS).
func tunnelNamePrefix(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"utun", "tun", "tap", "ipsec", "ppp", "wg", "ovpn"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}
