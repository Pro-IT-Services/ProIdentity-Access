//go:build windows

package localnet

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestAdapterKind(t *testing.T) {
	for _, c := range []struct {
		ifType         uint32
		name, desc     string
		tunnel, dialUp bool
	}{
		{windows.IF_TYPE_PPP, "Provider", "Provider", true, true},
		{windows.IF_TYPE_PPP, "Office", "WireGuard Tunnel", true, false},
		{windows.IF_TYPE_TUNNEL, "Teredo", "Microsoft Teredo Tunneling Adapter", true, false},
		{windows.IF_TYPE_ETHERNET_CSMACD, "Ethernet", "TAP-Windows Adapter V9", true, false},
		{windows.IF_TYPE_ETHERNET_CSMACD, "Ethernet", "Realtek PCIe GbE Family Controller", false, false},
	} {
		if tunnel, dialUp := adapterKind(c.ifType, c.name, c.desc); tunnel != c.tunnel || dialUp != c.dialUp {
			t.Errorf("%s (%s): tunnel %v, dial-up %v", c.name, c.desc, tunnel, dialUp)
		}
	}
}
