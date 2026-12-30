package direct

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// cardTo asks Windows by which card it sends to there.
func cardTo(_, there netip.AddrPort) (card string, ok bool) {
	server := there.Addr()
	var to windows.Sockaddr = &windows.SockaddrInet6{Addr: server.As16()}
	if server.Is4() {
		to = &windows.SockaddrInet4{Addr: server.As4()}
	}
	var index uint32
	if windows.GetBestInterfaceEx(to, &index) != nil {
		return "", false
	}
	i, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return "", false
	}
	return i.Name, true
}

// about is what Windows says of a card.
type about struct {
	hardware bool // its driver says so
	kind     uint32
	tunnel   uint32
	device   string // PnPInstanceId: the bus on which it is, and what
	mac      []byte
}

// Buses with real cards, also those of virtual machines (VMBUS, XENVIF). Programs make theirs below ROOT and SWD, whatever the driver says.
var buses = []string{`PCI\`, `USB\`, `SD\`, `VMBUS\`, `XENVIF\`}

const (
	ethernet = 6
	wifi     = 71
)

func (a about) real() bool {
	return a.hardware && a.tunnel == 0 && (a.kind == ethernet || a.kind == wifi) &&
		slices.ContainsFunc(buses, func(b string) bool { return strings.HasPrefix(strings.ToUpper(a.device), b) })
}

// Of the cards that Windows makes itself, these stand before a real one: that of Hyper-V, where a real card is given to its switch, and a team of cards. They
// have the address of a card behind them. A network that is only inside this computer has another one.
var before = []string{`ROOT\VMS_MP\`, `COMPOSITEBUS\MS_IMPLAT_MP\`}

func (a about) standsBefore(all []about) bool {
	return a.tunnel == 0 && a.kind == ethernet && len(a.mac) == 6 && slices.ContainsFunc(before, func(b string) bool { return strings.HasPrefix(strings.ToUpper(a.device), b) }) &&
		slices.ContainsFunc(all, func(o about) bool { return o.real() && bytes.Equal(o.mac, a.mac) })
}

func real(card string) bool {
	i, err := net.InterfaceByName(card)
	if err != nil {
		return false
	}
	a, ok := aboutCard(i.Index)
	if !ok || a.real() {
		return ok
	}
	cards, _ := net.Interfaces()
	var all []about
	for _, c := range cards {
		if o, ok := aboutCard(c.Index); ok && c.Flags&net.FlagUp != 0 {
			all = append(all, o)
		}
	}
	return a.standsBefore(all)
}

func aboutCard(index int) (a about, ok bool) {
	row := windows.MibIfRow2{InterfaceIndex: uint32(index)}
	if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) != nil {
		return a, false
	}
	const hardware, connector = 1 << 0, 1 << 2
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\`+row.InterfaceGuid.String()+`\Connection`, registry.QUERY_VALUE)
	if err != nil {
		return a, false
	}
	defer k.Close()
	device, _, err := k.GetStringValue("PnPInstanceId")
	return about{row.InterfaceAndOperStatusFlags&(hardware|connector) == hardware|connector, row.Type, row.TunnelType, device, bytes.Clone(row.PhysicalAddress[:min(row.PhysicalAddressLength, 32)])}, err == nil
}
