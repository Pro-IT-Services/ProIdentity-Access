package papers

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Switch is GET /api/v1/remote/switch, for full admins: the page in the panel on which somebody switches remote management on
// and off. It gives nobody any right: afterwards somebody still has to set it up in the app (Status).
type Switch struct {
	State  string `json:"state"`            // State…. The page is there with StateOff, too
	Paused string `json:"paused,omitempty"` // it is on, and this is why nothing works, in English
	Needs  []Need `json:"needs"`            // in the order of the page
	// Found are the addresses of this machine that may be chosen (MayListen). In Docker they are those that .env names.
	Found     []netip.Addr `json:"found"`
	Addresses []netip.Addr `json:"addresses"` // chosen
	Port      uint16       `json:"port"`
	Outside   Outside      `json:"outside"`
	// Internet: whoever has opened the page comes over the internet or has used a public address, or this machine has no other one. So app and
	// computers need the port for outside (Outside), and the page proposes it.
	Internet bool `json:"internet"`
}

// Need is one line of what must be true, looked at anew with each GET, and every hour while it is on.
type Need struct {
	What string `json:"what"` // Need…
	OK   bool   `json:"ok"`
	Must bool   `json:"must"`         // without it nobody can switch it on
	Is   string `json:"is,omitempty"` // how it is, in English
	Do   string `json:"do,omitempty"` // how to put it right. Exactly if it isn't OK
}

const (
	NeedHTTPS   = "https"      // the panel was opened with https://. Devices and apps need that address, too
	NeedAdmin   = "admin"      // whoever switches it on is a full admin with 2FA
	NeedAddress = "address"    // where the computers reach it. Without an address in a local network only through the port for outside, and over the VPN
	NeedPort    = "port"       // the port is free on the chosen addresses, for TCP
	NeedDisk    = "disk"       // FreeDisk is free where the recordings go
	NeedParts   = "containers" // only in Docker: relay, tunnel and guard run
	NeedFilter  = "filter"     // not a must, and there only if somebody has switched the filter for the VPN off: then everybody there reaches the port
	NeedAgents  = "agents"     // not a must: the programs for the devices came with the server, and are genuine
)

// FreeDisk is what has to be free to switch it on. Recordings always leave 15 GB free (D52).
const FreeDisk = 20 << 30

// Ready says whether it can be switched on. The server asks this again itself and never relies on the page.
func (s Switch) Ready() bool {
	return len(s.Needs) > 0 && !slices.ContainsFunc(s.Needs, func(n Need) bool { return n.Must && !n.OK })
}

// SwitchOn is the body of POST /api/v1/remote/switch/on. The answer is 204, or 409 not-ready. POST …/switch/off has none.
type SwitchOn struct {
	Addresses []netip.Addr `json:"addresses"` // none, if this machine has only a public one
	Port      uint16       `json:"port"`      // DefaultPort, if nobody has chosen another one
	// Outside opens the port of the tunnel at once, for apps and computers that come over the internet.
	Outside bool `json:"outside"`
}

const DefaultPort = 7443

// Check compares it with the addresses that this machine has.
func (s SwitchOn) Check(own []netip.Addr) error {
	if len(s.Addresses) == 0 && !s.Outside {
		return errors.New("papers: no address is chosen, and the port for computers outside isn't either")
	}
	for _, a := range s.Addresses {
		if !MayListen(a) || !slices.Contains(own, a) {
			return fmt.Errorf("papers: %v isn't an address of this server in a local network", a)
		}
	}
	// Above it Linux takes ports for its own connections.
	if s.Port < 1024 || s.Port > 32767 {
		return errors.New("papers: the port has to be one from 1024 to 32767")
	}
	return nil
}

// shared are addresses that some VPNs give, and providers inside their own network. Nobody comes from there over the internet.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// Near says whether an address lies in the company's own networks or its VPN. The private port is only there, whatever a server says. From
// outside there is only the tunnel.
func Near(a netip.Addr) bool { a = a.Unmap(); return a.IsPrivate() || shared.Contains(a) }

// MayListen: the private port is never open at an address that the internet reaches.
func MayListen(a netip.Addr) bool { return a.IsPrivate() && !a.Is4In6() && a.Zone() == "" }
