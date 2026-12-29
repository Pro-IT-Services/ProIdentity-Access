package papers

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"proidentity/remote/text"
)

// Computers outside the company's network, and what a computer hears about a server before it trusts it.

// AgentServer is GET /api/v1/remote/agent/server?key=…: who the server is. Nothing of it is signed as a whole. The code of the main key
// that the computer has from its installer decides about the keys, and the owner of ProIdentity Access has signed the permit.
type AgentServer struct {
	Server
	Permit *text.Signed `json:"permit,omitempty"` // text.PermitServer. None: the server isn't verified
}

// ServerQuery is what stands behind the address of that call: the code of the main key, from the installer or the line. So a stranger on
// the internet hears the same as from a server on which remote management is off.
func ServerQuery(lineCode string) (string, error) {
	p, err := readLineCode(lineCode)
	return "?key=" + p.key, err
}

// AsksFor is the server's side: whoever asks knows the code of its main key.
func AsksFor(key string, mainKey text.Pair) bool {
	sum, err := text.Sum(text.KeyMain{Keys: mainKey})
	return err == nil && strings.EqualFold(key, text.ListCode(sum))
}

// ErrOtherServer: a question names another main key than ours, or none can be read. A stranger hears the same as when it is off.
var ErrOtherServer = errors.New("papers: the question names another main key")

// Outside is how it stands with computers outside: in Switch for the panel, and GET /v1/app/outside for whoever manages access.
type Outside struct {
	On bool `json:"on"` // the port of the tunnel is open
	// Address is where computers outside find it, a name or an address with the port: what the router forwards.
	Address string `json:"address"`
	Port    uint16 `json:"port"`            // UDP, of this machine
	To      string `json:"to"`              // this machine's address in the local network, for the router
	Last    int64  `json:"last,omitempty"`  // when a computer has come through the tunnel for the last time. 0: never, so perhaps the router doesn't forward it yet
	Ready   bool   `json:"ready"`           // the port can be opened. In Docker only after docker/remote.sh outside
	Lacks   string `json:"lacks,omitempty"` // what to do otherwise, in English
}

// SetOutside is the body of POST /api/v1/remote/switch/outside. Making an installer for outside switches it on, too, with what is
// stored or proposed.
type SetOutside struct {
	On      bool   `json:"on"`
	Address string `json:"address"`
}

// TunnelPort is the port of the tunnel. Beside the ports of WireGuard, so nobody takes one for the other.
const TunnelPort = 51850

func (s SetOutside) Check() error {
	host, port, err := net.SplitHostPort(s.Address)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || n == 0 || strings.Contains(host, ":") && net.ParseIP(host) == nil || !plainHost.MatchString(s.Address) {
		return errors.New("papers: this isn't an address like vpn.example.com:51850")
	}
	return nil
}

// CheckOutside is for the address in an installer for computers outside: nobody out there reaches a private one.
func CheckOutside(address string) error {
	if err := CheckAddress(address); err != nil {
		return err
	}
	u, _ := url.Parse(address)
	if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) || !strings.ContainsAny(u.Hostname(), ".:") {
		return errors.New("papers: from outside nobody reaches this address. Open the panel under the one that works from everywhere")
	}
	return nil
}
