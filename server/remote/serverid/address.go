package serverid

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"

	"proidentity/remote/text"
)

// MayGo is the one rule for every address at which an installer or agent looks for its server, and that server and app put into an installer.
// host stands there without a port. Every IP address is fine. A name needs a permit whose domain is this name, or lies above it. p is nil
// without one. An error is a Reason, and then nobody goes there.
func MayGo(host string, p *text.PermitServer) error {
	ip, name, err := readHost(host)
	switch {
	case err != nil:
		return err
	case ip.IsValid(), p != nil && p.Domain != nil && (name == *p.Domain || strings.HasSuffix(name, "."+*p.Domain)):
		return nil
	case p == nil || p.Domain == nil:
		return NeedsPermit
	}
	return OtherDomain
}

// MayGoTo is MayGo for an address like https://vpn.example.com:8443.
func MayGoTo(address string, p *text.PermitServer) error {
	u, err := url.Parse(address)
	if err != nil {
		return BadAddress
	}
	return MayGo(u.Hostname(), p)
}

// IsIP says whether an address like https://192.168.1.10:8443 has an IP address in it. A web server mostly has no certificate that counts
// there, so it isn't checked. Whoever goes there checks signatures or a checksum instead.
func IsIP(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	ip, _, err := readHost(u.Hostname())
	return err == nil && ip.IsValid()
}

// In the last part a number would be an IP address written in another way, as some programs read it: 0x7f.1, 10.1, 2130706433.
var (
	hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	number   = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)
)

// readHost gives either the IP address or the name, in the one form in which names are compared: small letters, foreign ones as xn--, no dot
// at the end. An IP address in another form than the usual one is none.
func readHost(host string) (ip netip.Addr, name string, err error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4In6() || ip.Zone() != "" {
			return netip.Addr{}, "", BadAddress
		}
		return ip, "", nil
	}
	name, err = idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || len(name) > 253 || !hostName.MatchString(name) || number.MatchString(name) {
		return ip, "", BadAddress
	}
	return ip, name, nil
}

// Name gives a domain in the form in which a permit names it, or a Reason. An IP address is none.
func Name(host string) (string, error) {
	_, name, err := readHost(host)
	if err == nil && !strings.Contains(name, ".") {
		err = BadAddress
	}
	return name, err
}
