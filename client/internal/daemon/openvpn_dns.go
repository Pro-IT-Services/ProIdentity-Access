package daemon

import (
	"log"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The DNS servers of an OpenVPN connection. On Windows openvpn sets them itself.
// On macOS it leaves that to a script, which would have to run as root and which
// this app neither ships nor allows. So there the service reads the options and
// sets the servers: those in the profile, and those the server pushes, which
// openvpn reports word for word on the management channel, always before it
// reports that it's connected.

// dnsOptions are the DNS options of a profile or of a server, with the meaning
// openvpn gives them (check_dns_option and dhcp-option in its options.c).
type dnsOptions struct {
	servers map[int]dnsServerOption // dns server <priority> ...
	search  []string                // dns search-domains ...

	dhcpServers []string // dhcp-option DNS, DNS6
	dhcpDomain  string   // dhcp-option DOMAIN
	dhcpSearch  []string // dhcp-option DOMAIN-SEARCH
}

type dnsServerOption struct {
	addresses, domains []string
	port               bool // not the usual one
	transport, dnssec  string
}

// usable reports whether macOS can ask the server the way its options demand.
func (s dnsServerOption) usable() bool {
	return !s.port && (s.transport == "" || s.transport == "plain") && s.dnssec != "yes"
}

func (o *dnsOptions) add(args []string) {
	switch {
	case len(args) == 3 && args[0] == "dhcp-option":
		switch args[1] {
		case "DNS", "DNS6":
			o.dhcpServers = append(o.dhcpServers, args[2])
		case "DOMAIN", "ADAPTER_DOMAIN_SUFFIX":
			o.dhcpDomain = args[2]
		case "DOMAIN-SEARCH":
			o.dhcpSearch = append(o.dhcpSearch, args[2])
		}
	case len(args) >= 3 && args[0] == "dns" && args[1] == "search-domains":
		o.search = append(o.search, args[2:]...)
	case len(args) >= 5 && args[0] == "dns" && args[1] == "server":
		priority, err := strconv.Atoi(args[2])
		if err != nil {
			return
		}
		s := o.servers[priority]
		switch args[3] {
		case "address":
			for _, a := range args[4:] {
				if ap, err := netip.ParseAddrPort(a); err == nil {
					a = ap.Addr().String()
					s.port = s.port || ap.Port() != 53
				}
				s.addresses = append(s.addresses, a)
			}
		case "resolve-domains":
			s.domains = append(s.domains, args[4:]...)
		case "transport":
			s.transport = args[4]
		case "dnssec":
			s.dnssec = args[4]
		}
		if o.servers == nil {
			o.servers = map[int]dnsServerOption{}
		}
		o.servers[priority] = s
	}
}

// mergeDNS combines the options of the profile and the server like openvpn: a
// pushed server replaces the profile's with the same priority, the usable one
// with the lowest priority number is taken, and dhcp-option only counts if
// there are no "dns server" options.
func mergeDNS(profile, pushed dnsOptions) (dnsConfig, bool) {
	servers := maps.Clone(profile.servers)
	if servers == nil {
		servers = map[int]dnsServerOption{}
	}
	for priority, s := range pushed.servers {
		if priority >= 0 { // the ones below are for profiles only
			servers[priority] = s
		}
	}
	search := slices.Concat(profile.search, pushed.search)
	if len(servers) > 0 {
		for _, priority := range slices.Sorted(maps.Keys(servers)) {
			if s := servers[priority]; s.usable() {
				return newDNSConfig(s.addresses, s.domains, search)
			}
		}
		return dnsConfig{}, false
	}
	domain := pushed.dhcpDomain
	if domain == "" {
		domain = profile.dhcpDomain
	}
	search = slices.Concat(search, []string{domain}, profile.dhcpSearch, pushed.dhcpSearch)
	return newDNSConfig(slices.Concat(profile.dhcpServers, pushed.dhcpServers), nil, search)
}

// profileDNS is what a profile says about DNS.
type profileDNS struct {
	options dnsOptions
	filters []pullFilter
	noPull  bool // route-nopull: the server's DNS options don't count either
}

type pullFilter struct {
	accept bool
	prefix string
}

func readProfileDNS(cfg string) profileDNS {
	var p profileDNS
	lines := strings.Split(strings.TrimPrefix(cfg, "\xEF\xBB\xBF"), "\n")
	for i := 0; i < len(lines); i++ {
		args, ok := openvpnTokens(lines[i])
		if !ok || len(args) == 0 {
			continue
		}
		if name := args[0]; len(args) == 1 && strings.HasPrefix(name, "<") {
			end, err := inlineBlockEnd(lines, i+1, "</"+name[1:], 0)
			if err != nil || end < 0 {
				return p // checkOpenVPNConfig has refused it
			}
			i = end
			continue
		}
		args[0] = strings.TrimPrefix(args[0], "--")
		if len(args) > 2 && args[0] == "setenv" && args[1] == "opt" {
			args = args[2:]
		}
		switch {
		case args[0] == "route-nopull":
			p.noPull = true
		case args[0] == "pull-filter" && len(args) == 3:
			p.filters = append(p.filters, pullFilter{args[1] == "accept", args[2]})
		default:
			p.options.add(args)
		}
	}
	return p
}

// accepts reports whether the profile lets the server set option. Of its
// pull-filter lines the first that fits decides.
func (p profileDNS) accepts(option string) bool {
	if p.noPull {
		return false
	}
	for _, f := range p.filters {
		if strings.HasPrefix(option, f.prefix) {
			return f.accept
		}
	}
	return true
}

// pushedOptions reads the options from a management log line. Only openvpn's own
// message counts, matched from its start: other lines repeat text that comes
// from whoever answered the connection.
//
//	>LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,route ...,dns ...'
func pushedOptions(line string) []string {
	f := strings.SplitN(strings.TrimPrefix(line, ">LOG:"), ",", 3)
	if len(f) != 3 {
		return nil
	}
	list, ok := strings.CutPrefix(f[2], "PUSH: Received control message: 'PUSH_REPLY,")
	if !ok {
		return nil
	}
	return strings.Split(strings.TrimSuffix(list, "'"), ",")
}

// sessionDNS keeps the DNS servers of one session in place while it's connected.
// It's nil where openvpn does that itself.
type sessionDNS struct {
	id      string
	order   int
	profile profileDNS
	set     func(id string, order int, c dnsConfig) error
	clear   func(id string)

	mu     sync.Mutex
	pushed dnsOptions
	active bool
	ended  bool
}

// logLine collects what the server pushes. A long list comes in several messages.
func (d *sessionDNS) logLine(line string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, option := range pushedOptions(line) {
		option = strings.TrimSpace(option)
		if args, ok := openvpnTokens(option); ok && d.profile.accepts(option) {
			d.pushed.add(args)
		}
	}
}

func (d *sessionDNS) up() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := mergeDNS(d.profile.options, d.pushed)
	if !ok || d.ended {
		return
	}
	d.active = true
	if err := d.set(d.id, d.order, c); err != nil {
		log.Printf("warn: set DNS for %s: %v", d.id, err)
	}
}

// down removes the servers while the connection is being made again: they can't
// be reached, and the VPN server's own name has to be looked up elsewhere.
func (d *sessionDNS) down() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pushed = dnsOptions{}
	if d.active {
		d.active = false
		d.clear(d.id)
	}
}

// end is down for good: a late "connected" can't bring the servers back.
func (d *sessionDNS) end() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.ended = true
	d.mu.Unlock()
	d.down()
}
