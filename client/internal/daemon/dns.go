package daemon

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
)

// The DNS servers of a VPN connection on macOS, kept in the system's dynamic
// store (scutil). A connection isn't a network service with addresses, so macOS
// ignores its servers unless they come with the domains they're for; an empty
// domain stands for all names (get_dns_changes and add_supplemental in Apple's
// configd). For each name macOS asks a single entry: the one with the longest
// domain that fits, and among equals the one with the lowest order.

// dnsConfig is what one connection asks for. newDNSConfig makes it: only checked
// values may get into a script for scutil.
type dnsConfig struct {
	servers []string
	match   []string // the names to ask these servers for; empty for all
	search  []string // domains to try for short names, asked at these servers too
}

const (
	// scutil reads lines of up to 2047 bytes and commands of up to 101 words.
	maxDNSServers = 8
	maxDNSDomains = 40
	maxDNSNames   = 1500 // bytes
)

// newDNSConfig keeps the valid values. ok is false if nothing useful is left.
func newDNSConfig(servers, match, search []string) (c dnsConfig, ok bool) {
	for _, s := range servers {
		if ip, ok := dnsServer(s); ok && len(c.servers) < maxDNSServers && !slices.Contains(c.servers, ip) {
			c.servers = append(c.servers, ip)
		}
	}
	count, size := 0, 0
	domains := func(names []string) (out []string) {
		for _, name := range names {
			d, ok := dnsDomain(name)
			if !ok || slices.Contains(out, d) {
				continue
			}
			count, size = count+1, size+len(d)+1
			if count > maxDNSDomains || size > maxDNSNames {
				break
			}
			out = append(out, d)
		}
		return out
	}
	c.match = domains(match)
	c.search = domains(search)
	// Servers for certain names only mustn't get all of them instead.
	return c, len(c.servers) > 0 && (len(match) == 0 || len(c.match) > 0)
}

// wireGuardDNS reads the DNS entries of a WireGuard profile like wg-quick:
// addresses are servers, names are search domains.
func wireGuardDNS(entries []string) (dnsConfig, bool) {
	var servers, search []string
	for _, e := range entries {
		if _, ok := dnsServer(e); ok {
			servers = append(servers, e)
		} else {
			search = append(search, e)
		}
	}
	return newDNSConfig(servers, nil, search)
}

func dnsServer(s string) (string, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return "", false
	}
	return ip.Unmap().String(), true
}

func dnsDomain(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
		for _, c := range []byte(l) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", false
			}
		}
	}
	// A mistyped address isn't a domain.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", false
	}
	return s, true
}

// firstDNSOrder is well before the network's own servers (200000) and those of
// other VPN apps, which macOS counts from 100000.
const firstDNSOrder = 50000

var dnsConnections atomic.Int64

// nextDNSOrder gives each connection its place: of two that both have servers
// for all names, the one made last is asked, and the other again after it ends.
func nextDNSOrder() int {
	if n := firstDNSOrder - dnsConnections.Add(1); n > 0 {
		return int(n)
	}
	return 1
}

const (
	dnsKeyStart = "State:/Network/Service/proidentity-"
	dnsKeyEnd   = "/DNS"
)

// dnsKey names the entry of one connection: id is its network device or the
// folder of its session.
func dnsKey(id string) string { return dnsKeyStart + safeFileName(id) + dnsKeyEnd }

// setDNSScript is the input for scutil that sets the entry of one connection.
func setDNSScript(id string, order int, c dnsConfig) string {
	domains := slices.Clone(c.match)
	if len(domains) == 0 {
		domains = append(domains, `""`)
	}
	for _, d := range c.search {
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}

	var b strings.Builder
	b.WriteString("d.init\n")
	fmt.Fprintf(&b, "d.add ServerAddresses * %s\n", strings.Join(c.servers, " "))
	fmt.Fprintf(&b, "d.add SupplementalMatchDomains * %s\n", strings.Join(domains, " "))
	// One order for each domain, or macOS ignores the entry.
	fmt.Fprintf(&b, "d.add SupplementalMatchOrders * #%s\n", strings.Repeat(fmt.Sprintf(" %d", order), len(domains)))
	if len(c.search) == 0 {
		// macOS would otherwise also try the domains for short names.
		b.WriteString("d.add SupplementalMatchDomainsNoSearch # 1\n")
	}
	fmt.Fprintf(&b, "set %s\n", dnsKey(id))
	return b.String()
}

func removeDNSScript(keys ...string) string {
	return "remove " + strings.Join(keys, "\nremove ") + "\n"
}

// listDNSScript asks for our entries; ownDNSKeys reads the answer.
const listDNSScript = "list " + dnsKeyStart + "[^/]+" + dnsKeyEnd + "\n"

// ownDNSKeys finds the entries this service made in scutil's list.
func ownDNSKeys(listing string) []string {
	var keys []string
	for _, line := range strings.Split(listing, "\n") {
		_, key, _ := strings.Cut(strings.TrimSpace(line), "] = ")
		id := strings.TrimSuffix(strings.TrimPrefix(key, dnsKeyStart), dnsKeyEnd)
		if id != "" && key == dnsKey(id) {
			keys = append(keys, key)
		}
	}
	return keys
}
