//go:build linux

// Package fence holds back relay and tunnel: they may only answer. So whoever has taken over one of them reaches
// nothing else from there, although it still has open ports (section 4 of the rules). Control sets the rules on its own
// machine. In Docker it can't see the host's firewall, so there the program guard does it.
package fence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/coreos/go-iptables/iptables"
)

// The rules stand in the table mangle, unless they name another one. It comes before the tables in which firewall programs, Docker and our VPN
// allow something, so none of these can let through what is dropped here.
const mangle = "mangle"

// Rules are those for one program.
type Rules struct {
	rules []rule
	only4 bool
}

type rule struct {
	table, chain string
	words        []string
}

func answersOnly(chain string, what ...string) rule {
	return rule{mangle, chain, append(what, "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "DROP")}
}

// far are all IPv4 addresses that papers.Near doesn't name, without 127.0.0.0/8, which only this machine itself has.
var far = []string{"0.0.0.0-9.255.255.255", "11.0.0.0-100.63.255.255", "100.128.0.0-126.255.255.255", "128.0.0.0-172.15.255.255", "172.32.0.0-192.167.255.255", "192.169.0.0-255.255.255.255"}


// fewStrangers lets 200 new senders a second come to a UDP port. This machine remembers each of them for half a minute, and with a flood of forged
// ones its memory for connections (nf_conntrack) would be full: then every VPN customer loses packets. Whoever is known already isn't counted.
func fewStrangers(port uint16) rule {
	return rule{mangle, "PREROUTING", []string{"-p", "udp", "--dport", strconv.Itoa(int(port)), "-m", "conntrack", "--ctstate", "NEW", "-m", "hashlimit", "--hashlimit-above", "200/second",
		"--hashlimit-burst", "400", "--hashlimit-name", "proidentity-tunnel", "-j", "DROP"}}
}

// Program holds back one on this machine. The first rule catches all that its user opens, the others the ports that Control
// has opened for it: those belong to Control's user.
func Program(user int, port uint16) Rules {
	p := strconv.Itoa(int(port))
	return Rules{rules: []rule{
		answersOnly("OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(user)),
		answersOnly("OUTPUT", "-p", "tcp", "--sport", p),
		answersOnly("OUTPUT", "-p", "udp", "--sport", p),
		fewStrangers(port),
	}}
}

// Published is for the port of the Docker host that leads to the tunnel.
func Published(port uint16) Rules { return Rules{rules: []rule{fewStrangers(port)}} }

// Private is for the relay's port, which is only for this network and the VPN. The internet mustn't reach it either where a provider passes on
// everything that comes to a public address. The relay refuses such senders, but only after they have seen that something is there. So they
// are led to port 1, where nothing is: whatever this machine answers there, it answers at every port that isn't open. The relay has no port at
// a public IPv6 address. On a Docker host at is the address at which Docker has opened the port, otherwise it is empty.
func Private(at netip.Addr, port uint16) Rules {
	r := Rules{only4: true}
	for _, from := range far {
		words := []string{"-p", "tcp", "--dport", strconv.Itoa(int(port)), "-m", "iprange", "--src-range", from, "-j", "REDIRECT", "--to-ports", "1"}
		if at.IsValid() {
			words = append([]string{"-d", at.String() + "/32"}, words...)
		}
		r.rules = append(r.rules, rule{"nat", "PREROUTING", words})
	}
	return r
}

// Container holds back one on the Docker host by its address, on the way to other computers and to the host itself.
func Container(at netip.Addr) Rules {
	return Rules{rules: []rule{answersOnly("PREROUTING", "-s", at.String()+"/32")}, only4: true}
}

func (r Rules) each(f func(*iptables.IPTables, rule) error) error {
	families := []iptables.Protocol{iptables.ProtocolIPv4}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil && !r.only4 {
		families = append(families, iptables.ProtocolIPv6)
	}
	for _, family := range families {
		t, err := iptables.New(iptables.IPFamily(family), iptables.Timeout(10))
		if err != nil {
			return err
		}
		for _, rule := range r.rules {
			if err := f(t, rule); err != nil {
				return err
			}
		}
	}
	return nil
}

// Set puts the missing ones in the first place. missed says how many there were: firewall programs and restarts delete them.
func (r Rules) Set() (missed int, err error) {
	err = r.each(func(t *iptables.IPTables, x rule) error {
		there, err := t.Exists(x.table, x.chain, x.words...)
		if err == nil && !there {
			missed++
			err = t.Insert(x.table, x.chain, 1, x.words...)
		}
		return err
	})
	return missed, err
}

func (r Rules) Remove() error {
	return r.each(func(t *iptables.IPTables, x rule) error { return t.DeleteIfExists(x.table, x.chain, x.words...) })
}

// Routers are the next ones in all routes of this machine. What is sent on from the internet looks as if it came from one of
// them, so the relay refuses them.
func Routers() (list []netip.Addr, err error) {
	type hop struct {
		Gateway string `json:"gateway"`
		Via     struct {
			Host string `json:"host"`
		} `json:"via"`
	}
	for _, family := range []string{"-4", "-6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, "ip", "-j", family, "route", "show", "table", "all").Output()
		cancel()
		if err != nil {
			return nil, fmt.Errorf("ip route: %w", err)
		}
		var routes []struct {
			hop
			Nexthops []hop `json:"nexthops"`
		}
		if len(out) > 0 {
			if err := json.Unmarshal(out, &routes); err != nil {
				return nil, errors.Join(errors.New("ip route says something else than JSON"), err)
			}
		}
		for _, r := range routes {
			for _, h := range append(r.Nexthops, r.hop) {
				for _, s := range []string{h.Gateway, h.Via.Host} {
					if a, err := netip.ParseAddr(s); err == nil {
						list = append(list, a)
					}
				}
			}
		}
	}
	return list, nil
}
