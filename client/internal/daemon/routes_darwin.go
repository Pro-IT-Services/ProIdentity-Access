//go:build darwin

package daemon

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"time"
)

// assignAddresses assigns IP addresses to the named interface on macOS.
func assignAddresses(iface string, addresses []string) error {
	for _, addr := range addresses {
		parts := strings.SplitN(addr, "/", 2)
		if len(parts) != 2 {
			continue
		}
		ip := strings.TrimSpace(parts[0])
		out, err := exec.Command("ifconfig", iface, "inet", ip, ip, "alias").CombinedOutput()
		if err != nil {
			return fmt.Errorf("ifconfig add %s: %s", addr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// addRoutes adds routes for the given CIDRs through the named interface.
// For 0.0.0.0/0 (full tunnel) we use two /1 routes instead of replacing the
// default route — this matches wg-quick behaviour and ensures the original
// default is still present when the tunnel is torn down.
func addRoutes(iface string, cidrs []string, gateway string) error {
	for _, cidr := range cidrs {
		switch cidr {
		case "0.0.0.0/0":
			exec.Command("route", "-q", "-n", "add", "-inet", "0.0.0.0/1", "-interface", iface).Run()
			exec.Command("route", "-q", "-n", "add", "-inet", "128.0.0.0/1", "-interface", iface).Run()
		case "::/0":
			exec.Command("route", "-q", "-n", "add", "-inet6", "::/1", "-interface", iface).Run()
			exec.Command("route", "-q", "-n", "add", "-inet6", "8000::/1", "-interface", iface).Run()
		default:
			if strings.Contains(cidr, ":") {
				exec.Command("route", "-q", "-n", "add", "-inet6", cidr, "-interface", iface).Run()
			} else {
				exec.Command("route", "-q", "-n", "add", "-inet", cidr, "-interface", iface).Run()
			}
		}
	}
	return nil
}

// addEndpointRoute adds a host route for the WireGuard peer endpoint via the
// real default gateway. This prevents the UDP packets from being routed into
// the tunnel itself (routing loop) when full-tunnel mode is active.
func addEndpointRoute(endpointHost string) {
	gw := defaultGatewayDarwin()
	if gw == "" || endpointHost == "" {
		return
	}
	exec.Command("route", "-q", "-n", "add", "-host", endpointHost, gw).Run()
}

// removeEndpointRoute removes the endpoint protection host route.
func removeEndpointRoute(endpointHost string) {
	if endpointHost == "" {
		return
	}
	exec.Command("route", "-q", "-n", "delete", "-host", endpointHost).Run()
}

// removeRoutes removes routes previously added by addRoutes.
func removeRoutes(iface string, cidrs []string, gateway string) error {
	for _, cidr := range cidrs {
		switch cidr {
		case "0.0.0.0/0":
			exec.Command("route", "-q", "-n", "delete", "-inet", "0.0.0.0/1", "-interface", iface).Run()
			exec.Command("route", "-q", "-n", "delete", "-inet", "128.0.0.0/1", "-interface", iface).Run()
		case "::/0":
			exec.Command("route", "-q", "-n", "delete", "-inet6", "::/1", "-interface", iface).Run()
			exec.Command("route", "-q", "-n", "delete", "-inet6", "8000::/1", "-interface", iface).Run()
		default:
			if strings.Contains(cidr, ":") {
				exec.Command("route", "-q", "-n", "delete", "-inet6", cidr, "-interface", iface).Run()
			} else {
				exec.Command("route", "-q", "-n", "delete", "-inet", cidr, "-interface", iface).Run()
			}
		}
	}
	return nil
}

// defaultGatewayDarwin returns the current IPv4 default gateway.
func defaultGatewayDarwin() string {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
	}
	return ""
}

// setDNS makes macOS use the DNS servers of a WireGuard connection (see dns.go).
func setDNS(iface string, servers []string) error {
	if len(servers) == 0 {
		return nil
	}
	c, ok := wireGuardDNS(servers)
	if !ok {
		return fmt.Errorf("no valid DNS server in %q", servers)
	}
	return setServiceDNS(iface, nextDNSOrder(), c)
}

func setServiceDNS(id string, order int, c dnsConfig) error {
	out, err := runScutil(setDNSScript(id, order, c))
	if err != nil {
		return fmt.Errorf("scutil: %w", err)
	}
	// scutil says nothing if it worked, and reports success either way.
	if out != "" {
		return fmt.Errorf("scutil: %s", out)
	}
	return nil
}

// clearInterface cleans up any lingering DNS state for the interface.
// Routes and the utun device itself are removed automatically by the kernel
// when the TUN file descriptor is closed.
func clearInterface(iface string) {
	_, _ = runScutil(removeDNSScript(dnsKey(iface)))
}

// RemoveStaleDNS removes the DNS servers of connections that ended with an
// earlier run of this service, for example because it crashed. Nothing would
// answer at them any more. Call it before any connection.
func RemoveStaleDNS() {
	out, err := runScutil(listDNSScript)
	if err != nil {
		log.Printf("warn: list DNS settings: scutil: %v", err)
		return
	}
	if keys := ownDNSKeys(out); len(keys) > 0 {
		log.Printf("Removing DNS settings of an earlier run: %s", strings.Join(keys, ", "))
		_, _ = runScutil(removeDNSScript(keys...))
	}
}

func runScutil(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
