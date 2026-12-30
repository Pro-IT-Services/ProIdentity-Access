package direct

import (
	"context"
	"net/netip"
	"os/exec"
	"time"
)

func ask(program string, args ...string) string {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	out, _ := exec.CommandContext(ctx, program, args...).Output()
	return string(out)
}

// cardTo asks macOS by which card it sends to there.
func cardTo(_, there netip.AddrPort) (card string, ok bool) {
	server, kind := there.Addr(), "-inet"
	if server.Is6() {
		kind = "-inet6"
	}
	return cardOf(ask("/sbin/route", "-n", "get", kind, server.String()))
}

// real: macOS lists its hardware ports, also those of a virtual machine. No VPN has one, whether it is of macOS itself or of somebody else.
func real(card string) bool {
	return hasPort(ask("/usr/sbin/networksetup", "-listallhardwareports"), card)
}
