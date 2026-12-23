//go:build !windows && !darwin

package localnet

import (
	"context"
	"net/netip"
	"time"
)

// Other platforms: only TCP probes are supported; a port-less probe counts
// as not passing.
func ping(context.Context, netip.Addr, time.Duration) error { return ErrPingUnsupported }
