package wireguard

import (
	"errors"
	"fmt"
	"os"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// CheckUnusedInterface returns an error unless iface exists and has no peers.
// The first connection to a server replaces the interface's whole peer list, so
// adding one that belongs to another tunnel would break that tunnel.
func CheckUnusedInterface(iface string) error {
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl: %w", err)
	}
	defer c.Close()
	dev, err := c.Device(iface)
	return checkUnused(iface, dev, err)
}

func checkUnused(iface string, dev *wgtypes.Device, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("there is no WireGuard interface %s on this machine; create it first", iface)
	case err != nil:
		return fmt.Errorf("interface %s can't be checked: %w", iface, err)
	case len(dev.Peers) > 0:
		return fmt.Errorf("interface %s already has peers (%d): something else uses it, and adding it here would remove them; use an interface without peers", iface, len(dev.Peers))
	}
	return nil
}
