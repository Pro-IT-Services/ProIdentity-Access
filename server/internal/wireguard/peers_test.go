package wireguard

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A14: the first connection would remove the peers of whoever uses the interface.
func TestOnlyAnInterfaceWithoutPeersIsUnused(t *testing.T) {
	if err := checkUnused("wg5", &wgtypes.Device{}, nil); err != nil {
		t.Errorf("empty interface refused: %v", err)
	}
	for want, err := range map[string]error{
		"already has peers": checkUnused("wg5", &wgtypes.Device{Peers: make([]wgtypes.Peer, 2)}, nil),
		"no WireGuard":      checkUnused("wg5", nil, os.ErrNotExist),
		"can't be checked":  checkUnused("wg5", nil, errors.New("not permitted")),
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
