package wireguard

import (
	"errors"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeIface is a WireGuard interface that behaves like the one of Linux.
type fakeIface struct {
	mu        sync.Mutex
	peers     map[wgtypes.Key]wgtypes.Peer
	readErr   error
	changeErr error // changing single peers fails, replacing all of them works
}

func (f *fakeIface) Close() error { return nil }

func (f *fakeIface) Device(string) (*wgtypes.Device, error) {
	f.mu.Lock()
	dev := &wgtypes.Device{Peers: slices.Collect(maps.Values(f.peers))}
	f.mu.Unlock()
	time.Sleep(time.Millisecond) // so that two calls at once overlap
	return dev, f.readErr
}

func (f *fakeIface) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cfg.ReplacePeers {
		clear(f.peers)
	} else if f.changeErr != nil {
		return f.changeErr
	}
	seen := map[wgtypes.Key]bool{}
	for _, c := range cfg.Peers {
		if seen[c.PublicKey] {
			return errors.New("a key twice in one call: with many peers wgctrl drops the preshared key of the second")
		}
		seen[c.PublicKey] = true
		if c.Remove {
			delete(f.peers, c.PublicKey)
			continue
		}
		p := f.peers[c.PublicKey] // one that is there keeps its encryption
		p.PublicKey, p.AllowedIPs, p.PersistentKeepaliveInterval = c.PublicKey, c.AllowedIPs, *c.PersistentKeepaliveInterval
		if c.PresharedKey != nil {
			p.PresharedKey = *c.PresharedKey
		}
		for k, other := range f.peers { // an address belongs to whoever got it last
			other.AllowedIPs = slices.DeleteFunc(slices.Clone(other.AllowedIPs), func(ip net.IPNet) bool { return ip.String() == c.AllowedIPs[0].String() })
			f.peers[k] = other
		}
		f.peers[c.PublicKey] = p
	}
	return nil
}

func entry(ip string) PeerEntry {
	pub, _ := wgtypes.GenerateKey()
	psk, _ := wgtypes.GenerateKey()
	return PeerEntry{PublicKey: pub.String(), AssignedIP: ip, PresharedKey: psk.String()}
}

// connected is a server whose peers have all made their encryption.
func connected(t *testing.T, peers ...PeerEntry) (*Manager, *fakeIface) {
	t.Helper()
	f := &fakeIface{peers: map[wgtypes.Key]wgtypes.Peer{}}
	m := &Manager{iface: "wg0", client: f}
	for _, p := range peers {
		if err := m.AddPeer(p.PublicKey, p.AssignedIP, p.PresharedKey); err != nil {
			t.Fatal(err)
		}
	}
	for k, p := range f.peers {
		p.LastHandshakeTime = time.Now()
		f.peers[k] = p
	}
	return m, f
}

// check: these are the only peers, with their addresses and keys, and only those in running still have their encryption.
func (f *fakeIface) check(t *testing.T, want []PeerEntry, running ...PeerEntry) {
	t.Helper()
	if len(f.peers) != len(want) {
		t.Errorf("%d peers, want %d", len(f.peers), len(want))
	}
	for _, w := range want {
		k, _ := parseKey(w.PublicKey)
		p := f.peers[k]
		if len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != w.AssignedIP+"/32" || p.PresharedKey.String() != w.PresharedKey || p.PersistentKeepaliveInterval != 25*time.Second {
			t.Errorf("peer of %s is %+v", w.AssignedIP, p)
		}
		if got := !p.LastHandshakeTime.IsZero(); got != slices.Contains(running, w) {
			t.Errorf("peer of %s: encryption running: %v", w.AssignedIP, got)
		}
	}
}

func TestSyncTouchesOnlyWhatDiffers(t *testing.T) {
	anna, bob, carl, dora := entry("10.8.0.2"), entry("10.8.0.3"), entry("10.8.0.4"), entry("10.8.0.5")
	carlsAddress := entry(carl.AssignedIP)
	moved, newKey := carl, carl
	moved.AssignedIP = dora.AssignedIP
	newKey.PresharedKey = entry("").PresharedKey
	for name, want := range map[string][]PeerEntry{
		"nothing changed":                  {anna, bob, carl},
		"somebody comes":                   {anna, bob, carl, dora},
		"somebody goes":                    {anna, bob},
		"an address goes to somebody else": {anna, bob, carlsAddress},
		"a key gets another address":       {anna, bob, moved},
		"a key gets another preshared key": {anna, bob, newKey},
	} {
		t.Run(name, func(t *testing.T) {
			m, f := connected(t, anna, bob, carl)
			if err := m.SyncAllPeers(want); err != nil {
				t.Fatal(err)
			}
			f.check(t, want, anna, bob, carl)
		})
	}

	t.Run("changed by hand", func(t *testing.T) {
		m, f := connected(t, anna, bob, carl)
		for i, p := range []PeerEntry{bob, carl} {
			k, _ := parseKey(p.PublicKey)
			peer := f.peers[k]
			if i == 0 {
				peer.PersistentKeepaliveInterval = 0
			} else {
				peer.AllowedIPs = append(peer.AllowedIPs, net.IPNet{IP: net.IPv4(10, 1, 0, 0), Mask: net.CIDRMask(16, 32)})
			}
			f.peers[k] = peer
		}
		if err := m.SyncAllPeers([]PeerEntry{anna, bob, carl}); err != nil {
			t.Fatal(err)
		}
		f.check(t, []PeerEntry{anna, bob, carl}, anna)
	})
}

// Whatever goes wrong, nobody without a session stays.
func TestSyncLeavesNobodyBehind(t *testing.T) {
	anna, bob := entry("10.8.0.2"), entry("10.8.0.3")
	for name, c := range map[string]struct {
		readErr, changeErr error
		want               []PeerEntry
	}{
		"the interface can't be read":                {readErr: errors.New("no"), want: []PeerEntry{anna}},
		"a peer can't be removed":                    {changeErr: errors.New("no"), want: []PeerEntry{anna}},
		"nobody has a session":                       {},
		"nobody has a session, and it can't be read": {readErr: errors.New("no")},
	} {
		t.Run(name, func(t *testing.T) {
			m, f := connected(t, anna, bob)
			f.readErr, f.changeErr = c.readErr, c.changeErr
			if err := m.SyncAllPeers(c.want); err != nil {
				t.Fatal(err)
			}
			f.check(t, c.want)
		})
	}
}

func TestTwoSyncsAtOnceDontMix(t *testing.T) {
	m, f := connected(t)
	var wg sync.WaitGroup
	for _, ip := range []string{"10.8.0.2", "10.8.0.3"} {
		wg.Go(func() {
			if err := m.SyncAllPeers([]PeerEntry{entry(ip)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(f.peers) != 1 {
		t.Errorf("%d peers, but each list has one", len(f.peers))
	}
}
