package daemon

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"wg-client/internal/config"
	"wg-client/internal/ipc"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// fakeSystem stands in for the OS: adapters and routes are only counted, so
// nothing here touches real network settings. It records what is still in place
// at the end of a test, which is what the user's machine would be left with.
type fakeSystem struct {
	mu        sync.Mutex
	adapters  map[string]*fakeTUN
	routes    map[string]bool
	created   int
	onCreate  func() // runs inside createTUN, to hold Start mid-way
	onAssign  func() // runs inside assignAddresses
	addrOwner string
	assignErr error
}

func installFakeSystem(t *testing.T) *fakeSystem {
	t.Helper()
	f := &fakeSystem{adapters: map[string]*fakeTUN{}, routes: map[string]bool{}}
	saved := sys
	t.Cleanup(func() { sys = saved })
	sys.createTUN = func(name string, mtu int) (tun.Device, error) {
		if f.onCreate != nil {
			f.onCreate()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.created++
		d := &fakeTUN{name: name, sys: f, events: make(chan tun.Event, 1), closed: make(chan struct{}), dead: make(chan struct{})}
		f.adapters[name] = d
		return d, nil
	}
	sys.newBind = func() conn.Bind { return fakeBind{} }
	sys.addressOwner = func(ip, self string) string { return f.addrOwner }
	sys.assignAddresses = func(iface string, addresses []string) error {
		if f.onAssign != nil {
			f.onAssign()
		}
		return f.assignErr
	}
	sys.addRoutes = func(iface string, cidrs []string, gateway string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range cidrs {
			f.routes[c] = true
		}
		return nil
	}
	sys.removeRoutes = func(iface string, cidrs []string, gateway string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range cidrs {
			delete(f.routes, c)
		}
		return nil
	}
	sys.addEndpointRoute = func(string) {}
	sys.removeEndpointRoute = func(string) {}
	sys.setDNS = func(string, []string) error { return nil }
	sys.clearInterface = func(string) {}
	return f
}

// assertClean fails if an adapter or route is left on the fake system.
func (f *fakeSystem) assertClean(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.adapters) != 0 {
		t.Errorf("adapters left on the system: %d", len(f.adapters))
	}
	if len(f.routes) != 0 {
		t.Errorf("routes left on the system: %v", f.routes)
	}
}

type fakeTUN struct {
	name      string
	sys       *fakeSystem
	events    chan tun.Event
	closed    chan struct{}
	dead      chan struct{}
	closeOnce sync.Once
	dieOnce   sync.Once
}

func (d *fakeTUN) File() *os.File { return nil }
func (d *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case <-d.dead:
		return 0, errors.New("adapter went away")
	}
}
func (d *fakeTUN) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (d *fakeTUN) MTU() (int, error)                            { return 1420, nil }
func (d *fakeTUN) Name() (string, error)                        { return d.name, nil }
func (d *fakeTUN) Events() <-chan tun.Event                     { return d.events }
func (d *fakeTUN) BatchSize() int                               { return 1 }
func (d *fakeTUN) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		d.sys.mu.Lock()
		delete(d.sys.adapters, d.name)
		d.sys.mu.Unlock()
		close(d.events)
	})
	return nil
}

// die makes the device fail on its own, like an adapter removed by the system.
func (d *fakeTUN) die() { d.dieOnce.Do(func() { close(d.dead) }) }

type fakeBind struct{}

func (fakeBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 51820, nil }
func (fakeBind) Close() error                                    { return nil }
func (fakeBind) SetMark(uint32) error                            { return nil }
func (fakeBind) Send([][]byte, conn.Endpoint) error              { return nil }
func (fakeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return conn.NewDefaultBind().ParseEndpoint(s)
}
func (fakeBind) BatchSize() int { return 1 }

func wgKey(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

func wgConfigText(t *testing.T, peerKey, address, allowed string) string {
	t.Helper()
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = %s\n",
		wgKey(t), address, peerKey, allowed)
}

func newTestTunnel(t *testing.T) *Tunnel {
	t.Helper()
	cfg, err := config.ParseString(wgConfigText(t, wgKey(t), "10.99.1.2/32", "10.99.1.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ID = "t1"
	cfg.Name = "Office"
	return NewTunnel(cfg)
}

// holdAt makes hook block until released, and reports when it was reached.
func holdAt() (hook func(), reached, release chan struct{}) {
	reached, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	return func() {
		once.Do(func() { close(reached) })
		<-release
	}, reached, release
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The reported bug: a Stop while Start is mid-way found nothing to tear down and
// said "disconnected", then Start finished and left a live adapter behind.
func TestStopDuringStartLeavesNothingBehind(t *testing.T) {
	for _, step := range []string{"creating the adapter", "assigning addresses"} {
		t.Run(step, func(t *testing.T) {
			f := installFakeSystem(t)
			hook, reached, release := holdAt()
			if step == "creating the adapter" {
				f.onCreate = hook
			} else {
				f.onAssign = hook
			}
			tn := newTestTunnel(t)
			tn.RequestUp()
			started := make(chan error, 1)
			go func() { started <- tn.Start() }()
			<-reached

			stopped := make(chan error, 1)
			go func() { stopped <- tn.Stop() }()
			select {
			case <-stopped:
				t.Fatal("Stop returned while Start was still bringing the tunnel up")
			case <-time.After(50 * time.Millisecond):
			}

			close(release)
			if err := <-started; err != nil {
				t.Fatalf("Start: %v", err)
			}
			if err := <-stopped; err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if got := tn.Status(); got != ipc.StatusDisconnected {
				t.Errorf("status = %s, want disconnected", got)
			}
			f.assertClean(t)
		})
	}
}

// The same through the manager: deleting a tunnel that is coming up, which the
// app does when a server address doesn't answer in time.
func TestDeleteDuringConnectLeavesNothingBehind(t *testing.T) {
	f := installFakeSystem(t)
	hook, reached, release := holdAt()
	f.onAssign = hook
	m, err := NewTunnelManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := ipc.Principal{Platform: "test", UserID: "u1", Username: "u1"}
	info, err := m.ImportEphemeralTunnel(p, "Office", wgConfigText(t, wgKey(t), "10.99.1.2/32", "10.99.1.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectTunnel(p, info.ID); err != nil {
		t.Fatal(err)
	}
	<-reached

	deleted := make(chan error, 1)
	go func() { deleted <- m.DeleteTunnel(p, info.ID) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	f.assertClean(t)
}

func TestStopBeforeStartBeginsMeansNoTunnel(t *testing.T) {
	f := installFakeSystem(t)
	tn := newTestTunnel(t)
	tn.RequestUp()
	if err := tn.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := tn.Start(); err != nil {
		t.Fatal(err)
	}
	if f.created != 0 || tn.Status() != ipc.StatusDisconnected {
		t.Fatalf("adapter created %d times, status %s", f.created, tn.Status())
	}
}

func TestReconnectAfterStopWorks(t *testing.T) {
	f := installFakeSystem(t)
	tn := newTestTunnel(t)
	for i := 0; i < 2; i++ {
		tn.RequestUp()
		if err := tn.Start(); err != nil {
			t.Fatal(err)
		}
		if tn.Status() != ipc.StatusConnected {
			t.Fatalf("round %d: status %s", i, tn.Status())
		}
		if len(f.routes) == 0 {
			t.Fatalf("round %d: no routes", i)
		}
		if err := tn.Stop(); err != nil {
			t.Fatal(err)
		}
		f.assertClean(t)
	}
}

// A device that dies by itself used to be marked disconnected with its routes
// left in place, and Stop then returned early without removing them.
func TestDeviceDyingOnItsOwnIsCleanedUp(t *testing.T) {
	f := installFakeSystem(t)
	tn := newTestTunnel(t)
	down := make(chan struct{})
	tn.setOnDown(func() { close(down) })
	tn.RequestUp()
	if err := tn.Start(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	var adapter *fakeTUN // the only one; macOS gives it another name
	for _, adapter = range f.adapters {
	}
	f.mu.Unlock()
	adapter.die()

	select {
	case <-down:
	case <-time.After(5 * time.Second):
		t.Fatal("the service was never told the tunnel went down")
	}
	if tn.Status() != ipc.StatusDisconnected {
		t.Errorf("status = %s", tn.Status())
	}
	f.assertClean(t)

	tn.RequestUp()
	if err := tn.Start(); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if tn.Status() != ipc.StatusConnected {
		t.Errorf("status after reconnect = %s", tn.Status())
	}
	_ = tn.Stop()
}

func TestFailedStartReleasesEverything(t *testing.T) {
	f := installFakeSystem(t)
	f.assignErr = errors.New("netsh failed")
	tn := newTestTunnel(t)
	tn.RequestUp()
	if err := tn.Start(); err == nil {
		t.Fatal("Start succeeded")
	}
	if tn.Status() != ipc.StatusError {
		t.Errorf("status = %s", tn.Status())
	}
	f.assertClean(t)
}

// Windows' own message is only "the object already exists".
func TestAddressHeldByAnotherAdapterIsNamed(t *testing.T) {
	f := installFakeSystem(t)
	f.addrOwner = "Other VPN"
	tn := newTestTunnel(t)
	tn.RequestUp()
	err := tn.Start()
	if err == nil || !strings.Contains(err.Error(), "10.99.1.2") || !strings.Contains(err.Error(), "Other VPN") {
		t.Fatalf("err = %v", err)
	}
	f.assertClean(t)
}

func TestAddressOwnerFindsOtherInterfacesOnly(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			ip := n.IP.String()
			if got := addressOwner(ip, "not-this-one"); got == "" {
				t.Errorf("addressOwner(%s) found nothing, %s has it", ip, iface.Name)
			}
			if got := addressOwner(ip, iface.Name); got == iface.Name {
				t.Errorf("addressOwner(%s) returned the interface itself", ip)
			}
			return
		}
	}
	t.Skip("no IPv4 interface")
}

// A one-time tunnel left over from an earlier attempt at the same connection
// must not block the new one: the app no longer shows it, so the user couldn't
// disconnect it.
func TestStaleOneTimeTunnelIsReplaced(t *testing.T) {
	f := installFakeSystem(t)
	m, err := NewTunnelManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := ipc.Principal{Platform: "test", UserID: "u1", Username: "u1"}
	peer := wgKey(t)
	connect := func(name, peerKey, addr string) (string, error) {
		t.Helper()
		info, err := m.ImportEphemeralTunnel(p, name, wgConfigText(t, peerKey, addr, "10.99.1.0/24"))
		if err != nil {
			t.Fatal(err)
		}
		return info.ID, m.ConnectTunnel(p, info.ID)
	}
	status := func(id string) ipc.TunnelStatus {
		m.mu.RLock()
		defer m.mu.RUnlock()
		if tn, ok := m.tunnels[id]; ok {
			return tn.Status()
		}
		return "gone"
	}

	first, err := connect("Office", peer, "10.99.1.2/32")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first tunnel up", func() bool { return status(first) == ipc.StatusConnected })

	second, err := connect("Office", peer, "10.99.1.3/32")
	if err != nil {
		t.Fatalf("new connection blocked by the stale one: %v", err)
	}
	waitFor(t, "second tunnel up", func() bool { return status(second) == ipc.StatusConnected })
	if got := status(first); got != "gone" {
		t.Errorf("stale tunnel status = %s, want removed", got)
	}

	// A different connection with overlapping networks is a real conflict.
	other, err := connect("Branch", wgKey(t), "10.99.1.4/32")
	if err == nil || !strings.Contains(err.Error(), "already connected") {
		t.Fatalf("different connection: err = %v, want a conflict", err)
	}
	if got := status(second); got != ipc.StatusConnected {
		t.Errorf("a real conflict must not stop the running tunnel: status %s", got)
	}
	_ = m.DeleteTunnel(p, other)
	_ = m.DeleteTunnel(p, second)
	f.assertClean(t)
}

func TestSameConnectionNeedsSameOwnerNameAndServerKey(t *testing.T) {
	make1 := func(owner, name, key string) *Tunnel {
		return NewTunnel(&config.TunnelConfig{OwnerID: owner, Name: name, Peers: []config.PeerConfig{{PublicKey: key}}})
	}
	base := make1("u1", "Office", "k1")
	if !sameConnection(base, make1("u1", "Office", "k1")) {
		t.Error("same connection not recognised")
	}
	for name, other := range map[string]*Tunnel{
		"other user":   make1("u2", "Office", "k1"),
		"other name":   make1("u1", "Branch", "k1"),
		"other server": make1("u1", "Office", "k2"),
	} {
		if sameConnection(base, other) {
			t.Errorf("%s treated as the same connection", name)
		}
	}
}

// A device number picked by the service could be taken by another VPN before the
// device was created, up to 3 seconds later.
func TestMacOSPicksTheDeviceNumber(t *testing.T) {
	if got := tunDeviceName("darwin", "Office VPN"); got != "utun" {
		t.Errorf("macOS is asked for %q", got)
	}
	if got := tunDeviceName("windows", "Office VPN"); got != "Office-VPN" {
		t.Errorf("Windows is asked for %q", got)
	}

	f := installFakeSystem(t)
	create := sys.createTUN
	var asked, dnsOn string
	sys.createTUN = func(name string, mtu int) (tun.Device, error) {
		asked = name
		return create("utun9", mtu)
	}
	sys.setDNS = func(iface string, _ []string) error { dnsOn = iface; return nil }
	tn := newTestTunnel(t)
	tn.Config.Interface.DNS = []string{"10.99.1.1"}
	tn.RequestUp()
	if err := tn.Start(); err != nil {
		t.Fatal(err)
	}
	if want := tunDeviceName(runtime.GOOS, "Office"); asked != want {
		t.Errorf("asked for %q, want %q", asked, want)
	}
	if dnsOn != "utun9" {
		t.Errorf("DNS was set for %q instead of the device the system made", dnsOn)
	}
	_ = tn.Stop()
	f.assertClean(t)
}
