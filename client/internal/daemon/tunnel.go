package daemon

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"wg-client/internal/config"
	"wg-client/internal/ipc"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// TunnelStats holds live traffic statistics for a tunnel.
type TunnelStats struct {
	RxBytes       int64
	TxBytes       int64
	LastHandshake int64 // Unix seconds
}

// Tunnel manages a single WireGuard tunnel instance.
type Tunnel struct {
	Config *config.TunnelConfig
	// Ephemeral tunnels (managed sessions) are never written to disk and are
	// removed when their session ends (see ephemeral.go).
	Ephemeral bool

	// opMu is held for the whole of Start and Stop, which take seconds. mu only
	// guards the fields below, so status queries never wait for those steps.
	opMu sync.Mutex

	mu      sync.RWMutex
	created time.Time
	upSince time.Time
	status  ipc.TunnelStatus
	errMsg  string
	wanted  bool // should be up: set by RequestUp, cleared by Stop
	res     tunnelResources
	onDown  func()
}

// tunnelResources is what a running tunnel holds on the system.
type tunnelResources struct {
	dev    *device.Device
	tdev   tun.Device
	ifName string
	routes bool // routes were added and have to be removed
}

// sys is what Start and Stop need from the operating system. Tests replace it.
var sys = struct {
	createTUN           func(name string, mtu int) (tun.Device, error)
	newBind             func() conn.Bind
	addressOwner        func(ip, self string) string
	assignAddresses     func(iface string, addresses []string) error
	addRoutes           func(iface string, cidrs []string, gateway string) error
	removeRoutes        func(iface string, cidrs []string, gateway string) error
	addEndpointRoute    func(host string)
	removeEndpointRoute func(host string)
	setDNS              func(iface string, servers []string) error
	clearInterface      func(iface string)
}{
	createTUN:           func(name string, mtu int) (tun.Device, error) { return tun.CreateTUN(name, mtu) },
	newBind:             conn.NewDefaultBind,
	addressOwner:        addressOwner,
	assignAddresses:     assignAddresses,
	addRoutes:           addRoutes,
	removeRoutes:        removeRoutes,
	addEndpointRoute:    addEndpointRoute,
	removeEndpointRoute: removeEndpointRoute,
	setDNS:              setDNS,
	clearInterface:      clearInterface,
}

// NewTunnel creates a Tunnel for the given configuration.
func NewTunnel(cfg *config.TunnelConfig) *Tunnel {
	return &Tunnel{
		Config:  cfg,
		status:  ipc.StatusDisconnected,
		created: time.Now(),
	}
}

// Status returns the current status of the tunnel.
func (t *Tunnel) Status() ipc.TunnelStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}

// Info returns UI-safe tunnel metadata without WireGuard key material.
// forgetKeys drops the private and preshared keys from memory once a
// one-time tunnel is removed.
func (t *Tunnel) forgetKeys() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Config.Interface.PrivateKey = ""
	for i := range t.Config.Peers {
		t.Config.Peers[i].PresharedKey = ""
	}
}

func (t *Tunnel) Info() ipc.TunnelInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()

	peers := make([]ipc.PeerInfo, len(t.Config.Peers))
	for i, p := range t.Config.Peers {
		peers[i] = ipc.PeerInfo{
			Endpoint:            p.Endpoint,
			AllowedIPs:          p.AllowedIPs,
			PersistentKeepalive: p.PersistentKeepalive,
		}
	}

	return ipc.TunnelInfo{
		ID:         t.Config.ID,
		OwnerID:    t.Config.OwnerID,
		Name:       t.Config.Name,
		Status:     t.status,
		Addresses:  t.Config.Interface.Addresses,
		DNS:        t.Config.Interface.DNS,
		MTU:        t.Config.Interface.MTU,
		ListenPort: t.Config.Interface.ListenPort,
		Peers:      peers,
		Error:      t.errMsg,
		Ephemeral:  t.Ephemeral,
	}
}

// RequestUp records that the tunnel should come up. The manager calls it before
// starting Start in the background, so a Stop that arrives first still wins.
func (t *Tunnel) RequestUp() {
	t.mu.Lock()
	t.wanted = true
	t.mu.Unlock()
}

func (t *Tunnel) stillWanted() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.wanted
}

// setOnDown sets what to call when the device dies without being asked to.
func (t *Tunnel) setOnDown(f func()) {
	t.mu.Lock()
	t.onDown = f
	t.mu.Unlock()
}

// Start brings up the WireGuard tunnel. It does nothing unless RequestUp was
// called and no Stop came after it.
//
// Bringing a tunnel up takes seconds (adapter, addresses, routes, DNS), and opMu
// keeps Stop out for all of it. Without that, a Stop during those seconds found
// nothing to tear down and reported the tunnel as disconnected, and Start then
// finished: a live adapter holding the session's address and routes that nothing
// knew about, which also blocked the next connection from using that address.
func (t *Tunnel) Start() error {
	t.opMu.Lock()
	defer t.opMu.Unlock()

	t.mu.Lock()
	if !t.wanted || t.status == ipc.StatusConnected {
		t.mu.Unlock()
		return nil
	}
	t.status = ipc.StatusConnecting
	t.errMsg = ""
	t.mu.Unlock()

	var res tunnelResources
	// fail undoes what was done so far and reports err.
	fail := func(err error) error {
		t.release(res)
		return t.setError(err)
	}
	// cancelled undoes what was done so far if a Stop is waiting. Checking after
	// each slow step keeps that Stop's wait short.
	cancelled := func() bool {
		if t.stillWanted() {
			return false
		}
		t.release(res)
		t.setDisconnected()
		return true
	}

	tunName := sanitizeName(t.Config.Name)
	// macOS requires utun[0-9]+ interface names; pick the next free one.
	if runtime.GOOS == "darwin" {
		tunName = nextUtunName()
	}
	mtu := t.Config.Interface.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	resolveTunnelPeerEndpoints(t.Config)
	if cancelled() {
		return nil
	}

	// 1. Create platform TUN device
	tdev, err := sys.createTUN(tunName, mtu)
	if err != nil {
		return fail(fmt.Errorf("create TUN %q: %w", tunName, err))
	}
	res.tdev = tdev
	// Get the real interface name assigned by the OS (may differ from requested)
	res.ifName = tunName
	if name, err := tdev.Name(); err == nil {
		res.ifName = name
	}
	if cancelled() {
		return nil
	}

	// 2. Create WireGuard device
	logger := device.NewLogger(device.LogLevelError, fmt.Sprintf("[%s] ", t.Config.Name))
	res.dev = device.NewDevice(tdev, sys.newBind(), logger)

	// 3. Configure via UAPI
	uapiCfg := t.Config.GenerateUAPI()
	if err := res.dev.IpcSetOperation(strings.NewReader(uapiCfg)); err != nil {
		return fail(fmt.Errorf("configure WireGuard: %w", err))
	}

	// 4. Bring up
	if err := res.dev.Up(); err != nil {
		return fail(fmt.Errorf("device up: %w", err))
	}

	// 5. Assign IP addresses on the interface. Windows only says "the object
	// already exists" when another adapter has the address, so name it first.
	for _, addr := range t.Config.Interface.Addresses {
		ip := localIP([]string{addr})
		if owner := sys.addressOwner(ip, res.ifName); owner != "" {
			return fail(fmt.Errorf("address %s is already used by network adapter %q on this computer; disconnect that connection first", ip, owner))
		}
	}
	if err := sys.assignAddresses(res.ifName, t.Config.Interface.Addresses); err != nil {
		return fail(fmt.Errorf("assign addresses: %w", err))
	}
	if cancelled() {
		return nil
	}

	// Derive local WireGuard IP for use as route gateway (Windows needs this)
	gateway := localIP(t.Config.Interface.Addresses)

	// 6a. For full-tunnel mode, protect peer endpoints so their UDP traffic
	//     still uses the real network (prevents routing loop on Windows).
	res.routes = true
	allowedIPs := t.Config.AllPeerAllowedIPs()
	if hasFullTunnel(allowedIPs) {
		for _, peer := range t.Config.Peers {
			if host := endpointHost(peer.Endpoint); host != "" {
				sys.addEndpointRoute(host)
			}
		}
	}

	// 6b. Add routes for all peer AllowedIPs
	if err := sys.addRoutes(res.ifName, allowedIPs, gateway); err != nil {
		log.Printf("warn: add routes for %s: %v", t.Config.Name, err)
	}

	// 7. Set DNS
	if len(t.Config.Interface.DNS) > 0 {
		if err := sys.setDNS(res.ifName, t.Config.Interface.DNS); err != nil {
			log.Printf("warn: set DNS for %s: %v", t.Config.Name, err)
		}
	}

	t.mu.Lock()
	if !t.wanted {
		t.mu.Unlock()
		t.release(res)
		t.setDisconnected()
		return nil
	}
	t.res = res
	t.status = ipc.StatusConnected
	t.upSince = time.Now()
	t.mu.Unlock()

	// Watch for device errors
	dev := res.dev
	go func() {
		<-dev.Wait()
		t.deviceClosed(dev)
	}()

	return nil
}

// deviceClosed runs when a device has closed. Stop forgets the device before
// closing it, so one that is still current died on its own (for example the
// adapter went away). Its routes and addresses would otherwise stay behind.
func (t *Tunnel) deviceClosed(dev *device.Device) {
	t.mu.RLock()
	current := t.res.dev == dev
	onDown := t.onDown
	t.mu.RUnlock()
	if !current {
		return
	}
	log.Printf("tunnel %s: device closed unexpectedly, cleaning up", t.Config.Name)
	_ = t.Stop()
	if onDown != nil {
		onDown()
	}
}

// Stop tears down the WireGuard tunnel. If Start is still running it waits for
// it, so when Stop returns nothing of the tunnel is left on the system.
func (t *Tunnel) Stop() error {
	t.mu.Lock()
	t.wanted = false
	t.mu.Unlock()

	t.opMu.Lock()
	defer t.opMu.Unlock()

	t.mu.Lock()
	res := t.res
	t.res = tunnelResources{}
	idle := t.status == ipc.StatusDisconnected && res.dev == nil && res.tdev == nil
	t.mu.Unlock()
	if idle {
		return nil
	}

	// The status stays as it was until the routes are really gone.
	t.release(res)
	t.setDisconnected()
	return nil
}

// release undoes the system changes recorded in res.
func (t *Tunnel) release(res tunnelResources) {
	if res.routes {
		// Remove routes
		allowedIPs := t.Config.AllPeerAllowedIPs()
		gateway := localIP(t.Config.Interface.Addresses)
		_ = sys.removeRoutes(res.ifName, allowedIPs, gateway)

		// Remove endpoint protection routes (only relevant for full-tunnel)
		if hasFullTunnel(allowedIPs) {
			for _, peer := range t.Config.Peers {
				if host := endpointHost(peer.Endpoint); host != "" {
					sys.removeEndpointRoute(host)
				}
			}
		}
	}
	if res.dev != nil {
		res.dev.Down()
		res.dev.Close()
	}
	if res.tdev != nil {
		res.tdev.Close()
	}
	// Clean up any lingering DNS/interface state (e.g. scutil DNS on macOS).
	if res.ifName != "" {
		sys.clearInterface(res.ifName)
	}
}

func (t *Tunnel) setDisconnected() {
	t.mu.Lock()
	t.status = ipc.StatusDisconnected
	t.mu.Unlock()
}

// Stats reads current byte counts and last handshake time from the device.
func (t *Tunnel) Stats() (TunnelStats, error) {
	t.mu.RLock()
	dev := t.res.dev
	t.mu.RUnlock()

	if dev == nil {
		return TunnelStats{}, fmt.Errorf("tunnel not connected")
	}

	var sb strings.Builder
	if err := dev.IpcGetOperation(&sb); err != nil {
		return TunnelStats{}, err
	}

	return parseUAPIStats(sb.String()), nil
}

func (t *Tunnel) setError(err error) error {
	t.mu.Lock()
	t.status = ipc.StatusError
	t.errMsg = err.Error()
	t.mu.Unlock()
	return err
}

// addressOwner returns the name of another network interface that already holds
// ip, or "" if none does.
func addressOwner(ip, self string) string {
	want := net.ParseIP(ip)
	if want == nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Name == self {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(want) {
				return iface.Name
			}
		}
	}
	return ""
}

// localIP extracts the bare IP from the first address CIDR (e.g. "10.8.0.5/32" → "10.8.0.5").
func localIP(addresses []string) string {
	if len(addresses) == 0 {
		return ""
	}
	parts := strings.SplitN(addresses[0], "/", 2)
	return strings.TrimSpace(parts[0])
}

// hasFullTunnel reports whether any of the CIDRs is the IPv4 default route.
func hasFullTunnel(cidrs []string) bool {
	for _, c := range cidrs {
		if c == "0.0.0.0/0" {
			return true
		}
	}
	return false
}

// endpointHost extracts the host part from "host:port", returning "" on error.
func endpointHost(endpoint string) string {
	host, _, err := net.SplitHostPort(endpoint)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	idx := strings.LastIndex(endpoint, ":")
	if idx < 0 {
		return strings.Trim(endpoint, "[]")
	}
	return strings.Trim(endpoint[:idx], "[]")
}

func resolveTunnelPeerEndpoints(cfg *config.TunnelConfig) {
	for i := range cfg.Peers {
		host, port, err := net.SplitHostPort(cfg.Peers[i].Endpoint)
		if err != nil || host == "" || port == "" {
			continue
		}
		host = strings.Trim(host, "[]")
		if net.ParseIP(host) != nil {
			continue
		}
		ip, err := resolvePeerEndpointHost(host)
		if err != nil {
			log.Printf("warn: resolve endpoint %s: %v", host, err)
			continue
		}
		cfg.Peers[i].Endpoint = net.JoinHostPort(ip, port)
	}
}

func resolvePeerEndpointHost(host string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	for _, addr := range ips {
		if v4 := addr.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	for _, addr := range ips {
		if ip := addr.IP.To16(); ip != nil {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("no usable IP address")
}

// sanitizeName returns a safe interface name (max 15 chars on Linux, no spaces).
func sanitizeName(name string) string {
	name = strings.ReplaceAll(name, " ", "-")
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	if len(name) > 15 {
		name = name[:15]
	}
	return name
}

// nextUtunName returns the lowest utunN name not already in use on macOS.
func nextUtunName() string {
	ifaces, _ := net.Interfaces()
	used := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		used[iface.Name] = true
	}
	for i := 0; i < 256; i++ {
		name := fmt.Sprintf("utun%d", i)
		if !used[name] {
			return name
		}
	}
	return "utun0"
}

// parseUAPIStats extracts rx_bytes, tx_bytes, last_handshake_time_sec from UAPI get response.
func parseUAPIStats(uapi string) TunnelStats {
	var stats TunnelStats
	for _, line := range strings.Split(uapi, "\n") {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch strings.TrimSpace(kv[0]) {
		case "rx_bytes":
			fmt.Sscanf(kv[1], "%d", &stats.RxBytes)
		case "tx_bytes":
			fmt.Sscanf(kv[1], "%d", &stats.TxBytes)
		case "last_handshake_time_sec":
			fmt.Sscanf(kv[1], "%d", &stats.LastHandshake)
		}
	}
	return stats
}
