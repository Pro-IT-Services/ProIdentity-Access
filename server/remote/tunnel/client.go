package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"

	"proidentity/remote/clock"
)

// Settings are what a device gets for the tunnel after it was accepted.
type Settings struct {
	Private Key            `json:"private"`
	Shared  Key            `json:"shared"`
	Addr    netip.Addr     `json:"addr"`   // own inner address
	Server  Key            `json:"server"` // the server's public key
	Relay   netip.AddrPort `json:"relay"`  // all that exists inside
}

type ClientConfig struct {
	Settings
	At   netip.AddrPort // where the server is reachable
	Bind conn.Bind      // nil = NewDialBind(At)

	// SilentAfter is how long nothing may arrive before the tunnel is set up again, 0 = 60 s.
	// Both sides send a sign of life every 25 s.
	SilentAfter time.Duration
	// unwatched switches off the automatic repair, for tests of WireGuard alone.
	unwatched bool
}

// Client is the tunnel of one device. It lives inside the agent: no interface, no route,
// nothing that other programs could use.
type Client struct {
	cfg  ClientConfig
	dev  *device.Device
	mem  *memStack
	stop chan struct{}
	done sync.WaitGroup
	once sync.Once

	Reconnects atomic.Uint32
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.SilentAfter == 0 {
		cfg.SilentAfter = 60 * time.Second
	}
	if cfg.Bind == nil {
		cfg.Bind = NewDialBind(cfg.At)
	}
	mem, err := newMemStack(cfg.Addr, filter{
		local: cfg.Addr, remote: cfg.Relay.Addr(), remotePort: cfg.Relay.Port(), acceptsNothing: true,
	}, deviceSend, deviceReceive)
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, mem: mem, stop: make(chan struct{})}
	c.dev = device.NewDevice(mem, cfg.Bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	err = c.dev.IpcSet("private_key=" + cfg.Private.hex() +
		"\npublic_key=" + cfg.Settings.Server.hex() +
		"\npreshared_key=" + cfg.Shared.hex() +
		"\nendpoint=" + cfg.At.String() +
		"\npersistent_keepalive_interval=25" +
		"\nallowed_ip=" + cfg.Relay.Addr().String() + "/128\n")
	if err != nil {
		c.dev.Close()
		return nil, err
	}
	// Without a network this fails. The watcher then tries again.
	if err := c.dev.Up(); err != nil && cfg.unwatched {
		c.dev.Close()
		return nil, err
	}
	if !cfg.unwatched {
		c.done.Go(c.watch)
	}
	return c, nil
}

// Connect looks up where the server's port is, as Give has named it, and tries each address for that long. nil without an error: nobody
// answers there, so the network blocks UDP, or nobody forwards the port. may is the rule for addresses (serverid.MayGo), as at every address
// that a server names. found hears of each address behind the name.
func Connect(ctx context.Context, s Settings, address string, each time.Duration, may func(address string) error, found func(netip.Addr)) (*Client, error) {
	host, p, _ := net.SplitHostPort(address)
	if err := may("https://" + net.JoinHostPort(host, p)); err != nil {
		return nil, fmt.Errorf("the address of the tunnel, %s: %w", host, err)
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil, err
	}
	list, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("the address of the tunnel: %w", err)
	}
	for _, at := range list {
		at = at.Unmap()
		found(at)
		t, err := NewClient(ClientConfig{Settings: s, At: netip.AddrPortFrom(at, uint16(port))})
		if err != nil {
			return nil, err
		}
		for end := clock.Now() + each; t.Handshake().IsZero() && clock.Now() < end && ctx.Err() == nil; {
			time.Sleep(50 * time.Millisecond)
		}
		if !t.Handshake().IsZero() {
			return t, nil
		}
		t.Close()
	}
	return nil, ctx.Err()
}

// Dead says whether there were no new keys for longer than WireGuard's last. Then the tunnel is made anew: its name may lead somewhere else.
func (c *Client) Dead() bool { return time.Since(c.Handshake()) >= 3*time.Minute }

// DialContext opens a connection to the relay.
func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, c.mem.stack, fullAddr(c.cfg.Relay), ipv6.ProtocolNumber)
}

// Handshake is the time of the last one. Zero means that the server has never answered.
// Together with a working HTTPS connection that is "tunnel blocked".
func (c *Client) Handshake() time.Time { return c.state().Handshake }

func (c *Client) state() peerState {
	m, _ := peerStates(c.dev)
	return m[c.cfg.Settings.Server]
}

// Reconnect takes a new socket and new keys at once. Connections inside stay open.
func (c *Client) Reconnect() error {
	c.Reconnects.Add(1)
	if err := c.dev.Up(); err != nil { // does nothing if it is up already
		return err
	}
	if err := c.dev.BindUpdate(); err != nil {
		return err
	}
	p := c.dev.LookupPeer(device.NoisePublicKey(c.cfg.Settings.Server))
	if p == nil {
		return net.ErrClosed
	}
	// After sleep this side still trusts keys that the server has long deleted, because
	// Go's clock stood still. WireGuard alone needs 6 to 15 seconds to notice.
	p.ExpireCurrentKeypairs()
	return p.SendHandshakeInitiation(false)
}

func (c *Client) watch() {
	const tick = time.Second
	t := time.NewTicker(tick)
	defer t.Stop()
	last := clock.Now()
	next := last + c.cfg.SilentAfter // when to try again if nothing arrives until then
	var pause time.Duration
	var received uint64
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		now := clock.Now()
		woke := now-last > 5*tick
		last = now
		if s := c.state(); s.Received != received {
			received, pause, next = s.Received, 0, now+c.cfg.SilentAfter
		}
		moved := false
		if b, ok := c.cfg.Bind.(*DialBind); ok {
			moved = b.Moved()
		}
		if !woke && !moved && now < next {
			continue
		}
		_ = c.Reconnect() // without a network this fails and is tried again
		// Slower and slower, up to a minute. The server may be off for days, and
		// WireGuard itself repeats its handshake every 5 seconds in between.
		pause = min(max(2*pause, 5*time.Second), time.Minute)
		next = now + pause
	}
}

func (c *Client) Close() {
	c.once.Do(func() {
		close(c.stop)
		c.done.Wait()
		c.dev.Close()
	})
}
