package tunnel

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"proidentity/remote/text"
	"proidentity/remote/tunnel/udpbatch"
)

// A server can have several addresses. A device and every router drop an answer that comes
// from another one than the one asked.
func TestAnswersLeaveFromTheAddressAsked(t *testing.T) {
	for _, network := range []string{"udp4", "udp"} {
		sock := must(net.ListenUDP(network, nil))
		defer sock.Close()
		must(sock.SyscallConn()).Control(func(fd uintptr) {
			if err := udpbatch.WantInfo(int(fd), network == "udp"); err != nil {
				t.Fatal(err)
			}
		})
		private := NewPrivateKey()
		bind := NewSocketBind(sock)
		srv := must(NewServer(ServerConfig{Private: private, Bind: bind, Addr: serverInner, Port: relayPort,
			Handle: func(_ text.ID, c net.Conn) { io.Copy(c, c) }}))
		defer srv.Close()
		w := &world{t: t, private: private, srv: srv}
		port := uint16(sock.LocalAddr().(*net.UDPAddr).Port)
		for i, at := range []string{"127.0.0.1", "127.0.0.2", "::1"} {
			addr := netip.MustParseAddr(at)
			if network == "udp4" && addr.Is6() {
				continue
			}
			priv := NewPrivateKey()
			d := Device{ID: text.ID{byte(i + 1)}, Public: priv.Public(), Shared: NewSharedKey(), Addr: inner(byte(i + 1))}
			w.accept(d)
			c := must(NewClient(ClientConfig{At: netip.AddrPortFrom(addr, port), Settings: Settings{Private: priv, Shared: d.Shared,
				Addr: d.Addr, Server: private.Public(), Relay: netip.AddrPortFrom(serverInner, relayPort)}}))
			defer c.Close()
			conn, err := dial(c, 3*time.Second)
			if err != nil {
				t.Errorf("%s, asked at %s: %v", network, at, err)
				continue
			}
			// WireGuard forgets the address when an answer doesn't seem to arrive. The next
			// packet brings it back.
			srv.dev.LookupPeer(device.NoisePublicKey(d.Public)).SendHandshakeInitiation(true)
			if err := echo(conn, "hello", 5*time.Second); err != nil {
				t.Errorf("%s, asked at %s, after a repeated handshake: %v", network, at, err)
			}
		}
	}
}
