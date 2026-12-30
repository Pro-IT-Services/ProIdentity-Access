package direct

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// stands is a connection as the agent has one, for this program and its kernel. Nobody has to be at the other end, and nothing is sent.
func stands(t *testing.T, from, to string) (p Path, end func()) {
	t.Helper()
	at := func(s string) *unix.SockaddrInet4 {
		a := netip.MustParseAddrPort(s)
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		err = errors.Join(unix.SetsockoptInt(s, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1), unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1), unix.Bind(s, at(from)), unix.Connect(s, at(to)))
	}
	if err != nil {
		t.Fatalf("%s %s: %v", from, to, err)
	}
	return Path(from + " " + to), func() { unix.Close(s) }
}

// The same with the kernel of a test machine: a fraudster's VPN of each kind, and the server at a private address in it. It needs root, and changes
// the network for a moment:
//
//	PI_DIRECT=1 ./direct.test -test.run TestOnAMachine -test.v
func TestOnAMachine(t *testing.T) {
	if os.Getenv("PI_DIRECT") == "" {
		t.Skip("needs a test machine")
	}
	sh := func(line string) (string, error) {
		out, err := exec.Command("sh", "-c", line).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	c, err := net.Dial("udp", "192.0.2.1:9") // sends nothing
	if err != nil {
		t.Fatal(err)
	}
	me := c.LocalAddr().(*net.UDPAddr).IP.String()
	card, _ := sh("ip -o -4 addr | grep ' " + me + "/' | awk '{print $2}'")
	direct := func(local, server string) bool {
		t.Helper()
		p, end := stands(t, local+":50123", server+":7443")
		defer end()
		return p.Direct()
	}
	const far = "172.31.77.1"
	defer sh("ip route del " + far)
	if _, err := sh("ip route add " + far + " dev " + card); err != nil {
		t.Fatal(err)
	}
	if !direct(me, far) {
		t.Errorf("%s isn't a real card", card)
	}
	for name, v := range map[string]struct{ up, down string }{
		"WireGuard":       {"ip link add x0 type wireguard && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip link del x0"},
		"tun (OpenVPN)":   {"ip tuntap add x0 mode tun && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip link del x0"},
		"tap (OpenVPN)":   {"ip tuntap add x0 mode tap && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip link del x0"},
		"GRE":             {"ip tunnel add x0 mode gre remote 192.0.2.1 local " + me + " && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip tunnel del x0"},
		"IP in IP":        {"ip tunnel add x0 mode ipip remote 192.0.2.1 local " + me + " && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip tunnel del x0"},
		"VXLAN":           {"ip link add x0 type vxlan id 7 remote 192.0.2.1 dstport 4789 dev " + card + " && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up", "ip link del x0"},
		"a container":     {"ip link add x0 type veth peer name x1 && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up && ip link set x1 up", "ip link del x0"},
		"a tap in bridge": {"ip link add x0 type bridge && ip tuntap add x1 mode tap && ip link set x1 master x0 && ip addr add 172.31.78.2/24 dev x0 && ip link set x0 up && ip link set x1 up", "ip link del x0; ip link del x1"},
	} {
		if said, err := sh(v.up); err != nil {
			t.Logf("%s: this machine can't: %s", name, said)
			_, _ = sh(v.down)
			continue
		}
		if direct("172.31.78.2", "172.31.78.1") {
			t.Errorf("%s counts as a real card", name)
		} else {
			t.Logf("%s: warned", name)
		}
		// The address of the real card, but the way leads into the VPN.
		_, _ = sh("ip route replace " + far + " dev x0 src " + me)
		if direct(me, far) {
			t.Errorf("%s: with the address of the real card it counts as real", name)
		}
		if _, err := sh("ip route replace " + far + " dev " + card); err != nil {
			t.Fatal(err)
		}
		// Only what goes to this very port leads into it.
		if said, err := sh("ip rule add ipproto tcp dport 7443 table 77 && ip route add default dev x0 table 77"); err != nil {
			t.Fatal(said)
		}
		if direct(me, far) {
			t.Errorf("%s: a rule for the port isn't seen", name)
		}
		_, _ = sh("ip rule del table 77; " + v.down)
	}
	const state = "ip xfrm state add src %ME% dst 192.0.2.1 proto esp spi 0x7 mode tunnel enc 'cbc(aes)' 0x00112233445566778899aabbccddeeff auth 'hmac(sha256)' 0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for name, only := range map[string]string{"IPsec": "", "IPsec only for this port": " proto tcp dport 7443"} {
		policy := " && ip xfrm policy add src %ME%/32 dst " + far + "/32" + only + " dir out tmpl src %ME% dst 192.0.2.1 proto esp mode tunnel"
		if said, err := sh(strings.ReplaceAll(state+policy, "%ME%", me)); err != nil {
			t.Logf("%s: this machine can't: %s", name, said)
		} else if direct(me, far) {
			t.Errorf("%s: without a card of its own it counts as direct", name)
		} else {
			t.Logf("%s: warned", name)
		}
		_, _ = sh("ip xfrm state flush; ip xfrm policy flush")
	}
	if !direct(me, far) {
		t.Error("afterwards the real card doesn't count any more")
	}
}
