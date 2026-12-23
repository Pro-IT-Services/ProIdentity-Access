//go:build darwin

package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"wg-client/internal/ipc"

	"golang.org/x/net/dns/dnsmessage"
)

const testZone = "pi-dns-test.example."

// TestDNSOfThisMac makes real connections with the service's own code and looks
// names up the way apps do. It needs root and changes this Mac's DNS for about a
// minute, so it's only for running by hand. Its DNS servers answer for
// pi-dns-test.example and pass everything else on. The openvpn folder of an
// installation has to be next to the test program:
//
//	go test -c -o /tmp/dir/daemon.test ./internal/daemon
//	ln -s /Library/ProIdentity/openvpn /tmp/dir/openvpn
//	sudo PI_DNS_ROOT=1 /tmp/dir/daemon.test -test.run '^TestDNSOfThisMac$' -test.v
func TestDNSOfThisMac(t *testing.T) {
	if os.Getenv("PI_DNS_ROOT") == "" || os.Geteuid() != 0 {
		t.Skip("set PI_DNS_ROOT=1 and run as root to change this Mac's DNS for a minute")
	}
	if left, _ := runScutil(listDNSScript); len(ownDNSKeys(left)) > 0 {
		t.Fatalf("disconnect the VPN connections of the app first:\n%s", left)
	}
	upstream := currentDNSServer(t)
	t.Logf("this network's DNS server: %s", upstream)
	const server1, answer1 = "10.213.7.53", "10.213.7.101"
	const server2, answer2 = "10.213.7.54", "10.213.7.102"
	for _, s := range [][2]string{{server1, answer1}, {server2, answer2}} {
		if out, err := exec.Command("/sbin/ifconfig", "lo0", "alias", s[0], "255.255.255.255").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		defer exec.Command("/sbin/ifconfig", "lo0", "-alias", s[0]).Run()
		serveTestDNS(t, net.JoinHostPort(s[0], "53"), s[1], net.JoinHostPort(upstream, "53"))
	}

	m, err := NewTunnelManager(t.TempDir(), func(ipc.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer RemoveStaleDNS() // whatever goes wrong
	defer m.StopAll()
	me := ipc.Principal{UserID: "dns-test"}
	show := func(when string) {
		out, _ := exec.Command("/usr/sbin/scutil", "--dns").Output()
		first, _, _ := strings.Cut(string(out), "DNS configuration (for scoped queries)")
		ours, _ := runScutil(listDNSScript)
		t.Logf("=== %s\n%s%s", when, first, ours)
	}
	gone := func(when string) {
		t.Helper()
		expectAnswer(t, when, "", "")
		if out, _ := runScutil(listDNSScript); len(ownDNSKeys(out)) > 0 {
			t.Errorf("%s: left behind:\n%s", when, out)
		}
	}
	wireGuard := func(name, address, allowed, dns string) string {
		info, err := m.ImportEphemeralTunnel(me, name, strings.Replace(
			wgConfigText(t, wgKey(t), address, allowed), "\n\n[Peer]", "\nDNS = "+dns+"\n\n[Peer]", 1))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.ConnectTunnel(me, info.ID); err != nil {
			t.Fatal(err)
		}
		return info.ID
	}
	disconnect := func(id string) {
		if err := m.DisconnectTunnel(me, id); err != nil {
			t.Error(err)
		}
	}

	gone("before")

	one := wireGuard("one", "10.213.1.2/32", "10.213.1.0/24", server1+", one."+testZone)
	expectAnswer(t, "WireGuard", "", answer1)
	show("one WireGuard connection")
	two := wireGuard("two", "10.213.2.2/32", "10.213.2.0/24", server2)
	expectAnswer(t, "a second one: the last is asked", "", answer2)
	expectAnswer(t, "a second one: the first keeps its own domain", "one.", answer1)
	show("two WireGuard connections")
	disconnect(two)
	expectAnswer(t, "the second has ended: the first is asked again", "", answer1)
	disconnect(one)
	gone("both have ended")
	show("no connection")

	exe, ok := openvpnBinaryPath()
	if !ok {
		t.Fatal("no openvpn folder next to the test program")
	}
	m.openvpn.runBase = filepath.Join(shortTempDir(t), "run")
	defer func() {
		logs, _ := filepath.Glob(filepath.Join(openvpnLogDir(), "openvpn-*-dns-test.log"))
		for _, f := range logs {
			os.Remove(f)
		}
	}()
	profile := startOpenVPNServer(t, exe, "dhcp-option DNS "+server1, "dhcp-option DOMAIN two."+testZone) + "dev tun\n"
	openVPN := func() *ovpnSession {
		if _, err := m.ConnectOpenVPN(me, ovpnParams("dns-test", profile)); err != nil {
			t.Fatal(err)
		}
		m.openvpn.mu.Lock()
		defer m.openvpn.mu.Unlock()
		return m.openvpn.sessions[ovpnKey{me.UserID, "dns-test"}]
	}
	s := openVPN()
	expectAnswer(t, "OpenVPN", "", answer1)
	show("an OpenVPN connection")
	s.mu.Lock()
	mgmt := s.mgmt
	s.mu.Unlock()
	mgmt.send("signal SIGUSR1")
	time.Sleep(500 * time.Millisecond)
	gone("OpenVPN is reconnecting")
	expectAnswer(t, "OpenVPN is back", "", answer1)
	if err := m.DisconnectOpenVPN(me, "dns-test"); err != nil {
		t.Error(err)
	}
	gone("OpenVPN has ended")
	s = openVPN()
	expectAnswer(t, "OpenVPN once more", "", answer1)
	_ = s.cmd.Process.Kill()
	<-s.reaped
	gone("openvpn was killed")

	// As if the service had been killed: nobody removes this one.
	c, _ := wireGuardDNS([]string{server1})
	if err := setServiceDNS("utun99", nextDNSOrder(), c); err != nil {
		t.Fatal(err)
	}
	expectAnswer(t, "an entry of an earlier run", "", answer1)
	RemoveStaleDNS()
	gone("the service has started again")
}

// expectAnswer looks up new names in the test zone, as none of them can be known
// already, until the answer is want. "" is for a name that doesn't exist.
func expectAnswer(t *testing.T, when, sub, want string) {
	t.Helper()
	var got string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if got = lookUp(sub + testZone); got == want {
			t.Logf("ok: %s: %q", when, got)
			return
		}
	}
	t.Errorf("%s: got %q, want %q", when, got, want)
}

func lookUp(zone string) string {
	label := make([]byte, 6)
	_, _ = rand.Read(label)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupHost(ctx, "n"+hex.EncodeToString(label)+"."+zone)
	return strings.Join(addrs, " ")
}

func currentDNSServer(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`nameserver\[0\] : (\S+)`).FindSubmatch(out)
	if found == nil {
		t.Fatal("this Mac has no DNS server")
	}
	return string(found[1])
}

// serveTestDNS answers for the test zone and asks upstream everything else.
func serveTestDNS(t *testing.T, listen, answer, upstream string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	address := dnsmessage.AResource{A: netip.MustParseAddr(answer).As4()}
	handle := func(query []byte, from net.Addr) {
		var m dnsmessage.Message
		if m.Unpack(query) != nil || len(m.Questions) != 1 {
			return
		}
		q := m.Questions[0]
		if !strings.HasSuffix(strings.ToLower(q.Name.String()), "."+testZone) {
			if up, err := net.Dial("udp", upstream); err == nil {
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(5 * time.Second))
				reply := make([]byte, 65535)
				if _, err := up.Write(query); err != nil {
					return
				}
				if n, err := up.Read(reply); err == nil {
					_, _ = conn.WriteTo(reply[:n], from)
				}
			}
			return
		}
		reply := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true},
			Questions: m.Questions}
		if q.Type == dnsmessage.TypeA {
			reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1}, Body: &address}}
		}
		if data, err := reply.Pack(); err == nil {
			_, _ = conn.WriteTo(data, from)
		}
	}
	go func() {
		for {
			buf := make([]byte, 65535)
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			go handle(buf[:n], from)
		}
	}()
}

// The parts of TestDNSOfThisMac that don't change anything.
func TestTestDNSServer(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	conn.Close()
	serveTestDNS(t, addr, "10.213.7.101", "127.0.0.1:9")
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", addr)
	}}
	got, err := r.LookupHost(context.Background(), "a."+testZone)
	if err != nil || len(got) != 1 || got[0] != "10.213.7.101" {
		t.Errorf("got %q, %v", got, err)
	}
}
