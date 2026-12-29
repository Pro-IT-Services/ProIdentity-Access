//go:build linux

package fence

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"proidentity/remote/papers"
)

const user = 64102 // any that nobody has

// strangers sends from 2,000 senders at once to the UDP port. Few of them come through, and somebody who is known isn't disturbed.
func strangers(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:7443")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	came, answered := 0, make(chan struct{}, 9)
	go func() {
		for b := make([]byte, 9); ; {
			n, from, err := l.ReadFrom(b)
			if err != nil {
				return
			}
			if came++; string(b[:n]) == "known" {
				_, _ = l.WriteTo(b[:n], from)
				answered <- struct{}{}
			}
		}
	}()
	known, err := net.Dial("udp", "127.0.0.1:7443")
	if err != nil {
		t.Fatal(err)
	}
	defer known.Close()
	says := func(when string) {
		_, _ = known.Write([]byte("known"))
		select {
		case <-answered:
		case <-time.After(2 * time.Second):
			t.Error("somebody who is known isn't heard", when)
		}
	}
	says("before")
	for port := range 2000 {
		if c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 20000 + port}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7443}); err == nil {
			_, _ = c.Write([]byte("junk"))
			c.Close()
		}
	}
	says("during the flood")
	if came < 100 || came > 1200 {
		t.Error(came, "of 2000 strangers came through")
	}
}

func hello(l net.Listener) {
	for c, err := l.Accept(); err == nil; c, err = l.Accept() {
		_, _ = c.Write([]byte("hello"))
		c.Close()
	}
}

// far has to be exactly what papers.Near doesn't name.
func TestFar(t *testing.T) {
	for _, r := range far {
		from, to, _ := strings.Cut(r, "-")
		a, b := netip.MustParseAddr(from), netip.MustParseAddr(to)
		for _, x := range []netip.Addr{a, b} {
			if papers.Near(x) || x.IsLoopback() {
				t.Error(x, "is near")
			}
		}
		for _, x := range []netip.Addr{a.Prev(), b.Next()} {
			if x.IsValid() && !papers.Near(x) && !x.IsLoopback() {
				t.Error(x, "is missing")
			}
		}
	}
}

// TestFence runs once more in a network of its own, so it touches no rule of this machine.
func TestFence(t *testing.T) {
	if os.Getenv("PI_FENCE") == "" {
		if os.Getuid() != 0 {
			t.Skip("needs root")
		}
		if _, err := exec.LookPath("iptables"); err != nil {
			t.Skip("needs iptables")
		}
		c := exec.Command("unshare", "-n", os.Args[0], "-test.run=^TestFence$", "-test.v")
		c.Env = append(os.Environ(), "PI_FENCE=inside")
		out, err := c.CombinedOutput()
		if t.Logf("%s", out); err != nil {
			t.Error(err)
		}
		return
	}

	run := func(words ...string) string {
		out, err := exec.Command(words[0], words[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", words, err, out)
		}
		return string(out)
	}
	run("ip", "link", "set", "lo", "up")
	l, err := net.Listen("tcp", "127.0.0.1:7443")
	if err != nil {
		t.Fatal(err)
	}
	go hello(l)
	// reaches says whether this user gets an answer there.
	reaches := func(uid uint32) bool {
		c := exec.Command("timeout", "2", "bash", "-c", "read -n 5 hello < /dev/tcp/127.0.0.1/7443")
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		return c.Run() == nil
	}
	// from goes out from the port itself, as somebody could who has taken it over.
	from := func() bool {
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 7443}}
		c, err := d.Dial("tcp", "127.0.0.1:7443")
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	if !reaches(user) || !from() {
		t.Fatal("without rules it doesn't work either")
	}

	r := Program(user, 7443)
	missed, err := r.Set()
	if err != nil || missed == 0 {
		t.Fatal(missed, err)
	}
	if again, err := r.Set(); err != nil || again != 0 {
		t.Error("set twice:", again, err)
	}
	if reaches(user) {
		t.Error("it opens a connection")
	}
	if from() {
		t.Error("its port does")
	}
	if !reaches(user + 1) {
		t.Error("it doesn't answer others any more")
	}
	strangers(t)
	run("iptables", "-t", "mangle", "-F", "OUTPUT")
	if again, err := r.Set(); err != nil || again != 3 {
		t.Error("somebody has deleted them:", again, err)
	}
	if err := r.Remove(); err != nil || strings.Contains(run("iptables", "-t", "mangle", "-S")+run("ip6tables", "-t", "mangle", "-S"), "DROP") || !reaches(user) {
		t.Error("something stays:", err)
	}

	// The private port: this network reaches it, and from the internet it is a port like all those where nothing is.
	l.Close()
	if l, err = net.Listen("tcp", ":7443"); err != nil {
		t.Fatal(err)
	}
	go hello(l)
	there := exec.Command("unshare", "-n", "sleep", "60")
	if err := there.Start(); err != nil {
		t.Fatal(err)
	}
	defer there.Process.Kill()
	time.Sleep(300 * time.Millisecond) // until it has its network
	in := []string{"nsenter", "-t", strconv.Itoa(there.Process.Pid), "-n"}
	run("ip", "link", "add", "pi0", "type", "veth", "peer", "name", "pi1", "netns", in[2])
	addresses := map[string]string{"192.168.77.2": "192.168.77.1", "203.0.113.2": "203.0.113.1"}
	for from, to := range addresses {
		run(append(in, "ip", "addr", "add", from+"/24", "dev", "pi1")...)
		run("ip", "addr", "add", to+"/24", "dev", "pi0")
	}
	run(append(in, "ip", "link", "set", "pi1", "up")...)
	run("ip", "link", "set", "pi0", "up")
	private := Private(netip.Addr{}, 7443)
	for _, stands := range []bool{false, true} {
		if stands {
			if missed, err := private.Set(); err != nil || missed != len(far) {
				t.Fatal(missed, err)
			}
		}
		for from, to := range addresses {
			tries := func(port string) string {
				out, err := exec.Command(in[0], append(in[1:], "timeout", "2", "bash", "-c", "read -n 5 hello < /dev/tcp/"+to+"/"+port)...).CombinedOutput()
				return fmt.Sprint(err, strings.ReplaceAll(string(out), port, "PORT"))
			}
			got, other := tries("7443"), tries("7444") // where nothing is
			if near := papers.Near(netip.MustParseAddr(from)); (near || !stands) != (got == "<nil>") || !near && stands && got != other {
				t.Errorf("%s, with the rules %v: %s, at another port: %s", from, stands, got, other)
			}
		}
	}
	if err := private.Remove(); err != nil {
		t.Error(err)
	}
	if missed, err := Container(netip.MustParseAddr("172.30.251.2")).Set(); err != nil || missed != 1 || !strings.Contains(run("iptables", "-t", "mangle", "-S", "PREROUTING"), "-s 172.30.251.2/32") {
		t.Error("a container:", missed, err)
	}
}
