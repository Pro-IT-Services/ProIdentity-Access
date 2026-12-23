package localnet

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// The real system calls, against this machine's own loopback.

func TestSystemPingLoopback(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("ping not supported here")
	}
	for _, a := range []string{"127.0.0.1", "::1"} {
		err := ping(context.Background(), netip.MustParseAddr(a), ProbeTimeout)
		if err != nil {
			if a == "::1" {
				t.Logf("ping %s: %v (no IPv6 loopback?)", a, err)
				continue
			}
			t.Fatalf("ping %s: %v", a, err)
		}
	}
}

func TestSystemPingNoAnswer(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("ping not supported here")
	}
	// TEST-NET-1: nothing answers there.
	start := time.Now()
	if err := ping(context.Background(), netip.MustParseAddr("192.0.2.1"), 500*time.Millisecond); err == nil {
		t.Fatal("192.0.2.1 answered")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestSystemTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	if err := dialTCP(context.Background(), ap, ProbeTimeout); err != nil {
		t.Fatalf("dial open port: %v", err)
	}
	ln.Close()
	if err := dialTCP(context.Background(), ap, ProbeTimeout); err == nil {
		t.Fatal("dial closed port succeeded")
	}
}

func TestSystemInterfaces(t *testing.T) {
	ifs, err := systemInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	loop := false
	for _, i := range ifs {
		if i.Loopback {
			loop = true
		}
	}
	if !loop {
		t.Fatal("no loopback interface listed")
	}
	// Nothing about the networks is printed: only counts.
	t.Logf("%d interfaces, %d usable addresses", len(ifs), len(LocalAddrs(ifs)))
}
