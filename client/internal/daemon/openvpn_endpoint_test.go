package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"wg-client/internal/ipc"
)

func ovpnParams(id, cfg string) ipc.OpenVPNConnectParams {
	return ipc.OpenVPNConnectParams{ID: id, Name: id, Config: cfg}
}

// shortTempDir: macOS allows only 104 characters for the path of a socket, and
// t.TempDir is longer. The service's own folder isn't.
func shortTempDir(t *testing.T) string {
	t.Helper()
	parent := ""
	if runtime.GOOS != "windows" {
		parent = "/tmp"
	}
	dir, err := os.MkdirTemp(parent, "pi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// Windows only: elsewhere the socket's folder keeps other processes out.
func TestManagementRefusesAnotherProcess(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("uses a loopback port on Windows only")
	}
	end, err := newMgmtEndpoint(shortTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer end.close()

	// Connections from this process, while openvpn is expected to be another.
	done := make(chan error, 1)
	go func() {
		_, err := end.accept(os.Getpid()+1, 700*time.Millisecond)
		done <- err
	}()
	conn, err := net.Dial("tcp", net.JoinHostPort(end.host, end.port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stranger's connection stayed open")
	}
	if err := <-done; err == nil {
		t.Fatal("accepted a connection from the wrong process")
	}
}

func TestManagementAcceptsTheStartedProcess(t *testing.T) {
	end, err := newMgmtEndpoint(shortTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer end.close()
	network := "tcp"
	addr := net.JoinHostPort(end.host, end.port)
	if end.port == "unix" {
		network, addr = "unix", end.host
	}
	go func() {
		if c, err := net.Dial(network, addr); err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	conn, err := end.accept(os.Getpid(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestManagementGivesUpWhenNothingConnects(t *testing.T) {
	end, err := newMgmtEndpoint(shortTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := end.accept(1, 100*time.Millisecond); err == nil {
		t.Fatal("expected a timeout")
	}
}

// openvpn ending before it connects isn't a timeout, and doesn't look like one.
func TestManagementClosedBeforeConnectIsNotATimeout(t *testing.T) {
	end, err := newMgmtEndpoint(shortTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		end.close()
	}()
	if _, err := end.accept(1, 30*time.Second); !errors.Is(err, errMgmtEndpointClosed) {
		t.Fatalf("got %v", err)
	}
}

func TestEachSessionGetsAFreshPrivateFolder(t *testing.T) {
	m := NewOpenVPNManager(nil)
	m.runBase = t.TempDir()
	m.ensureRunBase = func(string) error { return nil }

	dirA, cfgA, err := m.writeSessionConfig("client\n")
	if err != nil {
		t.Fatal(err)
	}
	dirB, _, err := m.writeSessionConfig("client\n")
	if err != nil {
		t.Fatal(err)
	}
	if dirA == dirB {
		t.Fatal("two sessions share a folder")
	}
	if filepath.Dir(cfgA) != dirA || !strings.HasPrefix(dirA, m.runBase) {
		t.Fatalf("profile written to %s", cfgA)
	}
	if _, _, err := writeManagementPassword(dirA); err != nil {
		t.Fatal(err)
	}
	// Something already in place is never written through.
	if _, _, err := writeManagementPassword(dirA); err == nil {
		t.Fatal("overwrote an existing file")
	}
}

func TestOpenVPNSessionsAreKeptPerUser(t *testing.T) {
	m := NewOpenVPNManager(nil)
	alice := &ovpnSession{id: "same", ownerID: "alice", name: "A", status: ipc.StatusConnected,
		networks: mustNets(t, "10.1.0.0/24")}
	bob := &ovpnSession{id: "same", ownerID: "bob", name: "B", status: ipc.StatusConnected,
		networks: mustNets(t, "10.2.0.0/24")}
	m.sessions[ovpnKey{"alice", "same"}] = alice
	m.sessions[ovpnKey{"bob", "same"}] = bob

	// Same id, but neither user sees or reaches the other's session.
	if got := m.ListOpenVPN("bob"); len(got) != 1 || got[0].Name != "B" {
		t.Fatalf("bob's list: %+v", got)
	}
	if err := m.DisconnectOpenVPN("mallory", "same"); err == nil {
		t.Fatal("a third user disconnected a session")
	}
	if alice.stopped || bob.stopped {
		t.Fatal("session stopped by someone else")
	}
	if err := m.DisconnectOpenVPN("bob", "same"); err != nil {
		t.Fatal(err)
	}
	if alice.stopped || !bob.stopped {
		t.Fatal("disconnect reached the wrong user's session")
	}
	bob.stopped = false

	// Bob reconnecting doesn't exempt him from conflicting with Alice's session
	// just because the ids match; only his own session is left out.
	live := m.liveNetworks("same", "bob")
	if len(live) != 1 || live[0].ownerID != "alice" {
		t.Fatalf("live for bob: %+v", live)
	}
}

func mustNets(t *testing.T, cidrs ...string) netSet {
	t.Helper()
	cfg := ""
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		cfg += fmt.Sprintf("route %s %s\n", ip, net.IP(n.Mask))
	}
	nets := profileNetworks(cfg)
	if nets.empty() {
		t.Fatalf("no networks from %q", cfg)
	}
	return nets
}
