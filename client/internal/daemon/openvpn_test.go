package daemon

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"wg-client/internal/ipc"
)

func TestMgmtEscape(t *testing.T) {
	cases := map[string]string{
		"secret":       `"secret"`,
		`a"b`:          `"a\"b"`,
		`back\slash`:   `"back\\slash"`,
		`pw"\combo`:    `"pw\"\\combo"`,
	}
	for in, want := range cases {
		if got := mgmtEscape(in); got != want {
			t.Errorf("mgmtEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// Only on macOS: the Windows build has its own settings in the install folder.
func TestOpenSSLSettingsFileIsOffOnMacOS(t *testing.T) {
	own := []string{"PATH=/usr/bin", "OPENSSL_CONF=/elsewhere"}
	got := openvpnEnv("darwin", own)
	if len(got) != 3 || got[0] != own[0] || got[2] != "OPENSSL_CONF=/dev/null" { // the last one counts
		t.Errorf("darwin: %q", got)
	}
	for _, goos := range []string{"windows", "linux"} {
		if env := openvpnEnv(goos, own); env != nil {
			t.Errorf("%s: %q, want the service's own environment", goos, env)
		}
	}
}

func TestParamsID(t *testing.T) {
	if got := paramsID(ipc.OpenVPNConnectParams{ID: "abc"}); got != "abc" {
		t.Errorf("paramsID with ID = %q, want abc", got)
	}
	if got := paramsID(ipc.OpenVPNConnectParams{Name: "Corp"}); got != "ovpn-Corp" {
		t.Errorf("paramsID fallback = %q, want ovpn-Corp", got)
	}
}

func TestHandleStateTransitions(t *testing.T) {
	m := NewOpenVPNManager(nil) // nil broadcast is fine
	s := &ovpnSession{id: "s1", status: ipc.StatusConnecting, devType: "tun"}

	m.handleState(s, "1700000000,ASSIGN_IP,,,,")
	if s.status != ipc.StatusConnecting {
		t.Fatalf("ASSIGN_IP: status=%q, want connecting", s.status)
	}

	m.handleState(s, "1700000000,CONNECTED,SUCCESS,10.9.0.5,203.0.113.1,,")
	if s.status != ipc.StatusConnected {
		t.Fatalf("CONNECTED: status=%q, want connected", s.status)
	}
	if s.ip != "10.9.0.5" {
		t.Fatalf("CONNECTED: ip=%q, want 10.9.0.5", s.ip)
	}

	m.handleState(s, "1700000000,EXITING,SIGTERM,,,")
	if s.status != ipc.StatusDisconnected {
		t.Fatalf("EXITING: status=%q, want disconnected", s.status)
	}
}

func TestHandleStateExitingKeepsError(t *testing.T) {
	m := NewOpenVPNManager(nil)
	s := &ovpnSession{id: "s2", status: ipc.StatusConnecting}
	s.setError("authentication failed")
	m.handleState(s, "1700000000,EXITING,auth-failure,,,")
	if s.status != ipc.StatusError {
		t.Fatalf("EXITING after error: status=%q, want error preserved", s.status)
	}
}

// A tunnel whose STATE notifications never arrive (a lost "state on") is
// still marked connected from openvpn's own log, and the "can't reach"
// guess is cleared once the server answers. Lines from a real failing log.
func TestConnectedFromLogWithoutStateNotifications(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir()) // keep the session log out of the real folder
	m := NewOpenVPNManager(nil)
	s := &ovpnSession{id: "assigned:x", ownerID: "u", status: ipc.StatusConnecting, devType: "tun"}
	lines := strings.Join([]string{
		"2026-12-15 18:37:06 UDP link remote: [AF_INET]198.51.100.7:31195",
		"2026-12-15 18:37:06 [OVPN-SERVER] Peer Connection Initiated with [AF_INET]198.51.100.7:31195",
		"2026-12-15 18:37:07 PUSH: Received control message: 'PUSH_REPLY,ping 20,ping-restart 60,topology subnet,route-gateway 172.16.0.1,ifconfig 172.16.0.11 255.255.255.0,peer-id 14'",
		"2026-12-15 18:37:07 Initialization Sequence Completed",
	}, "\n") + "\n"
	m.watchOutput(s, strings.NewReader(lines))
	if s.status != ipc.StatusConnected {
		t.Fatalf("status=%q, want connected", s.status)
	}
	if s.ip != "172.16.0.11" {
		t.Fatalf("ip=%q, want 172.16.0.11", s.ip)
	}
	if s.hint != "" || s.errMsg != "" {
		t.Fatalf("hint=%q err=%q, want both cleared", s.hint, s.errMsg)
	}
}

// A server that never answers keeps the "can't reach" hint.
func TestUnreachableKeepsHint(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	m := NewOpenVPNManager(nil)
	s := &ovpnSession{id: "assigned:y", ownerID: "u", status: ipc.StatusConnecting, devType: "tun"}
	m.watchOutput(s, strings.NewReader("2026-12-15 18:37:06 UDP link remote: [AF_INET]198.51.100.7:31195\n"))
	if s.status != ipc.StatusConnecting || !strings.HasPrefix(s.hint, "Can't reach the VPN server at") {
		t.Fatalf("status=%q hint=%q", s.status, s.hint)
	}
}

// Text a server pushes can't pass for openvpn's "connected" line.
func TestPushedTextIsNotConnected(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	m := NewOpenVPNManager(nil)
	s := &ovpnSession{id: "assigned:z", ownerID: "u", status: ipc.StatusConnecting, devType: "tun"}
	m.watchOutput(s, strings.NewReader(
		"2026-12-15 18:37:07 PUSH: Received control message: 'PUSH_REPLY,ping 20,echo Initialization Sequence Completed,ifconfig 172.16.0.11 255.255.255.0'\n"+
			"2026-12-15 18:37:07 WARNING: Initialization Sequence Completed\n"))
	if s.status != ipc.StatusConnecting {
		t.Fatalf("status=%q, want connecting", s.status)
	}
}

// With --management-hold openvpn waits again each time it starts over. Nobody
// answered, so a connection that was lost once never came back.
func TestReconnectIsReleasedFromHold(t *testing.T) {
	service, openvpn := net.Pipe()
	ch := newMgmtChannel(service)
	defer ch.close()
	defer openvpn.Close()
	m := NewOpenVPNManager(nil)
	started := time.Now()
	m.handleMgmtLine(&ovpnSession{id: "s", status: ipc.StatusConnected}, ch, ">HOLD:Waiting for hold release:1")

	_ = openvpn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(openvpn).ReadString('\n')
	if err != nil || line != "hold release\n" {
		t.Fatalf("got %q, %v", line, err)
	}
	if waited := time.Since(started); waited < 900*time.Millisecond {
		t.Errorf("released after %s, although openvpn asked for a pause", waited)
	}
}
