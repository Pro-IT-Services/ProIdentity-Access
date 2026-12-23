package daemon

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"wg-client/internal/ipc"
)

// installedOpenVPN is the openvpn for the opt-in tests, which are skipped without.
func installedOpenVPN(t *testing.T) string {
	t.Helper()
	if os.Getenv("PI_OPENVPN_E2E") == "" {
		t.Skip("set PI_OPENVPN_E2E=1 to run against the installed openvpn")
	}
	exe := os.Getenv("PI_OPENVPN_BIN")
	if exe == "" {
		exe = filepath.Join(os.Getenv("ProgramFiles"), "ProIdentity Access", "openvpn", "bin", "openvpn.exe")
		if runtime.GOOS != "windows" {
			exe = "/Library/ProIdentity/openvpn/openvpn"
		}
	}
	if _, err := os.Stat(exe); err != nil {
		t.Skip("openvpn runtime not installed")
	}
	return exe
}

// TestOpenVPNManagementEndToEnd drives the installed openvpn through the real
// management code and checks it gets past authentication to the connect step.
// Opt-in (needs an installed OpenVPN runtime, no admin rights):
//
//	PI_OPENVPN_E2E=1 go test ./internal/daemon -run OpenVPNManagementEndToEnd -v
func TestOpenVPNManagementEndToEnd(t *testing.T) {
	exe := installedOpenVPN(t)

	for i := 0; i < 5; i++ {
		dir := t.TempDir()
		fp := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
		cfgPath := filepath.Join(dir, "t.ovpn")
		os.WriteFile(cfgPath, []byte("client\ndev tun\nproto udp\nremote 127.0.0.1 1\nnobind\npeer-fingerprint "+fp+"\nauth-user-pass\n"), 0o600)
		mgmtPw, pwPath, err := writeManagementPassword(dir)
		if err != nil {
			t.Fatal(err)
		}
		end, err := newMgmtEndpoint(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer end.close()
		logPath := filepath.Join(dir, "openvpn.log")
		out, _ := os.Create(logPath)
		cmd := exec.Command(exe, openvpnArgs(cfgPath, end, pwPath)...)
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		m := NewOpenVPNManager(nil)
		sess := &ovpnSession{id: "e2e", status: ipc.StatusConnecting, cmd: cmd,
			username: `mpan`, password: `Se"cret\pass 123!`, mgmtPassword: mgmtPw}
		go m.drive(sess, end, cmd.Process.Pid)

		deadline := time.Now().Add(8 * time.Second)
		reached := false
		for time.Now().Before(deadline) {
			data, _ := os.ReadFile(logPath)
			if strings.Contains(string(data), "link remote") {
				reached = true
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		m.stop(sess)
		cmd.Wait()
		out.Close()
		data, _ := os.ReadFile(logPath)
		log := string(data)
		if !reached || !strings.Contains(log, "CMD 'password [...]'") {
			t.Fatalf("attempt %d did not get past authentication:\n%s", i, log)
		}
	}
}

// TestPushedDNSEndToEnd connects a real openvpn to a real openvpn server on this
// computer, without a network device ("dev null") and so without any change to
// its network, and follows the DNS servers through a reconnect to the end:
//
//	PI_OPENVPN_E2E=1 go test ./internal/daemon -run PushedDNSEndToEnd -v
func TestPushedDNSEndToEnd(t *testing.T) {
	exe := installedOpenVPN(t)
	dir := shortTempDir(t)
	// Enough routes for a list of options in several messages.
	push := []string{"dhcp-option DNS 10.250.0.53"}
	for i := 0; i < 40; i++ {
		push = append(push, fmt.Sprintf("route 10.99.%d.0 255.255.255.0 vpn_gateway 100", i))
	}
	push = append(push, "dns server 1 address 10.250.0.54", "dns search-domains corp.example")
	// Options that hide or reshape openvpn's log mustn't matter.
	profile := startOpenVPNServer(t, exe, push...) + "dev null\nmute 1\nmachine-readable-output\n"

	var mu sync.Mutex
	table := &dnsTable{entries: map[string]string{}}
	var changes []string
	m := NewOpenVPNManager(nil)
	m.setDNS = func(id string, order int, c dnsConfig) error {
		mu.Lock()
		defer mu.Unlock()
		changes = append(changes, "set")
		return table.set(id, order, c)
	}
	m.clearDNS = func(id string) {
		mu.Lock()
		defer mu.Unlock()
		changes = append(changes, "clear")
		table.clear(id)
	}
	if err := checkOpenVPNConfig(profile); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(cfgPath, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	pw, pwPath, err := writeManagementPassword(dir)
	if err != nil {
		t.Fatal(err)
	}
	end, err := newMgmtEndpoint(dir)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, openvpnArgs(cfgPath, end, pwPath)...)
	var clientLog bytes.Buffer
	cmd.Stdout, cmd.Stderr = &clientLog, &clientLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := &ovpnSession{id: "e2e", status: ipc.StatusConnecting, cmd: cmd, mgmtPassword: pw, mgmtEnd: end, reaped: make(chan struct{}),
		dns: &sessionDNS{id: "e2e", order: 1, profile: readProfileDNS(profile), set: m.setDNS, clear: m.clearDNS}}
	go m.reap(s)
	go m.drive(s, end, cmd.Process.Pid)
	defer func() {
		m.stop(s)
		<-s.reaped
		if t.Failed() {
			t.Logf("client:\n%s", clientLog.String())
		}
	}()

	const want = "10.250.0.54 |  | corp.example"
	inPlace := func() bool { mu.Lock(); defer mu.Unlock(); return table.entries["e2e"] == want }
	history := func() string { mu.Lock(); defer mu.Unlock(); return strings.Join(changes, " ") }
	within := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s (%s)", what, history())
			}
		}
	}
	within("the pushed DNS server", inPlace)
	s.mu.Lock()
	mgmt := s.mgmt
	s.mu.Unlock()
	mgmt.send("signal SIGUSR1") // what openvpn does itself when the server stops answering
	within("the DNS server to go and come back", func() bool { return history() == "set clear set" && inPlace() })

	_ = cmd.Process.Kill()
	<-s.reaped
	if inPlace() || history() != "set clear set clear" {
		t.Errorf("after openvpn died: %s", history())
	}
}

// startOpenVPNServer runs an openvpn server without a network device for the test,
// and returns the profile to connect to it, except for the device.
func startOpenVPNServer(t *testing.T, exe string, push ...string) (profile string) {
	t.Helper()
	serverCert, serverKey, serverFP := selfSigned(t, "server")
	clientCert, clientKey, clientFP := selfSigned(t, "client")
	inline := func(cert, key string) string {
		return "<cert>\n" + cert + "</cert>\n<key>\n" + key + "</key>\n"
	}
	port, err := freeUDPPort()
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`local 127.0.0.1
port %d
proto udp4
dev null
mode server
tls-server
topology subnet
ifconfig 10.250.0.1 255.255.255.0
ifconfig-pool 10.250.0.10 10.250.0.20
keepalive 1 30
dh none
peer-fingerprint %s
push "topology subnet"
`, port, clientFP) + inline(serverCert, serverKey)
	for _, p := range push {
		cfg += "push \"" + p + "\"\n"
	}
	path := filepath.Join(t.TempDir(), "server.conf")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "--config", path)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("server:\n%s", out.String())
		}
	})
	return fmt.Sprintf("client\nproto udp4\nremote 127.0.0.1 %d\nnobind\npeer-fingerprint %s\n", port, serverFP) + inline(clientCert, clientKey)
}

func freeUDPPort() (int, error) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

// selfSigned makes a certificate for a test, and its fingerprint for openvpn.
func selfSigned(t *testing.T, name string) (cert, key, fingerprint string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}
