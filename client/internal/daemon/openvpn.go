package daemon

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"wg-client/internal/ipc"
)

// OpenVPNManager runs and supervises OpenVPN sessions. Each session is a
// bundled `openvpn` process driven over its management interface: we release
// the start hold, answer credential prompts, watch state transitions, and read
// byte counters. Sessions are isolated per OS user (ownerID), mirroring the
// WireGuard TunnelManager.
type OpenVPNManager struct {
	mu        sync.Mutex
	sessions  map[ovpnKey]*ovpnSession
	broadcast func(ipc.Event)

	// known remembers each profile's networks from its last connection, so an
	// overlapping profile is refused before it even starts next time.
	known map[ovpnKey]netSet
	// conflict reports a live connection already using any of n (set by the
	// TunnelManager, which also sees WireGuard tunnels).
	conflict func(except, ownerID string, n netSet) (string, bool)
	// runBase holds each session's private folder.
	runBase string
	// ensureRunBase creates runBase so that only this service can use it.
	ensureRunBase func(string) error
	// setDNS and clearDNS apply the DNS servers of a connection. nil on Windows,
	// where openvpn does it itself.
	setDNS   func(id string, order int, c dnsConfig) error
	clearDNS func(id string)
}

// ovpnKey identifies a session. Profile ids come from the client, so two users
// can use the same one: neither may replace or read the other's session.
type ovpnKey struct{ ownerID, id string }

func NewOpenVPNManager(broadcast func(ipc.Event)) *OpenVPNManager {
	return &OpenVPNManager{
		sessions:      make(map[ovpnKey]*ovpnSession),
		broadcast:     broadcast,
		known:         map[ovpnKey]netSet{},
		runBase:       openvpnRunBase(),
		ensureRunBase: ensurePrivateDir,
		setDNS:        openvpnSetDNS,
		clearDNS:      openvpnClearDNS,
	}
}

type ovpnSession struct {
	mu      sync.Mutex
	id      string
	ownerID string
	name    string
	devType string
	status  ipc.TunnelStatus
	ip      string
	rx, tx  int64
	errMsg  string
	errCode string

	cmd     *exec.Cmd
	mgmt    *mgmtChannel
	cfgPath string
	runDir  string        // private folder of this session: profile, password, socket
	reaped  chan struct{} // closed when the process has ended and its files are gone
	mgmtEnd *mgmtEndpoint
	dns     *sessionDNS

	username      string
	password      string
	keyPassphrase string
	stopped       bool

	mgmtPassword string         // per-session management password
	profileNets  netSet         // networks written in the profile
	networks     netSet         // profile + pushed by the server
	remote       string         // server address being used
	connectedAt  time.Time      // when the tunnel came up
	errFinal     bool           // an error that later messages must not replace
	logPipe      *io.PipeWriter // openvpn stdout/stderr → watchOutput
	lastLogError string         // last error-looking log line
	hint         string         // what a still-retrying attempt is waiting on
}

func (s *ovpnSession) snapshot() ipc.OpenVPNStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ipc.OpenVPNStatus{
		ID: s.id, OwnerID: s.ownerID, Name: s.name, Status: s.status,
		DevType: s.devType, IP: s.ip, RxBytes: s.rx, TxBytes: s.tx, Error: s.errMsg, ErrorCode: s.errCode,
		Remote: s.remote, Networks: s.networks.prefixStrings(), ConnectedAt: unixOrZero(s.connectedAt),
	}
}

func (m *OpenVPNManager) emit(s *ovpnSession) {
	if m.broadcast == nil {
		return
	}
	m.broadcast(mustEvent(ipc.EventOpenVPNChanged, s.snapshot()))
}

// ConnectOpenVPN launches (or relaunches) an OpenVPN session for ownerID.
func (m *OpenVPNManager) ConnectOpenVPN(ownerID string, p ipc.OpenVPNConnectParams) (*ipc.OpenVPNStatus, error) {
	if strings.TrimSpace(p.Config) == "" {
		return nil, fmt.Errorf("empty openvpn config")
	}
	if err := checkOpenVPNConfig(p.Config); err != nil {
		return nil, err
	}
	key := ovpnKey{ownerID, paramsID(p)}

	devType := "tun"
	if strings.ToLower(p.DevType) == "tap" {
		devType = "tap"
	}

	cfg := p.Config
	// For a TAP profile with a user-chosen address, pin it via ifconfig so the
	// adapter comes up statically (cross-platform; avoids OS-specific tooling).
	if devType == "tap" && strings.TrimSpace(p.CustomIP) != "" {
		customIP := strings.TrimSpace(p.CustomIP)
		if err := checkCustomIP(customIP); err != nil {
			return nil, err
		}
		cfg = strings.TrimRight(cfg, "\n") + "\nifconfig " + customIP + " 255.255.255.0\n"
	}

	// Replace any existing session with the same id for this owner.
	m.mu.Lock()
	existing := m.sessions[key]
	m.mu.Unlock()
	if existing != nil {
		m.stop(existing)
	}

	// Refuse right away if this profile's networks (from the profile, or learnt
	// on a previous connection) are already used by another live VPN.
	profileNets := profileNetworks(cfg)
	m.mu.Lock()
	want := profileNets.merge(m.known[key])
	m.mu.Unlock()
	if msg, bad := m.checkConflict(key.id, ownerID, want); bad {
		return nil, errors.New(msg)
	}

	bin, ok := openvpnBinaryPath()
	if !ok {
		return nil, fmt.Errorf("the OpenVPN component is missing from this installation; reinstall ProIdentity Access")
	}

	runDir, cfgPath, err := m.writeSessionConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("prepare openvpn session: %w", err)
	}
	mgmtPassword, mgmtPwPath, err := writeManagementPassword(runDir)
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("management password: %w", err)
	}
	end, err := newMgmtEndpoint(runDir)
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("management channel: %w", err)
	}
	args := openvpnArgs(cfgPath, end, mgmtPwPath)
	extra, err := prepareOpenVPNAdapter(bin, devType, m.activeOfType(devType, key))
	if err != nil {
		end.close()
		_ = os.RemoveAll(runDir)
		return nil, err
	}
	args = append(args, extra...)
	cmd := exec.Command(bin, args...)
	cmd.Dir = runDir
	cmd.Env = openvpnEnv(runtime.GOOS, os.Environ())
	logR, logW := io.Pipe()
	cmd.Stdout = logW
	cmd.Stderr = logW

	sess := &ovpnSession{
		reaped: make(chan struct{}),
		id:     paramsID(p), ownerID: ownerID, name: p.Name, devType: devType,
		status: ipc.StatusConnecting, cmd: cmd, cfgPath: cfgPath, runDir: runDir, mgmtEnd: end,
		username: p.Username, password: p.Password, keyPassphrase: p.KeyPassphrase,
		logPipe: logW, mgmtPassword: mgmtPassword,
		profileNets: profileNets, networks: profileNets,
	}
	if m.setDNS != nil {
		sess.dns = &sessionDNS{id: filepath.Base(runDir), order: nextDNSOrder(),
			profile: readProfileDNS(cfg), set: m.setDNS, clear: m.clearDNS}
	}

	if err := cmd.Start(); err != nil {
		end.close()
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("start openvpn (%s): %w", bin, err)
	}

	m.mu.Lock()
	// A connect that overlapped this one, from another window: only one stays
	// reachable by Disconnect, so the other mustn't keep running unseen.
	overlapped := m.sessions[key]
	m.sessions[key] = sess
	m.mu.Unlock()
	if overlapped != nil {
		go m.stop(overlapped)
	}
	m.emit(sess)

	go m.watchOutput(sess, logR)
	go m.reap(sess)
	go m.drive(sess, end, cmd.Process.Pid)
	go m.watchConnectTimeout(sess)

	st := sess.snapshot()
	return &st, nil
}

// openvpnArgs is how a session's openvpn is started, except for its adapter.
func openvpnArgs(cfgPath string, end *mgmtEndpoint, passwordFile string) []string {
	return []string{
		"--config", cfgPath,
		// openvpn connects back to a listener this service already holds, so no
		// port is ever free for another process to take, and the service only
		// talks to the process it started (see mgmtEndpoint). The per-session
		// password (in the service-only folder) is a second lock.
		"--management", end.host, end.port, passwordFile,
		"--management-client",
		"--management-hold",
		"--management-query-passwords",
		"--auth-nocache",
		"--verb", "3",
		// A profile's "mute" could hide the lines this service reads.
		"--mute", "0",
	}
}

// activeOfType counts running sessions of devType other than this one (each
// needs its own network adapter on Windows).
func (m *OpenVPNManager) activeOfType(devType string, self ovpnKey) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for key, s := range m.sessions {
		s.mu.Lock()
		if key != self && s.devType == devType && !s.stopped {
			n++
		}
		s.mu.Unlock()
	}
	return n
}

// DisconnectOpenVPN stops a session the caller owns.
func (m *OpenVPNManager) DisconnectOpenVPN(ownerID, id string) error {
	m.mu.Lock()
	sess := m.sessions[ovpnKey{ownerID, id}]
	m.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("session not found")
	}
	m.stop(sess)
	return nil
}

// ListOpenVPN returns sessions owned by ownerID.
func (m *OpenVPNManager) ListOpenVPN(ownerID string) []ipc.OpenVPNStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []ipc.OpenVPNStatus{}
	for _, s := range m.sessions {
		if s.ownerID == ownerID {
			out = append(out, s.snapshot())
		}
	}
	return out
}

// StopAll tears down every running session (daemon shutdown).
func (m *OpenVPNManager) StopAll() {
	m.mu.Lock()
	all := make([]*ovpnSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		m.stop(s)
	}
	// The files hold keys. After an uninstall no later start would clear them.
	deadline := time.After(5 * time.Second)
	for _, s := range all {
		if s.reaped == nil {
			continue
		}
		select {
		case <-s.reaped:
		case <-deadline:
			return
		}
	}
}

func (m *OpenVPNManager) stop(sess *ovpnSession) {
	sess.mu.Lock()
	if sess.stopped {
		sess.mu.Unlock()
		return
	}
	sess.stopped = true
	mgmt := sess.mgmt
	cmd := sess.cmd
	sess.mu.Unlock()

	if mgmt != nil {
		mgmt.write("signal SIGTERM")
		time.Sleep(300 * time.Millisecond)
		mgmt.close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// reap waits for the process to exit and finalizes the session.
func (m *OpenVPNManager) reap(sess *ovpnSession) {
	defer close(sess.reaped)
	_ = sess.cmd.Wait()
	if sess.logPipe != nil {
		_ = sess.logPipe.Close()
	}

	sess.mu.Lock()
	if sess.status != ipc.StatusError {
		sess.status = ipc.StatusDisconnected
	}
	runDir := sess.runDir
	sess.mu.Unlock()
	sess.dns.end()
	if sess.mgmtEnd != nil {
		sess.mgmtEnd.close()
	}
	if runDir != "" {
		_ = os.RemoveAll(runDir) // the profile (embedded keys) and the password
	}
	m.emit(sess)

	key := ovpnKey{sess.ownerID, sess.id}
	m.mu.Lock()
	if cur, ok := m.sessions[key]; ok && cur == sess {
		delete(m.sessions, key)
	}
	m.mu.Unlock()
}

// drive waits for openvpn on the management channel and runs the control loop.
func (m *OpenVPNManager) drive(sess *ovpnSession, end *mgmtEndpoint, pid int) {
	conn, err := end.accept(pid, mgmtAcceptTimeout)
	if errors.Is(err, errMgmtEndpointClosed) {
		return
	}
	if err != nil {
		sess.setError("management connect failed: " + err.Error())
		m.emit(sess)
		m.stop(sess)
		return
	}
	ch := newMgmtChannel(conn)
	defer ch.close()
	sess.mu.Lock()
	sess.mgmt = ch
	sess.mu.Unlock()

	// One command at a time (see mgmtChannel): authenticate (openvpn prompts
	// "ENTER PASSWORD:"), enable notifications, release the start hold.
	ch.send(sess.mgmtPassword)
	ch.send("state on")
	if sess.dns != nil {
		ch.send("log on") // for the options the server pushes
	}
	ch.send("bytecount 5")
	ch.send("hold release")
	// Again, in case the first one was lost: without it no STATE notifications
	// arrive. Repeating it is harmless.
	ch.send("state on")

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line, isReply := ch.reply(strings.TrimRight(sc.Text(), "\r"))
		if isReply || line == "" {
			continue
		}
		m.handleMgmtLine(sess, ch, line)
	}
}

func (m *OpenVPNManager) handleMgmtLine(sess *ovpnSession, ch *mgmtChannel, line string) {
	switch {
	case strings.HasPrefix(line, ">PASSWORD:Need 'Auth'"):
		ch.send(`username "Auth" ` + mgmtEscape(sess.username))
		ch.send(`password "Auth" ` + mgmtEscape(sess.password))

	case strings.HasPrefix(line, ">PASSWORD:Need 'Private Key'"):
		if sess.keyPassphrase != "" {
			ch.send(`password "Private Key" ` + mgmtEscape(sess.keyPassphrase))
			break
		}
		// The UI asks for the passphrase and connects again.
		sess.setCodedError("key_passphrase_required", "This profile's private key is protected by a passphrase. Enter it to connect.")
		m.emit(sess)
		go m.stop(sess)

	case strings.HasPrefix(line, ">PASSWORD:Verification Failed: 'Private Key'"):
		sess.setCodedError("key_passphrase_wrong", "The private key passphrase is incorrect.")
		m.emit(sess)
		go m.stop(sess)

	case strings.HasPrefix(line, ">PASSWORD:Verification Failed"):
		sess.setError("The server rejected the username or password.")
		m.emit(sess)
		m.stop(sess)

	// Prompts the app can't answer: say so instead of waiting forever.
	case strings.HasPrefix(line, ">PASSWORD:Need 'HTTP Proxy'"):
		sess.setError("This profile needs an HTTP proxy password, which isn't supported.")
		m.emit(sess)
		go m.stop(sess)
	case strings.HasPrefix(line, ">NEED-OK:"):
		// e.g. a confirmation OpenVPN would ask a person; accept it.
		if name := quoted(line); name != "" {
			ch.send("needok " + name + " ok")
		}
	case strings.HasPrefix(line, ">HOLD:"):
		// Also when it starts over after losing the connection. The number at the
		// end is how many seconds openvpn would wait before trying again.
		wait, _ := strconv.Atoi(line[strings.LastIndexByte(line, ':')+1:])
		time.AfterFunc(time.Duration(wait)*time.Second, func() { ch.send("hold release") })
	case strings.HasPrefix(line, ">FATAL:"):
		sess.setError("OpenVPN stopped: " + strings.TrimPrefix(line, ">FATAL:"))
		m.emit(sess)

	case strings.HasPrefix(line, ">LOG:"):
		sess.dns.logLine(line)

	case strings.HasPrefix(line, ">STATE:"):
		m.handleState(sess, strings.TrimPrefix(line, ">STATE:"))

	case strings.HasPrefix(line, ">BYTECOUNT:"):
		parts := strings.Split(strings.TrimPrefix(line, ">BYTECOUNT:"), ",")
		if len(parts) == 2 {
			rx, _ := strconv.ParseInt(parts[0], 10, 64)
			tx, _ := strconv.ParseInt(parts[1], 10, 64)
			sess.mu.Lock()
			sess.rx, sess.tx = rx, tx
			sess.mu.Unlock()
			m.emit(sess)
		}
	}
}

// handleState parses a management STATE line:
//
//	<time>,<state>,<description>,<local-ip>,<remote-ip>,...
func (m *OpenVPNManager) handleState(sess *ovpnSession, payload string) {
	f := strings.Split(payload, ",")
	if len(f) < 2 {
		return
	}
	state := f[1]
	switch state {
	case "CONNECTED":
		sess.dns.up()
	case "RECONNECTING", "EXITING":
		sess.dns.down()
	}
	changed := false
	sess.mu.Lock()
	switch state {
	case "CONNECTED":
		sess.mu.Unlock()
		ip := ""
		if len(f) >= 4 {
			ip = f[3]
		}
		m.markConnected(sess, ip)
		return
	case "RECONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "RESOLVE", "TCP_CONNECT":
		if sess.status != ipc.StatusConnected {
			sess.status = ipc.StatusConnecting
			changed = true
		}
	case "EXITING":
		if sess.status != ipc.StatusError {
			sess.status = ipc.StatusDisconnected
			changed = true
		}
	}
	sess.mu.Unlock()
	if changed {
		m.emit(sess)
	}
}

// markConnected records that the tunnel is up. It is reached from the STATE
// notification and, as a fallback, from openvpn's "Initialization Sequence
// Completed" log line, whichever comes first.
func (m *OpenVPNManager) markConnected(sess *ovpnSession, ip string) {
	sess.mu.Lock()
	if sess.stopped || sess.status == ipc.StatusError {
		sess.mu.Unlock()
		return
	}
	changed := sess.status != ipc.StatusConnected || (ip != "" && ip != sess.ip)
	sess.status = ipc.StatusConnected
	sess.errMsg = "" // clear an earlier "still trying" notice
	sess.hint = ""
	if sess.connectedAt.IsZero() {
		sess.connectedAt = time.Now()
	}
	if ip != "" {
		sess.ip = ip
	}
	sess.mu.Unlock()
	if changed {
		m.emit(sess)
	}
}

// writeManagementPassword stores a random management password in the session's
// service-only folder.
func writeManagementPassword(runDir string) (string, string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	pw := hex.EncodeToString(buf)
	path := filepath.Join(runDir, "session.mgmt")
	if err := writeNewFile(path, []byte(pw+"\n")); err != nil {
		return "", "", err
	}
	return pw, path, nil
}

// setFinalError sets an error that later messages (e.g. openvpn's own
// "NETSH: command failed" as it shuts down) must not replace.
func (s *ovpnSession) setFinalError(msg string) {
	s.mu.Lock()
	s.status = ipc.StatusError
	s.errMsg = msg
	s.errFinal = true
	s.mu.Unlock()
}

func (m *OpenVPNManager) checkConflict(id, ownerID string, n netSet) (string, bool) {
	if m.conflict == nil || n.empty() {
		return "", false
	}
	return m.conflict(id, ownerID, n)
}

// liveNet is one running connection's claim, for conflict checks.
type liveNet struct {
	id, name, ownerID string
	nets              netSet
}

// liveNetworks lists connecting/connected sessions other than exceptOwner's
// except.
func (m *OpenVPNManager) liveNetworks(except, exceptOwner string) []liveNet {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []liveNet
	self := ovpnKey{exceptOwner, except}
	for key, s := range m.sessions {
		if key == self {
			continue
		}
		s.mu.Lock()
		live := !s.stopped && (s.status == ipc.StatusConnecting || s.status == ipc.StatusConnected)
		if live && !s.networks.empty() {
			out = append(out, liveNet{id: key.id, name: s.name, ownerID: s.ownerID, nets: s.networks})
		}
		s.mu.Unlock()
	}
	return out
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// quoted returns the first '...' quoted word of a management line.
func quoted(line string) string {
	i := strings.IndexByte(line, '\'')
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(line[i+1:], '\'')
	if j < 0 {
		return ""
	}
	return line[i+1 : i+1+j]
}

// setCodedError is a final error the UI recognizes by code (e.g. to ask for a
// key passphrase); openvpn's own shutdown messages must not replace it.
func (s *ovpnSession) setCodedError(code, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.errFinal {
		return
	}
	s.status = ipc.StatusError
	s.errMsg = msg
	s.errCode = code
	s.errFinal = true
}

func (s *ovpnSession) setError(msg string) {
	s.mu.Lock()
	if s.errFinal {
		s.mu.Unlock()
		return
	}
	s.status = ipc.StatusError
	s.errMsg = msg
	s.mu.Unlock()
}

// --- helpers ---

func paramsID(p ipc.OpenVPNConnectParams) string {
	if strings.TrimSpace(p.ID) != "" {
		return p.ID
	}
	return "ovpn-" + p.Name
}

// mgmtEscape quotes a value for the OpenVPN management protocol: backslashes and
// double quotes are backslash-escaped and the whole value is wrapped in quotes.
func mgmtEscape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return `"` + v + `"`
}

// openvpnEnv is the environment openvpn gets, nil for this service's own. On
// macOS OpenSSL's settings file is switched off: we ship none, and packages up to
// 0.7.36 looked for it in the home folder of whoever built them, where it could
// have code loaded into this root process. On Windows it's in the protected
// install folder, part of the official build.
func openvpnEnv(goos string, own []string) []string {
	if goos != "darwin" {
		return nil
	}
	return append(own[:len(own):len(own)], "OPENSSL_CONF=/dev/null")
}

// openvpnBinaryPath finds the OpenVPN runtime shipped with this installation:
// Windows <install>\openvpn\bin\openvpn.exe, macOS /Library/ProIdentity/openvpn/openvpn.
//
// This service runs as SYSTEM / root, so it only runs a binary from a location
// ordinary users can't write to: never PATH, Homebrew or /usr/local.
func openvpnBinaryPath() (string, bool) {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if runtime.GOOS == "windows" {
			candidates = append(candidates, filepath.Join(dir, "openvpn", "bin", "openvpn.exe"))
		} else {
			candidates = append(candidates, filepath.Join(dir, "openvpn", "openvpn"))
		}
	}
	if runtime.GOOS == "linux" {
		candidates = append(candidates, "/usr/sbin/openvpn", "/usr/bin/openvpn")
	}
	for _, cand := range candidates {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

// removeStaleSessions deletes session folders left by a crash: they hold
// profiles with embedded keys. No session survives a restart of this service.
func (m *OpenVPNManager) removeStaleSessions() {
	entries, err := os.ReadDir(m.runBase)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "ovpn-") {
			_ = os.RemoveAll(filepath.Join(m.runBase, e.Name()))
		}
	}
}

// writeSessionConfig creates a new folder for one session under the service-only
// base, and writes the profile there. A fresh random name each time means no
// other process can have prepared the path, and no two sessions share files.
func (m *OpenVPNManager) writeSessionConfig(cfg string) (runDir, cfgPath string, err error) {
	if err := m.ensureRunBase(m.runBase); err != nil {
		return "", "", err
	}
	runDir, err = os.MkdirTemp(m.runBase, "ovpn-")
	if err != nil {
		return "", "", err
	}
	cfgPath = filepath.Join(runDir, "profile.ovpn")
	if err := writeNewFile(cfgPath, []byte(cfg)); err != nil {
		os.RemoveAll(runDir)
		return "", "", err
	}
	return runDir, cfgPath, nil
}

// writeNewFile fails rather than write through anything already at path.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// openvpnRunBase is where sessions keep their files while connected.
func openvpnRunBase() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "ProIdentity", "run")
	case "darwin":
		return "/Library/ProIdentity/run"
	}
	return "/run/proidentity"
}

func mustEvent(typ string, payload any) ipc.Event {
	data, _ := json.Marshal(payload)
	return ipc.Event{Type: typ, Payload: data}
}
