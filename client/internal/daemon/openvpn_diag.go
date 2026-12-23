package daemon

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"wg-client/internal/ipc"
)

// OpenVPN output handling: every session's openvpn log is kept in a file
// (for support) and scanned so the app can show *why* a connection fails
// instead of an endless "Connecting".

// connectTimeout ends an attempt that never reaches CONNECTED.
const connectTimeout = 90 * time.Second

// logDir holds the per-connection OpenVPN logs.
func openvpnLogDir() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "ProIdentity", "logs")
	}
	return "/Library/Logs/ProIdentity"
}

// diagnosis maps an openvpn log line to a message for the user. fatal means
// OpenVPN won't recover by retrying.
type diagnosis struct {
	message string
	fatal   bool
}

var diagnoses = []struct {
	match []string
	diagnosis
}{
	{[]string{"AUTH_FAILED"}, diagnosis{"The server rejected the username or password.", true}},
	{[]string{"All ovpn-dco adapters", "All TAP-Windows adapters", "There are no TAP-Windows", "Cannot open TUN/TAP dev", "no free adapter"},
		diagnosis{"No free VPN network adapter. Close other VPN apps and try again.", true}},
	{[]string{"VERIFY ERROR", "certificate verify failed", "CRL: cannot read"},
		diagnosis{"The server's certificate couldn't be verified. The profile may be out of date.", true}},
	{[]string{"Cannot resolve host address", "RESOLVE: Cannot resolve"},
		diagnosis{"Can't find the VPN server: its name couldn't be resolved.", false}},
	{[]string{"TLS key negotiation failed", "TLS handshake failed"},
		diagnosis{"No response from the VPN server. Check that it's reachable (address, port, firewall).", false}},
	{[]string{"Connection refused"}, diagnosis{"The VPN server refused the connection.", false}},
}

func diagnose(line string) (diagnosis, bool) {
	if i := strings.Index(line, "Options error:"); i >= 0 {
		return diagnosis{"The profile uses an option this OpenVPN version can't use: " + strings.TrimSpace(line[i+len("Options error:"):]), true}, true
	}
	for _, d := range diagnoses {
		for _, m := range d.match {
			if strings.Contains(line, m) {
				return d.diagnosis, true
			}
		}
	}
	return diagnosis{}, false
}

// openSessionLog creates the per-connection log file (replaced each attempt).
func openSessionLog(ownerID, id string) io.WriteCloser {
	// Per user: profile ids aren't unique across the users of this computer.
	owner := sha256.Sum256([]byte(ownerID))
	name := "openvpn-" + hex.EncodeToString(owner[:4]) + "-" + safeFileName(id) + ".log"
	f, err := createLog(openvpnLogDir(), name)
	if err != nil {
		log.Printf("warn: openvpn %s: no log file: %v", id, err)
		return nil
	}
	fmt.Fprintf(f, "# ProIdentity Access OpenVPN session %s, started %s\n", id, time.Now().Format(time.RFC3339))
	return f
}

// watchOutput reads openvpn's log, keeps it on disk and reacts to failures.
func (m *OpenVPNManager) watchOutput(sess *ovpnSession, r io.Reader) {
	logFile := openSessionLog(sess.ownerID, sess.id)
	if logFile != nil {
		defer logFile.Close()
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if logFile != nil {
			io.WriteString(logFile, line+"\n")
		}
		if strings.Contains(line, "ERROR") || strings.Contains(line, "error") || strings.Contains(line, "failed") {
			sess.mu.Lock()
			sess.lastLogError = trimLogPrefix(line)
			sess.mu.Unlock()
		}
		// Remember where it's trying to connect, so a timeout can name it.
		if addr, proto := remoteAttempt(line); addr != "" {
			sess.mu.Lock()
			sess.remote = addr + " (" + proto + ")"
			sess.hint = fmt.Sprintf("Can't reach the VPN server at %s (%s). Check that the server is running and that its firewall allows this port.", addr, proto)
			sess.mu.Unlock()
		}
		msg := trimLogPrefix(line)
		// The server answered: "can't reach <address>" no longer applies.
		// openvpn's own line starts with the peer name in brackets.
		if strings.HasPrefix(msg, "[") && strings.Contains(msg, "] Peer Connection Initiated with ") {
			sess.mu.Lock()
			sess.hint = ""
			if strings.HasPrefix(sess.errMsg, "Can't reach the VPN server at") {
				sess.errMsg = ""
			}
			sess.mu.Unlock()
		}
		// The server told us its networks: remember them, and stop right away
		// if another live VPN already uses any of them.
		if pushed, ok := parsePushReply(line); ok {
			if ip := pushedIfconfig(line); ip != "" {
				sess.mu.Lock()
				if sess.ip == "" {
					sess.ip = ip
				}
				sess.mu.Unlock()
			}
			m.onPushedNetworks(sess, pushed)
			continue
		}
		// Connected, also when openvpn's state notifications never arrive
		// (a lost "state on" left a working tunnel stuck on Connecting until
		// the 90 s timeout stopped it). Only openvpn's own status line counts,
		// matched whole and after the pushed networks were checked, so text a
		// server sends can't pass for it.
		if msg == "Initialization Sequence Completed" || strings.HasPrefix(msg, "Initialization Sequence Completed With Errors") {
			m.markConnected(sess, "")
			continue
		}
		// With some key formats OpenSSL doesn't report a bad decrypt over the
		// management interface; the key just fails to load.
		if strings.Contains(line, "Cannot load private key") || strings.Contains(line, "Private key password verification failed") {
			sess.mu.Lock()
			hadPassphrase := sess.keyPassphrase != ""
			sess.mu.Unlock()
			if hadPassphrase {
				sess.setCodedError("key_passphrase_wrong", "The private key passphrase is incorrect.")
				m.emit(sess)
				go m.stop(sess)
				continue
			}
		}
		d, ok := diagnose(line)
		if !ok {
			continue
		}
		sess.mu.Lock()
		connected := sess.status == ipc.StatusConnected
		sess.mu.Unlock()
		if connected {
			continue
		}
		if d.fatal {
			log.Printf("openvpn %s: %s (%s)", sess.id, d.message, trimLogPrefix(line))
			sess.setError(d.message)
			m.emit(sess)
			go m.stop(sess)
			continue
		}
		// Retrying on its own; tell the user what it's waiting on (keep the
		// more specific "can't reach <address>" hint if there is one).
		sess.mu.Lock()
		if !strings.HasPrefix(sess.hint, "Can't reach the VPN server at") {
			sess.hint = d.message
		}
		sess.mu.Unlock()
	}
}

func (m *OpenVPNManager) onPushedNetworks(sess *ovpnSession, pushed netSet) {
	sess.mu.Lock()
	sess.networks = sess.profileNets.merge(pushed)
	nets, id, owner := sess.networks, sess.id, sess.ownerID
	sess.mu.Unlock()

	m.mu.Lock()
	m.known[ovpnKey{owner, id}] = nets
	m.mu.Unlock()

	if msg, bad := m.checkConflict(id, owner, nets); bad {
		log.Printf("openvpn %s: %s", id, msg)
		sess.setFinalError(msg)
		m.emit(sess)
		go m.stop(sess)
		return
	}
	m.emit(sess)
}

// watchConnectTimeout ends an attempt that doesn't connect in time.
func (m *OpenVPNManager) watchConnectTimeout(sess *ovpnSession) {
	// Early notice: say what it's waiting on while it keeps trying.
	time.Sleep(20 * time.Second)
	sess.mu.Lock()
	early := !sess.stopped && sess.status == ipc.StatusConnecting && sess.hint != ""
	if early {
		sess.errMsg = sess.hint
	}
	sess.mu.Unlock()
	if early {
		m.emit(sess)
	}

	time.Sleep(connectTimeout - 20*time.Second)
	sess.mu.Lock()
	stuck := !sess.stopped && sess.status == ipc.StatusConnecting
	msg := sess.hint
	if msg == "" && sess.lastLogError != "" {
		msg = "OpenVPN reported: " + sess.lastLogError
	}
	sess.mu.Unlock()
	if !stuck {
		return
	}
	if msg == "" {
		msg = "Couldn't connect within 90 seconds."
	}
	log.Printf("openvpn %s: gave up after %s: %s", sess.id, connectTimeout, msg)
	sess.setError(msg)
	m.emit(sess)
	m.stop(sess)
}

// remoteAttempt extracts the server address from openvpn's connect lines:
//
//	Attempting to establish TCP connection with [AF_INET]203.0.113.10:1194
//	UDP link remote: [AF_INET]203.0.113.10:1194
func remoteAttempt(line string) (addr, proto string) {
	for _, p := range []struct{ marker, proto string }{
		{"Attempting to establish TCP connection with ", "TCP"},
		{"UDP link remote: ", "UDP"},
	} {
		if i := strings.Index(line, p.marker); i >= 0 {
			a := strings.TrimSpace(line[i+len(p.marker):])
			if j := strings.Index(a, "]"); j >= 0 {
				a = a[j+1:]
			}
			return a, p.proto
		}
	}
	return "", ""
}

// trimLogPrefix drops openvpn's timestamp ("2026-09-28 19:05:01 ").
func trimLogPrefix(line string) string {
	if len(line) > 20 && line[4] == '-' && line[10] == ' ' && line[13] == ':' {
		return strings.TrimSpace(line[20:])
	}
	return strings.TrimSpace(line)
}

func safeFileName(id string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, id)
}

// pushedIfconfig returns the tunnel address from a PUSH_REPLY line
// ("...,ifconfig 172.16.0.11 255.255.255.0,...").
func pushedIfconfig(line string) string {
	i := strings.Index(line, "PUSH_REPLY,")
	if i < 0 {
		return ""
	}
	for _, opt := range strings.Split(strings.TrimRight(line[i+len("PUSH_REPLY,"):], "' "), ",") {
		if f := strings.Fields(opt); len(f) >= 2 && f[0] == "ifconfig" {
			return f[1]
		}
	}
	return ""
}
