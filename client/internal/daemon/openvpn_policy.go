package daemon

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// A profile comes from a user or a server, and openvpn runs it with this
// service's rights (SYSTEM / root). So a profile may describe a VPN connection
// and nothing else: no running programs, loading libraries, writing or reading
// files on this computer, or taking over the management channel.
//
// The parser follows openvpn's own (options.c), including its quirks: a line is
// split at 255 bytes, a quoted or "--" prefixed name still counts, `setenv opt`
// applies the rest of the line as an option, and an inline block closes at any
// line starting with its close tag. Reading a profile differently from openvpn
// would let a directive past this check.

// openvpnLineMax is the longest line openvpn reads in one piece
// (OPTION_LINE_SIZE - 1). Longer ones would be cut into several lines.
const openvpnLineMax = 255

// allowedDirectives is everything a client profile may contain. It's a list of
// what is known to be safe rather than of what is known to be dangerous: openvpn
// has hundreds of options and adds more, and some act just by being parsed
// (show-pkcs11-ids loads a DLL). Not listed, on purpose: scripts and programs
// (up, down, route-up, ipchange, dns-updown, tls-verify, win-sys, iproute...),
// loading code (plugin, engine, providers, pkcs11-*), other files (config, log,
// status, writepid, cd, chroot, tmp-dir, capath, genkey, memstats...), this
// computer's own certificates (cryptoapicert), the management channel, and
// anything for running a server.
var allowedDirectives = wordSet(`
	client pull tls-client nobind float
	dev dev-type dev-node topology tun-ipv6 lladdr windows-driver disable-dco
	proto proto-force remote remote-random remote-random-hostname rport lport port bind local
	resolv-retry preresolve connect-retry connect-retry-max connect-timeout server-poll-timeout
	explicit-exit-notify ping ping-exit ping-restart ping-timer-rem keepalive inactive session-timeout
	persist-tun persist-key persist-local-ip persist-remote-ip up-delay up-restart down-pre
	mtu-disc tun-mtu tun-mtu-extra tun-mtu-max link-mtu mssfix fragment sndbuf rcvbuf txqueuelen
	tcp-nodelay tcp-queue-limit passtos mark shaper fast-io
	route route-ipv6 route-gateway route-ipv6-gateway route-metric route-delay route-nopull route-noexec
	route-method max-routes redirect-gateway redirect-private block-ipv6 block-outside-dns register-dns
	allow-recursive-routing allow-pull-fqdn stale-routes-check pull-filter
	ifconfig ifconfig-ipv6 ifconfig-noexec ifconfig-nowarn ip-win32 tap-sleep
	dhcp-option dhcp-renew dhcp-release dhcp-pre-release dns
	auth cipher data-ciphers data-ciphers-fallback ncp-ciphers ncp-disable keysize no-iv key-method
	tls-cipher tls-ciphersuites tls-groups ecdh-curve tls-cert-profile tls-version-min tls-version-max
	tls-timeout tls-exit hand-window tran-window reneg-sec reneg-bytes reneg-pkts replay-window
	single-session opt-verify disable-occ
	key-direction remote-cert-tls remote-cert-eku remote-cert-ku ns-cert-type verify-x509-name verify-hash
	x509-track x509-username-field peer-fingerprint
	ca cert key extra-certs pkcs12 dh crl-verify secret tls-auth tls-crypt tls-crypt-v2
	auth-user-pass auth-nocache auth-retry auth-token-user askpass static-challenge push-peer-info
	compress comp-lzo comp-noadapt allow-compression
	http-proxy http-proxy-option http-proxy-retry http-proxy-timeout http-proxy-fallback http-proxy-user-pass
	socks-proxy socks-proxy-retry
	verb mute mute-replay-warnings suppress-timestamps machine-readable-output echo status-version
	setenv setenv-safe script-security ignore-unknown-option user group nice mlock remap-usr1 pause-exit
`)

// inlineTags are the blocks a profile may embed: data, never read as options.
var inlineTags = wordSet(`
	ca cert key extra-certs pkcs12 dh crl-verify secret tls-auth tls-crypt tls-crypt-v2
	auth-user-pass http-proxy-user-pass peer-fingerprint verify-hash
`)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// fileDirectives take a file name, which would be read with this service's
// rights. They are fine bare or as an inline block.
var fileDirectives = map[string]bool{
	"auth-user-pass": true, "askpass": true, "http-proxy-user-pass": true,
	"ca": true, "cert": true, "key": true, "extra-certs": true, "pkcs12": true,
	"tls-auth": true, "tls-crypt": true, "tls-crypt-v2": true, "secret": true,
	"dh": true, "crl-verify": true,
}

// deniedEnvNames change how the programs openvpn starts (ip, route, netsh) run.
var deniedEnvNames = map[string]bool{
	"path": true, "pathext": true, "ifs": true, "env": true, "bash_env": true,
	"comspec": true, "systemroot": true, "windir": true, "systemdrive": true,
	"home": true, "temp": true, "tmp": true, "tmpdir": true,
}

var deniedEnvPrefixes = []string{"ld_", "dyld_", "openssl_", "python", "perl", "ruby", "node_"}

// checkOpenVPNConfig returns an error naming the first directive this service
// won't run.
func checkOpenVPNConfig(cfg string) error {
	if strings.IndexByte(cfg, 0) >= 0 {
		return errors.New("this profile can't be used: it contains invalid characters")
	}
	return checkOpenVPNLines(strings.Split(strings.TrimPrefix(cfg, "\xEF\xBB\xBF"), "\n"), 0)
}

func checkOpenVPNLines(lines []string, depth int) error {
	if depth > 1 {
		return errors.New("this profile can't be used: <connection> blocks can't be nested")
	}
	for i := 0; i < len(lines); i++ {
		if len(strings.TrimRight(lines[i], "\r")) >= openvpnLineMax {
			return errors.New("this profile can't be used: it has a line longer than OpenVPN allows")
		}
		tokens, ok := openvpnTokens(lines[i])
		if !ok {
			return errors.New(`this profile can't be used: a line has a backslash OpenVPN won't accept (write \\ for one)`)
		}
		if len(tokens) == 0 {
			continue
		}
		name := strings.TrimPrefix(tokens[0], "--")
		if len(tokens[0]) < 3 {
			name = tokens[0]
		}
		if len(tokens) == 1 && strings.HasPrefix(name, "<") && strings.HasSuffix(name, ">") && len(name) > 2 {
			tag := name[1 : len(name)-1]
			end, err := inlineBlockEnd(lines, i+1, "</"+tag+">", depth)
			if err != nil {
				return err
			}
			if end < 0 {
				return fmt.Errorf("this profile can't be used: <%s> is not closed", tag)
			}
			if tag == "connection" {
				if err := checkOpenVPNLines(lines[i+1:end], depth+1); err != nil {
					return err
				}
			} else if !inlineTags[strings.ToLower(tag)] {
				return fmt.Errorf("this profile can't be used: the <%s> block isn't allowed", tag)
			}
			i = end
			continue
		}
		if err := checkDirective(append([]string{name}, tokens[1:]...)); err != nil {
			return err
		}
	}
	return nil
}

// inlineBlockEnd finds the line that closes an inline block, the way openvpn
// does: leading whitespace ignored, and only the start of the line compared.
// openvpn reads a long line in pieces there, so a close tag at the start of a
// piece also closes the block, with the rest then read as options: no profile
// has that for a good reason, so it's refused. Other long lines are fine (the
// text form of a certificate, say), except inside <connection>: openvpn reads
// that block a second time with a different limit, so nothing long goes there.
func inlineBlockEnd(lines []string, from int, closeTag string, depth int) (int, error) {
	for i := from; i < len(lines); i++ {
		line := lines[i]
		if len(line) >= openvpnLineMax {
			if depth > 0 {
				return -1, errors.New("this profile can't be used: it has a line longer than OpenVPN allows")
			}
			for off := 0; off < len(line); off += openvpnLineMax {
				end := off + openvpnLineMax
				if end > len(line) {
					end = len(line)
				}
				if strings.HasPrefix(strings.TrimLeft(line[off:end], " \t\r\v\f"), closeTag) {
					return -1, errors.New("this profile can't be used: it has a line longer than OpenVPN allows")
				}
			}
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " \t\r\v\f"), closeTag) {
			return i, nil
		}
	}
	return -1, nil
}

func checkDirective(args []string) error {
	name := strings.ToLower(args[0])
	refuse := func() error {
		return fmt.Errorf("this profile can't be used: the %q option isn't allowed, because OpenVPN runs with system rights on this computer", name)
	}
	refuseFile := func() error {
		return fmt.Errorf("this profile can't be used: %q must be embedded in the profile, not point to a file on this computer", name)
	}

	if name == "cryptoapicert" {
		// openvpn runs as SYSTEM and could use the computer's own certificates.
		return errors.New("this profile can't be used: it takes its certificate from the Windows certificate store. Ask your administrator for a profile with the certificate and key embedded")
	}
	if !allowedDirectives[name] {
		return refuse()
	}
	switch name {
	case "dev", "dev-node":
		// Becomes a path that openvpn opens and reads and writes as the tunnel.
		if len(args) > 1 && strings.ContainsAny(args[1], `/\\`) {
			return refuse()
		}
	case "script-security":
		if len(args) < 2 {
			return nil
		}
		level, err := strconv.Atoi(args[1])
		if err != nil || level < 0 || level > 1 {
			return refuse()
		}
	case "setenv":
		if len(args) < 2 {
			return nil
		}
		// `setenv opt <directive>` is that directive.
		if args[1] == "opt" {
			if len(args) < 3 {
				return nil
			}
			return checkDirective(args[2:])
		}
		env := strings.ToLower(args[1])
		if deniedEnvNames[env] {
			return refuse()
		}
		for _, prefix := range deniedEnvPrefixes {
			if strings.HasPrefix(env, prefix) {
				return refuse()
			}
		}
	case "http-proxy":
		// http-proxy host port [authfile|stdin|auto|auto-nct] [method]
		if len(args) > 3 {
			switch args[3] {
			case "stdin", "auto", "auto-nct":
			default:
				return refuseFile()
			}
		}
	case "socks-proxy":
		// socks-proxy host port [authfile]
		if len(args) > 3 && args[3] != "stdin" {
			return refuseFile()
		}
	}
	if fileDirectives[name] && len(args) > 1 && args[1] != "[inline]" {
		return refuseFile()
	}
	return nil
}

// openvpnTokens splits a line like openvpn's parse_line: whitespace separates,
// double quotes and backslashes escape, single quotes are literal, and a # or ;
// between tokens starts a comment. Like openvpn, it rejects a line where a
// backslash escapes anything but a backslash, a double quote or a space.
func openvpnTokens(line string) ([]string, bool) {
	const (
		between = iota
		bare
		quoted
		squoted
	)
	var (
		out     []string
		cur     strings.Builder
		state   = between
		escaped bool
	)
	isSpace := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
	}
	finish := func() {
		out = append(out, cur.String())
		cur.Reset()
		state = between
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if !escaped && c == '\\' && state != squoted {
			escaped = true
			continue
		}
		if escaped && c != '\\' && c != '"' && !isSpace(c) && !(state == between && (c == ';' || c == '#')) {
			return nil, false
		}
		switch state {
		case between:
			if isSpace(c) {
				break
			}
			switch {
			case c == ';' || c == '#':
				return out, true
			case !escaped && c == '"':
				state = quoted
			case !escaped && c == '\'':
				state = squoted
			default:
				cur.WriteByte(c)
				state = bare
			}
		case bare:
			if !escaped && isSpace(c) {
				finish()
			} else {
				cur.WriteByte(c)
			}
		case quoted:
			if !escaped && c == '"' {
				finish()
			} else {
				cur.WriteByte(c)
			}
		case squoted:
			if c == '\'' {
				finish()
			} else {
				cur.WriteByte(c)
			}
		}
		escaped = false
	}
	if state != between {
		finish()
	}
	return out, true
}

// checkCustomIP accepts a single IPv4 address, the only thing the TAP address
// field may add to a profile.
func checkCustomIP(ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return errors.New("the custom address must be an IPv4 address")
	}
	return nil
}
