package daemon

import (
	"strings"
	"testing"
)

const goodProfile = `# an ordinary profile
client
dev tun
proto udp
remote vpn.example.com 1194
nobind
user nobody
group nogroup
auth-user-pass
remote-cert-tls server
script-security 1
setenv CLIENT_CERT 0
setenv opt block-outside-dns
http-proxy proxy.example.com 8080 auto
ca [inline]
<ca>
-----BEGIN CERTIFICATE-----
up C:\this\is\certificate\data
-----END CERTIFICATE-----
</ca>
<connection>
remote backup.example.com 443 tcp
</connection>
<tls-crypt>
plugin is just data here
</tls-crypt>
`

func TestPolicyAcceptsOrdinaryProfiles(t *testing.T) {
	for name, cfg := range map[string]string{
		"typical":          goodProfile,
		"bom":              "\xEF\xBB\xBFclient\r\ndev tun\r\n",
		"comment":          "# up evil\n; plugin evil\nclient # up evil\n",
		"quoted":           `remote "vpn.example.com" 1194` + "\n",
		"long inline line": "<cert>\n" + strings.Repeat("a", 400) + "\n</cert>\n",
		"adapter name":     "dev tap0\ndev-node MyAdapter\n",
		"access server": `client
server-poll-timeout 4
nobind
remote vpn.example.com 1194 udp
remote vpn.example.com 443 tcp
dev tun
dev-type tun
remote-cert-tls server
tls-version-min 1.2
reneg-sec 604800
tun-mtu 1420
verb 3
pull
auth-user-pass
setenv FORWARD_COMPATIBLE 1
setenv UV_SSO_CAPABLE 1
setenv opt block-outside-dns
static-challenge "Enter code" 1
key-direction 1
<tls-crypt-v2>
data
</tls-crypt-v2>
`,
		"windows wizard": `client
dev tun
proto udp4
remote 203.0.113.1 1194
resolv-retry infinite
persist-key
persist-tun
data-ciphers AES-256-GCM:AES-128-GCM
data-ciphers-fallback AES-256-CBC
auth SHA256
verify-x509-name server_abc name
redirect-gateway def1
dhcp-option DNS 1.1.1.1
ignore-unknown-option block-outside-dns
explicit-exit-notify
mute 20
compress
`,
	} {
		if err := checkOpenVPNConfig(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPolicyExplainsProfilesWithACertificateOfThisComputer(t *testing.T) {
	err := checkOpenVPNConfig(goodProfile + "cryptoapicert \"SUBJ:me\"\n")
	if err == nil || !strings.Contains(err.Error(), "certificate and key embedded") {
		t.Fatalf("got %v", err)
	}
}

func TestPolicyRefusesWhatWouldRunWithSystemRights(t *testing.T) {
	cases := map[string]string{
		"plain":             "up C:\\evil.bat\n",
		"dashes":            "--up evil\n",
		"double quoted":     `"up" evil` + "\n",
		"single quoted":     `'up' evil` + "\n",
		"escaped":           `\up evil` + "\n",
		"leading space":     "   down evil\n",
		"tab separated":     "route-up\tevil\n",
		"carriage return":   "client\r\nipchange evil\r\n",
		"vertical tab":      "\vlearn-address evil\n",
		"after bom":         "\xEF\xBB\xBFup evil\n",
		"upper case":        "UP evil\n",
		"setenv opt":        "setenv opt up evil\n",
		"setenv opt twice":  "setenv opt setenv opt plugin evil.dll\n",
		"plugin":            "plugin C:\\evil.dll\n",
		"engine":            "engine evil\n",
		"providers":         "providers evil\n",
		"system certs":      "cryptoapicert \"SUBJ:computer\"\n",
		"system certs opt":  "setenv opt cryptoapicert \"THUMB:00\"\n",
		"pkcs11":            "pkcs11-providers C:\\evil.dll\n",
		"nested config":     "config C:\\other.ovpn\n",
		"log":               "log C:\\Windows\\System32\\evil.txt\n",
		"status":            "status C:\\evil.txt\n",
		"writepid":          "writepid C:\\evil.txt\n",
		"cd":                "cd C:\\\n",
		"win-sys":           "win-sys C:\\Users\\Public\n",
		"dns-updown":        "dns-updown C:\\evil.bat\n",
		"genkey":            "genkey secret C:\\evil.key\n",
		"management":        "management 0.0.0.0 7505\n",
		"management query":  "management-query-passwords\n",
		"script 2":          "script-security 2\n",
		"script 3":          "script-security 3\n",
		"script text":       "script-security two\n",
		"inline plugin":     "<plugin>\nx\n</plugin>\n",
		"inside connection": "<connection>\nup evil\n</connection>\n",
		"closed by prefix":  "<ca>\nx\n  </ca>junk\nup evil\n",
		"ld preload":        "setenv LD_PRELOAD /tmp/evil.so\n",
		"path env":          "setenv PATH C:\\evil\n",
		"after long line":   strings.Repeat("#", 300) + "\nclient\n",
		"long inline line":  "<ca>\n" + strings.Repeat("a", 255) + "</ca>\nup evil\n</ca>\n",
		"unclosed":          "<ca>\nclient\n",
		"nul":               "client\x00\nup evil\n",
		"nested":            "<connection>\n<connection>\nremote x\n</connection>\n</connection>\n",
	}
	for name, cfg := range cases {
		if err := checkOpenVPNConfig(cfg); err == nil {
			t.Errorf("%s: accepted %q", name, cfg)
		}
	}
}

func TestPolicyRefusesFilesOnThisComputer(t *testing.T) {
	for _, line := range []string{
		`ca C:\\Users\\victim\\secret.pem`,
		"ca ca.crt",
		"key /etc/shadow",
		"tls-auth ta.key 1",
		"auth-user-pass C:\\\\pw.txt",
		"askpass C:\\\\pw.txt",
		"http-proxy p 8080 C:\\\\pw.txt",
		"socks-proxy p 1080 C:\\\\pw.txt",
		"http-proxy-user-pass C:\\\\pw.txt",
		"setenv opt ca C:\\\\x",
	} {
		err := checkOpenVPNConfig(line + "\n")
		if err == nil {
			t.Errorf("accepted %q", line)
		} else if !strings.Contains(err.Error(), "embedded") {
			t.Errorf("%q: unclear message: %v", line, err)
		}
	}
}

func TestPolicyErrorNamesTheDirective(t *testing.T) {
	err := checkOpenVPNConfig("client\n--route-up evil\n")
	if err == nil || !strings.Contains(err.Error(), `"route-up"`) {
		t.Fatalf("got %v", err)
	}
}

func TestCustomIPMustBeASingleAddress(t *testing.T) {
	for _, ok := range []string{"10.0.0.5", "192.168.1.200"} {
		if err := checkCustomIP(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "fe80::1", "10.0.0.5\nup evil", "10.0.0.5 up", "evil", "10.0.0.5/24"} {
		if err := checkCustomIP(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestConnectRefusesBadProfileBeforeStartingAnything(t *testing.T) {
	m := NewOpenVPNManager(nil)
	if _, err := m.ConnectOpenVPN("alice", ovpnParams("x", "client\nup evil\n")); err == nil {
		t.Fatal("profile with up was started")
	}
	p := ovpnParams("x", "client\ndev tap\n")
	p.DevType = "tap"
	p.CustomIP = "10.0.0.1 255.255.255.0\nup evil"
	if _, err := m.ConnectOpenVPN("alice", p); err == nil {
		t.Fatal("custom address was added to the profile unchecked")
	}
	if len(m.sessions) != 0 {
		t.Fatal("a session was registered")
	}
}

// Found in review: these do harm without being on any list of dangerous options,
// which is why the policy lists what's allowed instead.
func TestPolicyRefusesWhatIsNotKnownToBeSafe(t *testing.T) {
	cases := map[string]string{
		"pkcs11 at parse":    "show-pkcs11-ids C:/Users/Public/evil.dll\n",
		"pkcs11 via opt":     "setenv opt show-pkcs11-ids C:/Users/Public/evil.dll\n",
		"device file":        "dev-node /etc/sudoers\n",
		"device file win":    `dev-node C:\\Users\\Public\\x` + "\n",
		"single backslashes": `dev-node C:\Users\Public\x` + "\n",
		"quoted path":        `dev-node "C:\\Users\\Public\\x"` + "\n",
		"dev traversal":      "dev ../etc/sudoers\n",
		"memstats":           "memstats /etc/sudoers\n",
		"unknown option":     "some-future-option x\n",
		"unknown block":      "<script-security>\n2\n</script-security>\n",
		"up block":           "<up>\nx\n</up>\n",
		"server":             "mode server\n",
		"pkcs11 id":          "pkcs11-id x\n",
		"long in connection": "<connection>\n<ca>\n" + strings.Repeat("a", 300) + "\n</ca>\n</connection>\n",
		"long close in ca":   "<ca>\n" + strings.Repeat("a", 255) + "</ca>\nup evil\n</ca>\n",
	}
	for name, cfg := range cases {
		if err := checkOpenVPNConfig(cfg); err == nil {
			t.Errorf("%s: accepted %q", name, cfg)
		}
	}
}

// Real profiles keep working: the risk of an allow-list is refusing them.
func TestPolicyAcceptsProfilesFromCommonServers(t *testing.T) {
	cases := map[string]string{
		"long inline line": "<cert>\n" + strings.Repeat("a", 400) + "\n</cert>\n",
		"adapter name":     "dev tap0\ndev-node MyAdapter\n",
		"access server": `client
server-poll-timeout 4
nobind
remote vpn.example.com 1194 udp
remote vpn.example.com 443 tcp
dev tun
dev-type tun
remote-cert-tls server
tls-version-min 1.2
reneg-sec 604800
tun-mtu 1420
verb 3
pull
auth-user-pass
setenv FORWARD_COMPATIBLE 1
setenv UV_SSO_CAPABLE 1
setenv opt block-outside-dns
static-challenge "Enter code" 1
key-direction 1
<tls-crypt-v2>
data
</tls-crypt-v2>
`,
		"install script": `client
dev tun
proto udp4
remote 203.0.113.1 1194
resolv-retry infinite
persist-key
persist-tun
data-ciphers AES-256-GCM:AES-128-GCM
data-ciphers-fallback AES-256-CBC
auth SHA256
verify-x509-name server_abc name
redirect-gateway def1
dhcp-option DNS 1.1.1.1
ignore-unknown-option block-outside-dns
explicit-exit-notify
mute 20
compress
`,
	}
	for name, cfg := range cases {
		if err := checkOpenVPNConfig(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPolicyReadsBackslashesLikeOpenVPN(t *testing.T) {
	// A Windows path written properly is one token, and still refused where a
	// path isn't allowed.
	if err := checkOpenVPNConfig(`ca C:\\keys\\ca.crt` + "\n"); err == nil || !strings.Contains(err.Error(), "embedded") {
		t.Fatalf("got %v", err)
	}
	// Allowed escapes in an ordinary value.
	if err := checkOpenVPNConfig(`static-challenge "Enter \"code\"" 1` + "\n"); err != nil {
		t.Fatal(err)
	}
	// Single quotes are literal.
	if err := checkOpenVPNConfig(`static-challenge 'C:\x' 1` + "\n"); err != nil {
		t.Fatal(err)
	}
}
