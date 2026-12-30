package papers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"proidentity/remote/serverid"
	"proidentity/remote/text"
)

// How a device finds its server: an admin copies one line and runs it there as root. The code in
// it is the join code and, behind it, a code of the main key. So a line that an app has made leads
// only to the server that this app knows.

// NewJoinCode is a new code for one device.
func NewJoinCode() string {
	var h text.Hash
	rand.Read(h[:])
	return text.ShortCode(h)
}

// JoinID is the name of a join code. The server stores only this, and a device names it as the
// installer in its question.
func JoinID(code string) text.ID {
	sum := sha256.Sum256([]byte("proidentity-access join code " + code))
	return text.ID(sum[:16])
}

// CodeKey is what the server stores of a join code to check a CodeProof.
func CodeKey(code string) text.Hash {
	return sha256.Sum256([]byte("proidentity-access key of a join code " + code))
}

// CodeProof is what a device sends instead of its join code: that it knows it, for its own keys only. So whoever reads the question on the way
// can do nothing with it. At an IP address nobody checks the certificate of the web server.
func CodeProof(codeKey, keys text.Hash) text.Hash {
	h := hmac.New(sha256.New, codeKey[:])
	h.Write([]byte("proidentity-access proof of a join code "))
	h.Write(keys[:])
	return text.Hash(h.Sum(nil))
}

// Only what needs no quotation marks in a shell.
var plainHost = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]+)?$|^\[[0-9a-fA-F:.]+\](:[0-9]+)?$`)

// CheckAddress accepts an address like https://vpn.example.com.
func CheckAddress(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || !plainHost.MatchString(u.Host) || address != "https://"+u.Host {
		return fmt.Errorf("papers: %q isn't an address like https://vpn.example.com", address)
	}
	return nil
}

// JoinLine is what an admin runs as root on the new Linux device or Mac.
func JoinLine(address, code string, mainKey text.Pair) (string, error) {
	return joinLine("curl -fsS %[1]s/api/v1/remote/agent/install | sudo sh -s -- %[1]s %[2]s", address, code, mainKey, nil)
}

// JoinLineWindows is what an admin runs on the new Windows PC, in a PowerShell that was started as
// administrator. The one of Server 2016 has to be told to use TLS 1.2. It has the form that Microsoft
// uses for its own scripts: Windows Defender took another one, with [scriptblock]::Create, for an
// attack as soon as somebody pasted it into the window.
//
// Nothing but the certificate of the web server says that the script is ours. At an IP address it mostly has none that counts, so there is no line
// (""): an installer does it, whose signature Windows checks.
func JoinLineWindows(address, code string, mainKey text.Pair, local []netip.AddrPort) (string, error) {
	if serverid.IsIP(address) {
		return "", nil
	}
	return joinLine("[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; iex \"& { $(irm %[1]s/api/v1/remote/agent/install?system=windows) } %[1]s %[2]s\"", address, code, mainKey, local)
}

func joinLine(line, address, code string, mainKey text.Pair, local []netip.AddrPort) (string, error) {
	if err := CheckAddress(address); err != nil {
		return "", err
	}
	c, err := LineCode(code, mainKey, text.ID{})
	return fmt.Sprintf(line, address, WithLocal(c, local)), err
}

// JoinSettings is the device's side. server comes from GET /api/v1/remote/agent/server, where
// anybody could answer. The code decides whether it is the right one.
func JoinSettings(address, lineCode string, server Server) (Settings, error) {
	p, err := readLineCode(lineCode)
	if err != nil {
		return Settings{}, err
	}
	sum, err := text.Sum(text.KeyMain{Keys: server.MainKey})
	if err != nil {
		return Settings{}, err
	}
	if !strings.EqualFold(p.key, text.ListCode(sum)) {
		return Settings{}, errors.New("papers: this server has another main key than the one in the line")
	}
	if _, err := server.Working(); err != nil {
		return Settings{}, err
	}
	return Settings{Address: address, Local: p.local, Server: server, Installer: JoinID(p.code), JoinCode: p.code, Group: p.group, Secret: p.secret}, nil
}

// ComputerCode is what the first computer of a person shows, and what is typed on a further one: 16 characters that the server never sees.
// With them each side proves its keys to the other one, so the server can put nothing of its own in between.

func typedProof(code, what string, v ...text.Labeled) (Bytes, error) {
	h := hmac.New(sha256.New, []byte(code))
	h.Write([]byte("proidentity-access " + what + "\x00"))
	for _, x := range v {
		b, err := text.Bytes(x)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		h.Write(sum[:])
	}
	return h.Sum(nil), nil
}

// InvitationProof proves the server's main key to the new computer.
func InvitationProof(code string, mainKey text.Pair) (Bytes, error) {
	return typedProof(code, "invitation of a computer", text.KeyMain{Keys: mainKey})
}

// ComputerProof proves the new computer c of a person to the first one. register is the text that c has signed, so an old proof fits nowhere.
func ComputerProof(code string, mainKey text.Pair, c text.AccessComputer, register text.ApprovalRegisterKey) (Bytes, error) {
	return typedProof(code, "computer "+c.Name, text.KeyMain{Keys: mainKey}, text.KeyComputer{Key: c.Key, HPKE: c.HPKE}, register)
}

// SameProof compares two without telling how much of them is the same.
func SameProof(a, b Bytes) bool { return len(a) == sha256.Size && hmac.Equal(a, b) }
