package papers

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"proidentity/remote/serverid"
	"proidentity/remote/text"
)

// How many computers find their server without anybody typing something there. An installer is our signed program,
// the same for every customer, and one word that carries the rest: the address of the server, a code of its main key, the
// join code, the group, and perhaps a secret of the app that has saved it. Whoever has a copy of it gets a computer onto the list of those
// that wait, with this secret as one that nobody has to compare, and nothing more.

const (
	codeLong = 4*4 + 3 // of a join code
	keyLong  = 8*4 + 7 // of the code of a main key

	MostComputers = 1000 // of one installer
	LongestDays   = 90   // that an installer lasts
	MostAtOnce    = 100  // computers that two people let in with one touch each
	MostWaiting   = 300  // lines of GET /v1/app/waiting, those that have waited longest first
)

// LineCode is what stands in a line or an installer behind the address. Without a group it is for one device, and
// whoever adds that one chooses the group.
func LineCode(code string, mainKey text.Pair, group text.ID) (string, error) {
	if c, err := text.TypedCode(code); err != nil || c != code || len(code) != codeLong {
		return "", errors.New("papers: this isn't a join code")
	}
	sum, err := text.Sum(text.KeyMain{Keys: mainKey})
	c := code + "-" + text.ListCode(sum)
	if group != (text.ID{}) {
		c += "-" + group.String()
	}
	return c, err
}

// WithSecret puts a secret behind a LineCode with a group. An app makes it when it gives out an installer, and tells it nobody else. Our server
// never sees it: it gives out only the program, and the app writes the word and the lines itself.
func WithSecret(lineCode string, secret text.ID) string { return lineCode + "-" + secret.String() }

// ProofOf is what a computer sends beside its keys (text.QuestionJoin.Proof), if its installer has such a secret: that it came with this installer,
// for this group. keys is its keys hash, so nobody can use the proof for other keys. Only the app that has made the secret can check it.
func ProofOf(secret, installer, group text.ID, keys text.Hash) text.Hash {
	h := hmac.New(sha256.New, secret[:])
	h.Write([]byte("proidentity-access proof of an installer "))
	h.Write(installer[:])
	h.Write(group[:])
	h.Write(keys[:])
	return text.Hash(h.Sum(nil))
}

type lineParts struct {
	code, key     string
	group, secret *text.ID
	local         []string // WithLocal
}

func readLineCode(c string) (p lineParts, err error) {
	incomplete := errors.New("papers: the code isn't complete. Copy the whole line")
	const short = codeLong + 1 + keyLong
	if len(c) < short || c[codeLong] != '-' {
		return p, incomplete
	}
	rest := strings.Split(c[short:], "-")
	var local []string
	if s, ok := strings.CutPrefix(rest[len(rest)-1], localMark); ok {
		if local, err = readLocal(s); err != nil {
			return p, incomplete
		}
		rest = rest[:len(rest)-1]
	}
	if len(rest) == 0 || rest[0] != "" || len(rest) > 3 {
		return p, incomplete
	}
	var ids [2]*text.ID
	for i, s := range rest[1:] {
		id, err := text.ParseID(s)
		if err != nil {
			return p, incomplete
		}
		ids[i] = &id
	}
	return lineParts{c[:codeLong], c[codeLong+1 : short], ids[0], ids[1], local}, nil
}

// CheckLineCode says whether a LineCode is complete.
func CheckLineCode(c string) error { _, err := readLineCode(c); return err }

// Word is an address and a LineCode in one word, in which neither a file name, a shell nor msiexec finds anything to
// read in another way: vpn.example.com_8443_CODE.
func Word(address, lineCode string) (string, error) {
	if err := CheckAddress(address); err != nil {
		return "", err
	}
	host := strings.Replace(strings.TrimPrefix(address, "https://"), ":", "_", 1)
	if strings.ContainsAny(host, ":[") {
		return "", errors.New("papers: an installer needs a name or an IPv4 address of the server")
	}
	w := host + "_" + lineCode
	_, _, err := ReadWord(w)
	return w, err
}

var wordRe = regexp.MustCompile(`^([A-Za-z0-9.-]+)(?:_([0-9]+))?_([0-9A-Za-z-]+)$`)

// ReadWord is the other direction, on the device.
func ReadWord(word string) (address, lineCode string, err error) {
	m := wordRe.FindStringSubmatch(word)
	if m == nil {
		return "", "", errors.New("papers: this isn't what our installers carry")
	}
	if address = "https://" + m[1]; m[2] != "" {
		address += ":" + m[2]
	}
	if err := CheckLineCode(m[3]); err != nil {
		return "", "", err
	}
	return address, m[3], CheckAddress(address)
}

const msi = "ProIdentity-Agent_"

// MSIName is the name of the installer for Windows. Its content is the released file, whose signature stays as it is, so
// the word stands in the name.
func MSIName(word string) string { return msi + word + ".msi" }

var copyRe = regexp.MustCompile(`^(.*?)( ?\([0-9]+\))?\.[mM][sS][iI]$`)

// WordOf finds the word in the path from which an installer was started, also if a browser has put (1) behind the name.
func WordOf(file string) (string, error) {
	name := path.Base(strings.ReplaceAll(file, `\`, "/"))
	if m := copyRe.FindStringSubmatch(name); m != nil && strings.HasPrefix(m[1], msi) {
		if _, _, err := ReadWord(m[1][len(msi):]); err == nil {
			return m[1][len(msi):], nil
		}
	}
	return "", errors.New("papers: the installer has another name than the one it came with, so it doesn't know its server. Download it once more")
}

// MSILine installs it without a question, for a script or a startup script of Group Policy. MSIArguments are for a
// software distribution that gives the file another name, like Intune. They count before the name.
func MSILine(word string) string      { return `msiexec /i "` + MSIName(word) + `" /qn` }
func MSIArguments(word string) string { return "JOIN=" + word }

// UnixLine is for Linux and the Mac. sum is the SHA-256 of our script, from the signed text of the release
// (relsig.AgentRelease, "unix-setup"). An app has checked that text itself, so in its line a server can't put another script
// or, through it, another program onto the device. The script never lies in a file, where another program of the person could change it
// before it gets the rights of root. The code goes through the standard input, so it stands neither in the list of processes nor in sudo's log. $(...) leaves out the line's end, so printf gives it back for the checksum.
//
// With local addresses in the code it goes through them first, two seconds for each, and ten if somebody answers: a stranger who has such an address in
// another network and says nothing more holds up nobody. The script gets the one that has worked, and the web address.
func UnixLine(address, lineCode, sum string) (string, error) {
	if err := CheckAddress(address); err != nil {
		return "", err
	}
	p, err := readLineCode(lineCode)
	if err != nil {
		return "", err
	}
	if len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" {
		return "", errors.New("papers: this isn't the checksum of the script")
	}
	if len(p.local) > 0 {
		var from []string
		for _, a := range p.local {
			from = append(from, "https://"+a)
		}
		if !slices.Contains(from, address) {
			from = append(from, address)
		}
		return fmt.Sprintf(`for a in %[4]s; do s=$(curl -fsk --connect-timeout 2 --max-time 10 $a/api/v1/remote/agent/install); [ "$(printf '%%s\n' "$s" | (sha256sum || shasum -a 256) 2>/dev/null | cut -c1-64)" = %[3]s ] && break; s=; done; if [ "$s" ]; then printf '%%s\n' %[2]s | sudo sh -c "$s" sh $a,%[1]s -; else echo "The server doesn't answer with the script of ProIdentity. Nothing was done."; fi`,
			address, lineCode, sum, strings.Join(from, " ")), nil
	}
	curl := "curl -fsS"
	if serverid.IsIP(address) { // the web server mostly has no certificate that counts there. The checksum decides anyway
		curl += "k"
	}
	return fmt.Sprintf(`s=$(%[4]s %[1]s/api/v1/remote/agent/install) && if [ "$(printf '%%s\n' "$s" | (sha256sum || shasum -a 256) 2>/dev/null | cut -c1-64)" = %[3]s ]; then printf '%%s\n' %[2]s | sudo sh -c "$s" sh %[1]s -; else echo "This isn't the script of ProIdentity. Nothing was done."; fi`,
		address, lineCode, sum, curl), nil
}

// NewInstaller is the body of POST /v1/app/installers and /api/v1/remote/installers.
type NewInstaller struct {
	Group     text.ID `json:"group"`
	Computers int     `json:"computers"` // at most so many, 1 to MostComputers
	Days      int     `json:"days"`      // 1 to LongestDays
	Own       bool    `json:"own,omitempty"`
	// Outside: for computers that aren't in the company's network. They wait apart, and this opens the port of the tunnel.
	Outside bool `json:"outside,omitempty"`
	// Address is what the installer will carry. With Outside the port of the tunnel is looked for there, too, if the address of the VPN is a
	// domain that no permit names.
	Address string `json:"address,omitempty"`
}

func (n NewInstaller) Check() error {
	if n.Group == (text.ID{}) || n.Computers < 1 || n.Computers > MostComputers || n.Days < 1 || n.Days > LongestDays {
		return fmt.Errorf("papers: an installer needs a group, 1 to %d computers and 1 to %d days", MostComputers, LongestDays)
	}
	if n.Own && n.Outside { // whoever has the app has the VPN, too
		return errors.New("papers: people add their own computer only inside the company's network and its VPN")
	}
	return nil
}

// Installer is one line of GET /v1/app/installers and /api/v1/remote/installers, the newest first. App and panel make
// word, name and lines of it with the functions above: the app with the main key that it knows, the panel with what its
// server says.
type Installer struct {
	ID        text.ID `json:"id"` // JoinID
	Code      string  `json:"code"`
	Group     text.ID `json:"group"`
	GroupName string  `json:"group_name"`
	By        string  `json:"by"`
	Made      int64   `json:"made"`
	Until     int64   `json:"until"`
	Computers int     `json:"computers"`
	Used      int     `json:"used"` // so many have come with it, also those that nobody has let in
	Stopped   bool    `json:"stopped,omitempty"`
	// Own: whoever is signed in to the Access app may add the computer on which it runs. So the company allows it, and
	// Windows or macOS still asks for an administrator.
	Own     bool `json:"own,omitempty"`
	Outside bool `json:"outside,omitempty"` // as in NewInstaller
	// Files is only for the panel, ready to copy.
	Files *InstallerFiles `json:"files,omitempty"`
}

// Own is GET /api/v1/remote/own, for everybody who is signed in to the app: what this app needs to add its own computer. 404
// not-found if the company doesn't allow it.
type Own struct {
	Code   string  `json:"code"`
	Group  text.ID `json:"group"`
	Server Server  `json:"server"` // an app that doesn't know the main key yet shows its code first, as at every new address
	// Permit and Local are those of Status, which not everybody hears who may add a computer.
	Permit *text.Signed `json:"permit,omitempty"`
	Local  []string     `json:"local,omitempty"`
}

type InstallerFiles struct {
	Name      string `json:"name"` // MSIName. Download: GET /api/v1/remote/installers/{id}/windows
	Line      string `json:"line"` // MSILine
	Arguments string `json:"arguments"`
	Unix      string `json:"unix"` // UnixLine
	// LocalOnly: without a permit no program goes to the domain of the server, so these carry only its local addresses. They work in its own
	// networks and its VPN.
	LocalOnly bool `json:"local_only,omitempty"`
}

// Takes says whether an installer takes one more computer at this time, and otherwise the result for its question
// (text.AnswerJoin). A computer that has lost its keys may come back after the end, but never with one that was stopped.
func (i Installer) Takes(q text.QuestionJoin, now int64) string {
	switch {
	case i.ID != q.Installer || q.CodeProof != CodeProof(CodeKey(i.Code), q.Keys) || i.Stopped || q.Group == nil || *q.Group != i.Group:
		return ResultUnknownCode
	case now >= i.Until && !q.LostKeys:
		return ResultCodeEnded
	case i.Used >= i.Computers && !q.LostKeys:
		return ResultCodeFull
	}
	return ResultWaiting
}

const (
	ResultWaiting     = "waiting"
	ResultUnknownCode = "unknown-code" // never made, stopped, or for another group
	ResultCodeEnded   = "code-ended"
	ResultCodeFull    = "code-full"
)

// SameServer is for an installer that somebody starts on a computer which has an agent already: with the same main key
// the agent keeps its keys and only takes the address from it, because the server has moved. Otherwise nothing happens.
func SameServer(lineCode string, mainKey text.Pair) error {
	p, err := readLineCode(lineCode)
	if err != nil {
		return err
	}
	sum, err := text.Sum(text.KeyMain{Keys: mainKey})
	if err == nil && !strings.EqualFold(p.key, text.ListCode(sum)) {
		err = errors.New("papers: this computer belongs to another server. First take the agent away from it")
	}
	return err
}
