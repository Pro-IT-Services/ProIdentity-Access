// Package dashboard holds the desktop side of admin-built dashboards: the
// rules for what a tile may open, opening it with the OS, and the per-account
// cache of the last reply (with the launch confirmations).
package dashboard

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
	"unicode"
)

// Kinds of item that open something.
const (
	KindLink   = "link"
	KindLaunch = "launch"
)

var (
	ErrEmpty         = errors.New("nothing to open")
	ErrControlChars  = errors.New("the address contains control or invisible characters")
	ErrMailtoField   = errors.New("a mailto link can fill in only subject, body, cc and bcc")
	ErrBlockedFile   = errors.New("this kind of file can't be opened from a dashboard")
	ErrOtherOS       = errors.New("this tile opens a path on another kind of computer")
	ErrLinkScheme    = errors.New("a link opens only http, https, mailto or tel addresses")
	ErrLinkHost      = errors.New("the web address has no host")
	ErrPhoneNumber   = errors.New("a phone link can't contain letters")
	ErrLaunchTarget  = errors.New("not a network share, a full path or an app link")
	ErrBlockedScheme = errors.New("this kind of app link can't be opened")
	ErrDashOption    = errors.New("a target can't start with '-'")
	ErrNotFolder     = errors.New("a target without a file extension opens only when it is a folder that can be reached")
)

var schemeRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*):`)

// App-link schemes a launcher may open: an allowlist, the same as the
// server's. Anything else (search-ms:, ms-msdt:, file:, javascript:, ...) is
// refused, since some registered handlers can run code or fetch remote files.
var allowedSchemes = map[string]bool{
	"rdp": true, "ms-rd": true, "ssh": true, "sftp": true, "vnc": true,
	"smb": true, "afp": true, "ms-teams": true, "msteams": true,
	"zoommtg": true, "zoomus": true, "webex": true, "slack": true,
	"sip": true, "sips": true, "ms-word": true, "ms-excel": true,
	"ms-powerpoint": true, "onenote": true,
}

// ValidateLink checks a link tile's address: http(s) with a host, mailto or
// tel. It returns the address as it should be opened, see encodeLink.
func ValidateLink(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrEmpty
	}
	if hasControl(s) {
		return "", ErrControlChars
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return "", ErrLinkScheme
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return "", ErrLinkHost
		}
	case "mailto":
		// Some mail programs honour attach= and similar fields, which
		// could attach local files to a message.
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return "", ErrMailtoField
		}
		for k := range q {
			if !mailtoFields[strings.ToLower(k)] {
				return "", ErrMailtoField
			}
		}
	case "tel":
		return telLink(s[len(u.Scheme)+1:])
	default:
		return "", ErrLinkScheme
	}
	return encodeLink(u.String()), nil
}

// encodeLink encodes the characters that would let a link pass extra options
// to the program that opens it: the system puts the link into that program's
// command line, where a quote or space can end it. Programs that read their
// command line in an old code page get some other characters as a plain quote
// too, so of those outside ASCII only letters stay as they are.
func encodeLink(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\"<>` ", r) || r > unicode.MaxASCII && (!unicode.IsLetter(r) || unicode.Is(unicode.Lm, r)) {
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, "%%%02X", c)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Parameters of a phone link, such as ";ext=12". A ";" before a digit is a pause.
var telParams = regexp.MustCompile(`;\s*[A-Za-z]`)

// telLink keeps only what can be part of a phone number, and its extension. A
// number with letters is refused: without them another number would be dialled.
func telLink(number string) (string, error) {
	if n, err := url.PathUnescape(number); err == nil {
		number = n // or the digits of a %20 would be dialled
	}
	ext := ""
	if at := telParams.FindStringIndex(number); at != nil {
		for _, p := range strings.Split(number[at[0]:], ";") {
			name, value, _ := strings.Cut(p, "=")
			if value = keepOnly("0123456789", value); value != "" && strings.EqualFold(strings.TrimSpace(name), "ext") {
				ext = ";ext=" + value
			}
		}
		number = number[:at[0]]
	}
	if strings.ContainsFunc(number, unicode.IsLetter) {
		return "", ErrPhoneNumber
	}
	number = keepOnly("0123456789+*#-().,;", number)
	if !strings.ContainsAny(number, "0123456789") {
		return "", ErrEmpty
	}
	return "tel:" + number + ext, nil
}

func keepOnly(allowed, s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(allowed, r) {
			return r
		}
		return -1
	}, s)
}

// ValidateLaunch checks a launch tile's target with the server's rules: a
// network share (\\host\share), an absolute path (C:\... or /...), or an app
// link whose scheme is on the allowlist. Targets starting with '-' are refused
// so they can never be read as an option.
func ValidateLaunch(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", ErrEmpty
	}
	if hasControl(target) {
		return "", ErrControlChars
	}
	if strings.HasPrefix(target, "-") {
		return "", ErrDashOption
	}
	// Any two leading slashes are a UNC path to Windows (\\, //, \/, /\), so
	// only the plain form is accepted, and device paths (\\?\, \\.\) are not.
	if len(target) >= 2 && isSlash(target[0]) && isSlash(target[1]) {
		rest := target[2:]
		if target[:2] != `\\` || len(rest) < 2 || rest[0] == '?' || rest[0] == '.' || isSlash(rest[0]) {
			return "", ErrLaunchTarget
		}
		return checkFile(target)
	}
	if target[0] == '/' {
		if runtime.GOOS == "windows" {
			return "", ErrOtherOS
		}
		return checkFile(target) // macOS/Linux path
	}
	if len(target) >= 3 && isLetter(target[0]) && target[1] == ':' && isSlash(target[2]) {
		if runtime.GOOS != "windows" {
			return "", ErrOtherOS
		}
		if strings.Contains(target[2:], ":") { // alternate data stream
			return "", ErrLaunchTarget
		}
		return checkFile(target)
	}
	m := schemeRE.FindStringSubmatch(target)
	if m == nil {
		return "", ErrLaunchTarget
	}
	if !allowedSchemes[strings.ToLower(m[1])] {
		return "", ErrBlockedScheme
	}
	if scheme := strings.ToLower(m[1]); scheme == "smb" || scheme == "afp" {
		return checkShareLink(target)
	}
	return encodeLink(target), nil
}

// ShareHost returns the computer a launch target is on when it is a network
// share (\\host\share, smb: or afp:), else "".
func ShareHost(target string) string {
	if rest, ok := strings.CutPrefix(target, `\\`); ok {
		host, _, _ := strings.Cut(strings.ReplaceAll(rest, "/", `\`), `\`)
		return host
	}
	scheme, rest, ok := strings.Cut(target, "://")
	if !ok || !strings.EqualFold(scheme, "smb") && !strings.EqualFold(scheme, "afp") {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest[strings.LastIndex(rest, "@")+1:] // without a user name
}

var stat = os.Stat // replaced in tests

// ResolveLaunch returns a validated launch target as it should be opened. For
// a path without an extension the system may add one itself and run tool.cmd
// or tool.lnk for "tool", past the list of blocked files, so such a path opens
// only when it is a folder or a whole share. It looks at the target, so call
// it only after the person confirmed: that can contact another computer.
//
// Looking never asks for a sign-in, but opening does. So a target Windows can't
// look at, such as one on a share the person isn't signed in to yet, is opened
// too: with a backslash at its end the system adds no extension.
//
// macOS opens a share only by its smb: address, see smbAddress.
func ResolveLaunch(target string) (string, error) {
	if runtime.GOOS == "darwin" && strings.HasPrefix(target, `\\`) {
		return smbAddress(target)
	}
	isPath := isSlash(target[0]) || len(target) >= 3 && target[1] == ':' && isSlash(target[2])
	if !isPath || fileExt(target) != "" {
		return target, nil
	}
	if ShareHost(target) != "" && strings.Count(target[2:], `\`)+strings.Count(target[2:], "/") < 2 {
		return target, nil // \\host or \\host\share
	}
	info, err := stat(target)
	if err == nil && !info.IsDir() || err != nil && (runtime.GOOS != "windows" || errors.Is(err, fs.ErrNotExist)) {
		return "", ErrNotFolder
	}
	if runtime.GOOS == "windows" {
		target += `\` // the folder, also when there is a tool.cmd next to it
	}
	return target, nil
}

// smbAddress turns a validated share path (\\host\share\sub folder) into the smb:
// address of the same place. Everything but letters, digits and "-._~" is encoded,
// so a name can't add a sign-in, an option or another part to the address. A host
// with other characters is refused: "user@host" would become a sign-in.
//
// A path without an extension opens only when it is a folder (see ResolveLaunch),
// but looking at a share here means mounting it first. The slash at the end does it
// instead: with it, a program of that name isn't found.
func smbAddress(target string) (string, error) {
	// Whoever can write to the share could swap a program.
	if programExtensions[fileExt(target)] {
		return "", ErrBlockedFile
	}
	parts := strings.Split(strings.ReplaceAll(target[2:], `\`, "/"), "/")
	badInHost := func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-._", r)
	}
	if strings.HasPrefix(parts[0], "-") || strings.ContainsFunc(parts[0], badInHost) {
		return "", ErrLaunchTarget
	}
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(url.QueryEscape(p), "+", "%20")
	}
	address := "smb://" + strings.Join(parts, "/")
	if len(parts) > 2 && fileExt(target) == "" {
		address += "/"
	}
	return address, nil
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func isSlash(b byte) bool { return b == '/' || b == '\\' }

// hasControl reports characters that would make a target read differently
// from how it acts in the confirmation dialog: control characters (C0 and
// C1), format characters (bidi overrides, zero-width) and line separators.
func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return true
		}
	}
	return false
}

var mailtoFields = map[string]bool{"subject": true, "body": true, "cc": true, "bcc": true}

// Files a launcher won't open, the same list as the server's: scripts,
// shortcuts and other files that run code through a handler.
var blockedExtensions = map[string]bool{
	".hta": true, ".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true,
	".wsh": true, ".wsc": true, ".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".scr": true, ".pif": true, ".com": true, ".lnk": true, ".url": true, ".scf": true,
	".msi": true, ".msp": true, ".cpl": true, ".reg": true, ".inf": true, ".msc": true,
	".library-ms": true, ".searchconnector-ms": true, ".settingcontent-ms": true,
	".appref-ms": true, ".application": true, ".jar": true, ".chm": true, ".xll": true,
	".iqy": true, ".slk": true, ".diagcab": true, ".appx": true, ".msix": true,
	".appinstaller": true, ".command": true, ".tool": true, ".workflow": true,
	".terminal": true, ".scpt": true, ".scptd": true, ".applescript": true, ".action": true,
	".fileloc": true, ".inetloc": true, ".webloc": true, ".afploc": true, ".ftploc": true,
	".prefpane": true, ".saver": true, ".osax": true, ".mobileconfig": true, ".jnlp": true,
}

// Programs, the same list as the server's.
var programExtensions = map[string]bool{
	".exe": true, ".msu": true, ".msixbundle": true, ".appxbundle": true, ".gadget": true,
	".py": true, ".pyw": true, ".ws": true, ".app": true, ".pkg": true, ".mpkg": true, ".dmg": true,
}

// checkShareLink checks an smb: or afp: address. Only the plain form that smbAddress
// makes too is accepted: with a single slash, an encoded "." or "/" or an address
// that can't be decoded, macOS could open something else than what was checked here.
func checkShareLink(link string) (string, error) {
	_, rest, ok := strings.Cut(link, "://")
	host, file, _ := strings.Cut(rest, "/")
	if !ok || host == "" || strings.HasSuffix(host, "@") || strings.ContainsAny(rest, `?#\`) {
		return "", ErrLaunchTarget
	}
	file, err := url.PathUnescape(strings.TrimSuffix(file, "/"))
	if err != nil || hasControl(file) || file != "" && !pathSegmentsOK("/"+file) {
		return "", ErrLaunchTarget
	}
	if ext := fileExt(file); blockedExtensions[ext] || programExtensions[ext] {
		return "", ErrBlockedFile
	}
	return encodeLink(link), nil
}

// fileExt is the extension of a path, in lower case. Windows ignores trailing
// dots and spaces, so they don't hide it, and takes nothing with a space in it
// for an extension.
func fileExt(p string) string {
	ext := path.Ext(strings.TrimRight(path.Base(strings.ReplaceAll(p, `\`, "/")), ". "))
	if strings.Contains(ext, " ") {
		return ""
	}
	return strings.ToLower(ext)
}

// checkFile refuses blocked file types.
func checkFile(p string) (string, error) {
	if !pathSegmentsOK(p) {
		return "", ErrLaunchTarget
	}
	if blockedExtensions[fileExt(p)] {
		return "", ErrBlockedFile
	}
	return p, nil
}

// BrowserSafe reports whether Wails' BrowserOpenURL will accept the address:
// it silently drops addresses with characters it treats as shell
// metacharacters (parentheses, '~', '!', ...). Those are opened with the OS
// handler instead, which takes the address as one argument, without a shell.
func BrowserSafe(u string) bool {
	for _, r := range u {
		if r < 0x20 || r >= 0x7f { // it also drops some non-ASCII spaces
			return false
		}
	}
	return !strings.ContainsAny(u, ";|`$\\<>*{}[]()~! ")
}

// pathSegmentsOK refuses what Windows would resolve to another name: "." and
// ".." segments, empty segments, a trailing separator, segments that are only
// dots and spaces, and ':' after the drive (alternate data streams), on every
// path form (share, drive or / path).
func pathSegmentsOK(p string) bool {
	rest := strings.TrimLeft(strings.ReplaceAll(p, `\`, "/"), "/")
	if len(rest) >= 2 && rest[1] == ':' {
		rest = rest[2:]
		if !strings.HasPrefix(rest, "/") {
			return false
		}
		rest = rest[1:]
	}
	if strings.Contains(rest, ":") {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if strings.TrimRight(seg, ". ") == "" {
			return false
		}
	}
	return true
}
