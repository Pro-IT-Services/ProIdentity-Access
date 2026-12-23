package dashboard

import (
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"
)

// The apps show a launcher's target before opening it, so the target must
// read exactly as it acts: no control, format (bidi, zero-width) or line/
// paragraph separator characters.
func hasHiddenChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return true
		}
	}
	return false
}

// mailto links may fill in only these fields; others, such as attach=, are
// honoured by some mail programs and could attach local files.
var mailtoFields = map[string]bool{"subject": true, "body": true, "cc": true, "bcc": true}

func checkMailto(u *url.URL) error {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("the mailto link isn't valid")
	}
	for k := range q {
		if !mailtoFields[strings.ToLower(k)] {
			return fmt.Errorf("a mailto link can fill in only subject, body, cc and bcc")
		}
	}
	return nil
}

// Characters that could end the address and add options of their own when the
// system hands it to the registered program as "%1" on a command line.
var linkEncoder = strings.NewReplacer(`"`, "%22", " ", "%20", "<", "%3C", ">", "%3E", "`", "%60")

// EncodeLink encodes such characters in a link: a web address, mailto, tel or
// the link of an app. Paths and shares are no links and stay as they are.
func EncodeLink(target string) string {
	m := schemeRE.FindStringSubmatch(target)
	if m == nil || len(m[1]) == 1 { // one letter is a drive
		return target
	}
	if strings.EqualFold(m[1], "tel") {
		target = strings.ReplaceAll(target, " ", "") // only there to be read
	}
	return linkEncoder.Replace(target)
}

// Files a launcher won't open: scripts, shortcuts and other files that run
// code through a handler rather than being a program or document.
var blockedExtensions = map[string]bool{
	".hta": true, ".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true,
	".wsh": true, ".wsc": true, ".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".scr": true, ".pif": true, ".com": true, ".lnk": true, ".url": true, ".scf": true,
	".msi": true, ".msp": true, ".cpl": true, ".reg": true, ".inf": true, ".msc": true,
	".library-ms": true, ".searchconnector-ms": true, ".settingcontent-ms": true,
	".appref-ms": true, ".application": true, ".jar": true, ".chm": true, ".xll": true,
	".iqy": true, ".slk": true, ".diagcab": true, ".appx": true, ".msix": true,
	".appinstaller": true, ".command": true, ".tool": true, ".workflow": true,
	// macOS: scripts, files that only point somewhere else, and add-ons and
	// settings that are installed when they're opened.
	".terminal": true, ".scpt": true, ".scptd": true, ".applescript": true, ".action": true,
	".fileloc": true, ".inetloc": true, ".webloc": true, ".afploc": true, ".ftploc": true,
	".prefpane": true, ".saver": true, ".osax": true, ".mobileconfig": true, ".jnlp": true,
}

// Programs, which a launcher may open from the computer's own disk but not from
// a network share: whoever can write there could swap them.
var programExtensions = map[string]bool{
	".exe": true, ".msu": true, ".msixbundle": true, ".appxbundle": true, ".gadget": true,
	".py": true, ".pyw": true, ".ws": true, ".app": true, ".pkg": true, ".mpkg": true, ".dmg": true,
}

// CheckNewLaunchTarget has the rules only for targets that are new. Launchers
// that already have such a target keep working. A drive letter can also be a
// share, and a name without an extension can be a folder: neither can be told
// from here.
func CheckNewLaunchTarget(target string) error {
	windowsPath := strings.HasPrefix(target, `\\`) || (len(target) > 1 && target[1] == ':')
	if windowsPath && strings.ContainsAny(target, `"<>|?*`) {
		return fmt.Errorf("a path can't contain any of \" < > | ? *")
	}
	onShare := strings.HasPrefix(target, `\\`)
	if m := schemeRE.FindStringSubmatch(target); m != nil {
		switch strings.ToLower(m[1]) {
		case "smb", "afp":
			// Only the plain form: macOS could read others as something else than
			// what is checked here. The apps refuse them too.
			onShare = true
			_, rest, ok := strings.Cut(target, "://")
			host, file, _ := strings.Cut(rest, "/") // the host can end in .com
			file, err := url.PathUnescape(strings.TrimSuffix(file, "/"))
			if !ok || host == "" || strings.HasSuffix(host, "@") || strings.ContainsAny(rest, `?#\`) ||
				err != nil || hasHiddenChars(file) || file != "" && !pathSegmentsOK("/"+file) {
				return fmt.Errorf("the address of the share isn't valid; enter it like smb://server/share/folder")
			}
			target = file
		}
	}
	if ext := pathExt(target); onShare && (programExtensions[ext] || blockedExtensions[ext]) {
		return fmt.Errorf("a launcher can't open a program (%s) from a network share; install it on the computers and enter its path there", ext)
	}
	return nil
}

// pathExt is the extension Windows and macOS act on: trailing dots and
// spaces are ignored by Windows.
func pathExt(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimRight(path.Base(p), ". ")
	return strings.ToLower(path.Ext(p))
}

// checkPath is shared by every path form a launcher accepts.
func checkPath(p string) error {
	if !pathSegmentsOK(p) {
		return fmt.Errorf("enter the path without '.', '..', empty parts, a trailing slash or ':' after the drive")
	}
	if blockedExtensions[pathExt(p)] {
		return fmt.Errorf("a launcher can't open %s files", pathExt(p))
	}
	return nil
}

func isSlash(b byte) bool { return b == '/' || b == '\\' }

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
