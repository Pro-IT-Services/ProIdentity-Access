package dashboard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestValidateLaunch(t *testing.T) {
	ok := []string{
		`\\files\public`,
		`\\fs01.corp.local\share\folder`,
		`rdp://host.example.com`,
		`RDP://host`,
		`ms-rd:subscribe?url=https://rdweb.example.com`,
		`ssh://admin@10.0.0.5`,
		`smb://files/public`,
		`ms-teams:/l/chat/0/0`,
		`msteams:/l/meetup-join/x`,
		`zoommtg://zoom.us/join?confno=1`,
		`sip:alice@example.com`,
		`ms-word:ofe|u|https://x/y.docx`,
		`onenote:https://x/y`,
	}
	windowsPaths := []string{`C:\Program Files\App\app.exe`, `d:/tools/viewer.exe`}
	if runtime.GOOS == "windows" {
		ok = append(ok, windowsPaths...)
	} else {
		for _, s := range windowsPaths {
			if _, err := ValidateLaunch(s); !errors.Is(err, ErrOtherOS) {
				t.Errorf("ValidateLaunch(%q): %v; want ErrOtherOS", s, err)
			}
		}
	}
	for _, s := range ok {
		if got, err := ValidateLaunch(s); err != nil || got != s {
			t.Errorf("ValidateLaunch(%q) = %q, %v; want accepted", s, got, err)
		}
	}
	bad := []string{
		"",
		"   ",
		`javascript:alert(1)`,
		`JavaScript:alert(1)`,
		`vbscript:msgbox`,
		`data:text/html,x`,
		`file:///C:/Windows/System32/calc.exe`,
		`search-ms:query=x&crumb=location:\\evil\share`,
		`ms-msdt:/id PCWDiagnostic`,
		`ms-settings:`,
		`http://example.com`,
		`https://example.com`,
		`mailto:a@b.c`,
		`about:blank`,
		`\\?\C:\Windows`,
		`\\.\PhysicalDrive0`,
		`\\a`,
		`-n /Applications/X.app`,
		`--args`,
		`relative\path.exe`,
		`app.exe`,
		"rdp://host\nX",
		"C:\\x\x00.exe",
		"\\\\files\\pub\tlic",
		`//files/public`,
		`\/files\public`,
		`/\files\public`,
		`//?/C:/x.exe`,
		`/\?\C:\x.exe`,
		`\\\files`,
		`\\files\x\run.hta`,
		`C:\x\run.bat`,
		`C:\x\run.BAT. `,
		`C:\x\a.lnk`,
		`C:\x\doc.txt:evil.exe`,
		"C:\\x\\\u202Eexe.txt",
		"\\\\files\u200B\\x",
		"C:\\x\u0085.exe",
		`C:\x\run.bat\.`,
		`C:\x\run.bat\..\run.bat`,
		`C:\x\run.bat\`,
		`C:\x\run.bat\ .`,
		`C:\x\\run.bat`,
		`\\files\x\run.bat\.`,
		`\\files\x\doc.txt:evil.bat`,
		`\\files\x\doc.txt::$DATA`,
		`C:x.exe`,
	}
	for _, s := range bad {
		if got, err := ValidateLaunch(s); err == nil {
			t.Errorf("ValidateLaunch(%q) = %q; want refused", s, got)
		}
	}
}

func TestValidateLink(t *testing.T) {
	ok := map[string]string{
		"https://intranet.example.com":    "https://intranet.example.com",
		" http://wiki.example.com/a?b=c ": "http://wiki.example.com/a?b=c",
		"mailto:help@example.com":         "mailto:help@example.com",
		"tel:+421900000000":               "tel:+421900000000",
		"HTTPS://Example.com/path":        "https://Example.com/path",
		"https://example.com/a b":         "https://example.com/a%20b",
	}
	for in, want := range ok {
		if got, err := ValidateLink(in); err != nil || got != want {
			t.Errorf("ValidateLink(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd",
		"rdp://host", "https://", "http:///path", "intranet.example.com",
		"https://example.com/\nx", "vbscript:x", "ms-msdt:/id x",
	}
	for _, s := range bad {
		if got, err := ValidateLink(s); err == nil {
			t.Errorf("ValidateLink(%q) = %q; want refused", s, got)
		}
	}
}

func TestBrowserSafe(t *testing.T) {
	if !BrowserSafe("https://example.com/a?b=c&d=e#f") {
		t.Error("plain URL should be browser-safe")
	}
	for _, s := range []string{"https://example.com/~user", "https://example.com/(x)", "https://exámple.com"} {
		if BrowserSafe(s) {
			t.Errorf("BrowserSafe(%q) = true; Wails would drop it", s)
		}
	}
}

func TestPathsForOtherComputers(t *testing.T) {
	mac, win := `/Applications/Calculator.app`, `C:\Program Files\App\app.exe`
	_, errMac := ValidateLaunch(mac)
	_, errWin := ValidateLaunch(win)
	if (errMac == nil) == (errWin == nil) {
		t.Errorf("exactly one of a Mac and a Windows path should open here: %v, %v", errMac, errWin)
	}
}

func TestMailtoFields(t *testing.T) {
	for _, u := range []string{"mailto:it@example.com?subject=Hi&body=x", "mailto:a@b.c?CC=d@e.f"} {
		if _, err := ValidateLink(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{"mailto:a@b.c?attach=C:/x", "mailto:a@b.c?attachment=/etc/passwd", "https://a.example/\u202Efdp.exe"} {
		if _, err := ValidateLink(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// The system puts a link into the command line of the program that opens it: a
// quote or space must not be able to end it there.
func TestLinksCantPassOptions(t *testing.T) {
	for in, want := range map[string]string{
		`mailto:a@b.c?subject=x" /a "C:\temp\f.txt`: `mailto:a@b.c?subject=x%22%20/a%20%22C:\temp\f.txt`,
		`mailto:help@example.com?subject=Hello you`: `mailto:help@example.com?subject=Hello%20you`,
		`mailto:a@b.c?subject=%22quoted%22`:         `mailto:a@b.c?subject=%22quoted%22`,
		`https://h.example/p?a=x" --y "z`:           `https://h.example/p?a=x%22%20--y%20%22z`,
		"https://h.example/p?a=<b>`c`":              `https://h.example/p?a=%3Cb%3E%60c%60`,
		`https://h.example/p?q=žltý kôň`:            `https://h.example/p?q=žltý%20kôň`,
		`https://h.example/p#a" b`:                  `https://h.example/p#a%22%20b`,
		// Read as a plain quote by programs that use an old code page.
		"mailto:a@b.c?subject=x\uFF02\u00A0/a \u02BA": `mailto:a@b.c?subject=x%EF%BC%82%C2%A0/a%20%CA%BA`,
	} {
		got, err := ValidateLink(in)
		if err != nil || got != want {
			t.Errorf("ValidateLink(%q) = %q, %v; want %q", in, got, err, want)
		}
		if !strings.HasPrefix(in, "https") {
			continue
		}
		if again, err := ValidateLink(got); err != nil || again != got {
			t.Errorf("encoded twice: %q", again)
		}
	}
	// Launchers with app links go the same way (ssh, rdp, ...).
	if got, err := ValidateLaunch(`ssh://host" -opt "x y`); err != nil || got != `ssh://host%22%20-opt%20%22x%20y` {
		t.Errorf("app link = %q, %v", got, err)
	}
}

func TestTelLinks(t *testing.T) {
	for in, want := range map[string]string{
		`tel:+421 2" /1 "2`:          "tel:+421212",
		"tel:+421 900 000 000":       "tel:+421900000000",
		"tel:+421%20900%20000%20000": "tel:+421900000000",
		"TEL:(02) 123-456,,12":       "tel:(02)123-456,,12",
		"tel:*21#":                   "tel:*21#",
		// Parameters: the extension stays, the digits of others aren't dialled.
		"tel:+421212345678;ext=12":                "tel:+421212345678;ext=12",
		"tel:112;phone-context=+421":              "tel:112",
		"tel:123;isub=99;EXT=1-2;phone-context=x": "tel:123;ext=12",
		`tel:123;ext=" /x "`:                      "tel:123",
		"tel:123;456":                             "tel:123;456",
	} {
		if got, err := ValidateLink(in); err != nil || got != want {
			t.Errorf("ValidateLink(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"tel:", "tel:abc", `tel:" /x`, "tel:0800-FLOWERS", `tel:+421 2" /x "y`, "tel:;ext=12"} {
		if got, err := ValidateLink(in); err == nil {
			t.Errorf("ValidateLink(%q) = %q; want refused", in, got)
		}
	}
}

func TestShareHost(t *testing.T) {
	for in, want := range map[string]string{
		`\\files\public`:                   "files",
		`\\fs01.corp.example\share\a.xlsx`: "fs01.corp.example",
		`\\192.0.2.7\x`:                    "192.0.2.7",
		`\\files/public`:                   "files",
		`smb://files/public`:               "files",
		`SMB://files@other.example/x`:      "other.example",
		`afp://other.example`:              "other.example",
		`smb://other.example/%zz`:          "other.example",
		`C:\Tools\app.exe`:                 "",
		`/Applications/X.app`:              "",
		`rdp://host`:                       "",
	} {
		if got := ShareHost(in); got != want {
			t.Errorf("ShareHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// "tool" may start tool.cmd or tool.lnk, which a launcher must not open.
func TestLaunchWithoutExtension(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"tool.cmd", "both.cmd", "plain", "read me.now or never", "doc.pdf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"both", "folder", "my folder.of things"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"tool", "tool.", "plain", "missing", "read me.now or never"} {
		if got, err := ResolveLaunch(filepath.Join(dir, name)); err == nil {
			t.Errorf("%q would open %q", name, got)
		}
	}
	sep := ""
	if runtime.GOOS == "windows" {
		sep = `\` // the folder, not both.cmd
	}
	for _, name := range []string{"both", "folder", "my folder.of things"} {
		p := filepath.Join(dir, name)
		if got, err := ResolveLaunch(p); err != nil || got != p+sep {
			t.Errorf("folder %q = %q, %v", name, got, err)
		}
	}
	// Files with an extension, whole shares and app links aren't looked at.
	for _, p := range []string{filepath.Join(dir, "doc.pdf"), filepath.Join(dir, "gone.pdf"), `\\files.invalid\public`, `\\files.invalid`, `rdp://host.example.com`} {
		want := p
		if runtime.GOOS == "darwin" && ShareHost(p) != "" {
			want, _ = smbAddress(p)
		}
		if got, err := ResolveLaunch(p); err != nil || got != want {
			t.Errorf("ResolveLaunch(%q) = %q, %v", p, got, err)
		}
	}
}

// macOS opens a share by its smb: address.
func TestSharesOnAMac(t *testing.T) {
	for in, want := range map[string]string{
		`\\files`:                             "smb://files",
		`\\files\public`:                      "smb://files/public",
		`\\fs01.corp.example\Shared Files$`:   "smb://fs01.corp.example/Shared%20Files%24",
		`\\192.0.2.7\x\sub folder\2026`:       "smb://192.0.2.7/x/sub%20folder/2026/",
		`\\files/public/žltý`:                 "smb://files/public/%C5%BElt%C3%BD/",
		`\\files\public\Plan 1+1 & 100%.xlsx`: "smb://files/public/Plan%201%2B1%20%26%20100%25.xlsx",
		`\\büro-nas\daten`:                    "smb://b%C3%BCro-nas/daten",
		// Nothing in a name can become a sign-in, an option or another part.
		`\\files\a@evil.example`:            "smb://files/a%40evil.example",
		`\\files\x?option=1#y;z\%2e%2e\a=b`: "smb://files/x%3Foption%3D1%23y%3Bz/%252e%252e/a%3Db/",
		`\\files\public\tool`:               "smb://files/public/tool/", // only a folder
	} {
		valid, err := ValidateLaunch(in)
		if err != nil {
			t.Errorf("ValidateLaunch(%q): %v", in, err)
			continue
		}
		if got, err := smbAddress(valid); err != nil || got != want {
			t.Errorf("smbAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
		if runtime.GOOS == "darwin" {
			if got, err := ResolveLaunch(valid); err != nil || got != want {
				t.Errorf("ResolveLaunch(%q) = %q, %v; want %q", in, got, err, want)
			}
		}
	}
	for _, in := range []string{
		`\\user@evil.example\x`, `\\user:secret@evil.example\x`, `\\DOMAIN;user@evil.example\x`,
		`\\evil.example%2Fx\y`, `\\files?x\y`, `\\files#x\y`, `\\-oOption\x`, `\\files evil\x`,
		`\\files\public\run.command`, `\\files\public\run.workflow`, `\\files\public\run.command. `,
		`\\files\public\..\other`, `\\files\public\`,
	} {
		valid, err := ValidateLaunch(in)
		if err == nil {
			valid, err = smbAddress(valid)
		}
		if err == nil {
			t.Errorf("%q opens %q", in, valid)
		}
	}
}

// Looking at a share the person isn't signed in to fails; opening it asks for
// the sign-in, so it must still be tried, but only as a folder.
func TestLaunchFolderThatNeedsSignIn(t *testing.T) {
	t.Cleanup(func() { stat = os.Stat })
	fails := func(err error) {
		stat = func(name string) (fs.FileInfo, error) { return nil, &fs.PathError{Op: "stat", Path: name, Err: err} }
	}
	const target = `\\files.example.test\projects\2026`
	for _, code := range []syscall.Errno{5, 1326} { // access denied, wrong or no password
		fails(code)
		got, err := ResolveLaunch(target)
		if runtime.GOOS == "darwin" { // it doesn't look, macOS asks for the sign-in
			if err != nil || got != "smb://files.example.test/projects/2026/" {
				t.Errorf("opens %q, %v", got, err)
			}
			continue
		}
		if runtime.GOOS != "windows" {
			if err == nil {
				t.Errorf("opened %q without knowing that it is a folder", got)
			}
			continue
		}
		if err != nil || got != target+`\` {
			t.Errorf("error %d: %q, %v; want the folder opened", code, got, err)
		}
	}
	fails(fs.ErrNotExist)
	if got, err := ResolveLaunch(target); runtime.GOOS != "darwin" && !errors.Is(err, ErrNotFolder) {
		t.Errorf("a target that doesn't exist opens %q, %v", got, err)
	}
}

// On a Mac these run something, or lead somewhere else.
func TestMacFilesThatRunSomething(t *testing.T) {
	for _, s := range []string{
		`\\files\public\Report.Terminal`, `\\files\public\a.inetloc`, `\\files\public\a.webloc`, `\\files\public\a.scpt`,
		`smb://files/public/a.terminal`, `smb://files/public/a%2EinetLoc`, `SMB://user@files/public/a.fileloc`, `afp://files/a.command/`,
		`smb://files/public/Tool.app`, `smb://files/public/Tool%2Eapp`, `afp://files/public/setup.pkg`,
	} {
		if _, err := ValidateLaunch(s); !errors.Is(err, ErrBlockedFile) {
			t.Errorf("ValidateLaunch(%q): %v; want ErrBlockedFile", s, err)
		}
	}
	// Other ways to write an address, which macOS may read differently.
	for _, s := range []string{
		`smb:/files/public/a.terminal`, `smb:files/public/a.terminal`, `smb:///public/a.terminal`, `smb://user@/public`,
		`smb://files/public/a.terminal%`, `smb://files/%zz/a.pdf`, `smb://files/public/a.terminal?x`, `smb://files/public/a.terminal#x`,
		`smb://files/public/a.terminal%2F.`, `smb://files/public/a.terminal/%2E`, `smb://files/public/x%2F..%2Fa.terminal/..`,
		`smb://files/public/a.terminal//`, `smb://files/public\a.terminal`, `smb://files/public/a%0A.pdf`,
	} {
		if got, err := ValidateLaunch(s); err == nil {
			t.Errorf("ValidateLaunch(%q) = %q; want refused", s, got)
		}
	}
	for _, s := range []string{
		`smb://files.example.com`, `smb://files.example.com/`, `smb://files.example.com/public`, `smb://files.example.com/public/sub%20folder/`,
		`smb://files/public/report.pdf`, `smb://user@files:445/public`,
	} {
		if _, err := ValidateLaunch(s); err != nil {
			t.Errorf("ValidateLaunch(%q): %v", s, err)
		}
	}
	// Programs aren't started from a share, where somebody could have swapped them.
	for _, s := range []string{`\\files\public\Tool.app`, `\\files\public\setup.PKG`, `\\files\public\image.dmg`} {
		if got, err := smbAddress(s); !errors.Is(err, ErrBlockedFile) {
			t.Errorf("smbAddress(%q) = %q, %v; want ErrBlockedFile", s, got, err)
		}
	}
}

// The server refuses to save what the app refuses to open. Its source is next to
// this repository where releases are built.
func TestFileTypesAreTheServers(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "server", "internal", "dashboard", "targets.go"))
	if err != nil {
		t.Skip("the server's source isn't here")
	}
	for name, ours := range map[string]map[string]bool{"blockedExtensions": blockedExtensions, "programExtensions": programExtensions} {
		block := regexp.MustCompile(`(?s)var ` + name + ` = map\[string\]bool\{(.*?)\n\}`).FindSubmatch(source)
		if block == nil {
			t.Fatalf("the server has no %s", name)
		}
		var theirs, mine []string
		for _, m := range regexp.MustCompile(`"(\.[^"]+)": true`).FindAllSubmatch(block[1], -1) {
			theirs = append(theirs, string(m[1]))
		}
		for ext := range ours {
			mine = append(mine, ext)
		}
		slices.Sort(theirs)
		slices.Sort(mine)
		if !slices.Equal(mine, theirs) {
			t.Errorf("%s: the app has %v, the server %v", name, mine, theirs)
		}
	}
}
