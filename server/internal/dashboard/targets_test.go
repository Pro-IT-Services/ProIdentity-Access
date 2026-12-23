package dashboard

import "testing"

func TestLaunchTargets(t *testing.T) {
	good := []string{
		`\\files\public`, `\\files\public\report.xlsx`, `C:\Program Files\App\app.exe`,
		`D:/tools/viewer.exe`, `/Applications/Calculator.app`, `rdp://host`, `ms-teams:l/chat`,
	}
	bad := []string{
		`//files/public`, `\/files\public`, `/\files\public`, `//?/C:/x.exe`, `/\?\C:\x.exe`,
		`\\?\C:\x.exe`, `\\.\pipe\x`, `\\\files`, `\\`,
		`\\files\x\run.hta`, `C:\x\run.bat`, `C:\x\run.BAT. `, `C:\x\a.lnk`, `/Users/x/run.command`,
		`C:\x\doc.txt:evil.exe`, `-flag`, "C:\\x\\\u202Eexe.txt", "\\\\files\u200B\\x",
		`search-ms:query=x`, `file:///C:/x.exe`,
		`C:\x\run.bat\.`,
		`C:\x\run.bat\..\run.bat`,
		`C:\x\run.bat\`,
		`C:\x\run.bat\ .`,
		`C:\x\\run.bat`,
		`\\files\x\run.bat\.`,
		`\\files\x\doc.txt:evil.bat`,
		`\\files\x\doc.txt::$DATA`,
		`\\files\x\doc.txt:evil.exe`,
		`C:x.exe`,
		// macOS: these run something, or lead somewhere else.
		`/Users/x/run.terminal`, `\\files\public\Report.Terminal`, `\\files\public\a.inetloc`, `/Users/x/a.fileloc`,
		`\\files\public\a.webloc`, `/Users/x/a.scpt`, `/Users/x/a.applescript`, `\\files\public\a.mobileconfig`, `/Users/x/a.prefPane`,
	}
	for _, s := range good {
		if err := validateLaunch(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range bad {
		if validateLaunch(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestNewLaunchTargets(t *testing.T) {
	good := []string{
		`\\files\public`, `\\files\public\folder`, `\\files\public\report.xlsx`, `\\files\public\v1.2 notes.pdf`,
		`C:\Program Files\App\app.exe`, `/Applications/Calculator.app`, `rdp://host`, `smb://files/public`,
		`smb://files.example.com`, `smb://files.example.com/public`, `\\files.example.com\public`,
		`smb://files/public/report.pdf`, `ms-word:ofe|u|https://files.example.test/a.docx`,
	}
	bad := []string{
		`\\files\public\tool.exe`, `\\files\public\TOOL.EXE`, `\\files\public\tool.exe.`, `\\files\public\tool.exe . `,
		`\\files\public\tool.com`, `\\files\public\setup.msi`, `\\files\public\saver.scr`, `\\files\public\a.msixbundle`,
		`\\files\public\tool.exe" /x "y`, `C:\App\app.exe" /x "y`, `\\files\public\tool.exe|x`,
		`smb://files/public/Tool.app`, `smb://files/public/Tool%2Eapp`, `smb://files/public/Tool.app?x`, `AFP://files/a.pkg#x`,
		`smb://files/%zz`, `smb://files/public/a.terminal`, `smb://files/public/a%2EinetLoc`, `smb://files/public/Tool.mpkg`,
		`smb:/files/public/a.terminal`, `smb:files/public/a.terminal`, `smb:///public/a.terminal`, `smb://user@/public`,
		`smb://files/public/a.terminal%`, `smb://files/public/a.terminal%2F.`, `smb://files/public/a.terminal/%2E`,
		`smb://files/public/a.terminal//`, `smb://files/public\a.terminal`, `smb://files/public/a%0A.pdf`, `smb://files/public/a.pdf?x`,
	}
	for _, s := range good {
		if err := validateLaunch(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
		if err := CheckNewLaunchTarget(s); err != nil {
			t.Errorf("%q refused as new: %v", s, err)
		}
	}
	for _, s := range bad {
		if CheckNewLaunchTarget(s) == nil {
			t.Errorf("%q accepted as new", s)
		}
	}
	// One that is already on a dashboard keeps working.
	if err := validateLaunch(`\\files\public\tool.exe`); err != nil {
		t.Errorf("existing target refused: %v", err)
	}
}

// D6: quotes and spaces would add options for the program that opens the link.
func TestLinksAreEncoded(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		{KindLink, `mailto:a@b.example?subject=x" /a "C:/f`, `mailto:a@b.example?subject=x%22%20/a%20%22C:/f`},
		{KindLink, "mailto:a@b.example?subject=Hello world", "mailto:a@b.example?subject=Hello%20world"},
		{KindLink, `tel:+421 2 123" /x "y`, "tel:+4212123%22/x%22y"},
		{KindLink, "https://h.example/p?a=x\" --y \"z<`>", "https://h.example/p?a=x%22%20--y%20%22z%3C%60%3E"},
		{KindLink, "https://h.example/p?a=x%20y&b=(1)#z", "https://h.example/p?a=x%20y&b=(1)#z"},
		{KindLaunch, `ssh://host" -o "x`, "ssh://host%22%20-o%20%22x"},
		{KindLaunch, `\\files\my docs`, `\\files\my docs`},
		{KindLaunch, `C:\Program Files\App\app.exe`, `C:\Program Files\App\app.exe`},
		{KindLaunch, "/Applications/My App.app", "/Applications/My App.app"},
	} {
		it := Item{OwnerType: OwnerDashboard, Kind: c.kind, Title: "x", URL: c.in}
		if err := Validate(&it); err != nil || it.URL != c.want {
			t.Errorf("%q = %q %v, want %q", c.in, it.URL, err, c.want)
		}
		if again := EncodeLink(it.URL); again != it.URL {
			t.Errorf("%q changes when encoded again: %q", it.URL, again)
		}
	}
}

func TestLinkRules(t *testing.T) {
	ok := func(u string) error {
		it := Item{OwnerType: OwnerDashboard, Kind: KindLink, Title: "x", URL: u}
		return Validate(&it)
	}
	for _, u := range []string{"https://a.example", "mailto:it@example.com?subject=Hi&body=x", "mailto:a@b.c?CC=d@e.f", "tel:+421123"} {
		if err := ok(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{"mailto:a@b.c?attach=C:/x", "mailto:a@b.c?attachment=/etc/passwd", "https://a.example/\u202Efdp.exe", "https://a.example/\u200B"} {
		if ok(u) == nil {
			t.Errorf("%q accepted", u)
		}
	}
}
