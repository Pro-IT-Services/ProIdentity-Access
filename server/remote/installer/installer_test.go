package installer

import (
	"os"
	"strings"
	"testing"

	"proidentity/remote/update"
)

// sums are those of made-up programs.
func sums(sum string) map[string]string {
	m := map[string]string{}
	for _, s := range UnixSystems {
		m[s] = sum
	}
	return m
}

func TestUnix(t *testing.T) {
	s, err := Unix(sums(strings.Repeat("ab", 32)))
	if err != nil || strings.Contains(s, "@LINUX@") || strings.Contains(s, "@MAC@") || strings.Contains(s, "amd64@") || strings.Contains(s, "\r") ||
		!strings.Contains(s, "ExecStart=/opt/proidentity-agent/bin/agent starter\n") || !strings.Contains(s, "<string>/Library/ProIdentity Agent/bin/agent</string>\n") ||
		strings.Count(s, "sum="+strings.Repeat("ab", 32)) != 4 {
		t.Error("the script isn't complete", err)
	}
	if strings.Contains(s, "@ESET@") || !strings.Contains(s, "\nExecStart=/opt/proidentity-scanner/bin/agent eset\n") {
		t.Error("the helper of ESET isn't in it")
	}
	// Whether ESET can be used is asked before anything is changed on this machine.
	at := func(what string) int { return strings.Index(s, "\n"+what) }
	if check := at("\t\t[ -z \"$eset\" ] || \"$new\" eset-check || stop"); check < 0 || check > at("\t\ttools\n") || check > at("\taccount\n") {
		t.Error("it asks too late")
	}
	if !strings.HasSuffix(s, "\nmain \"$@\"\n") {
		t.Error("something happens before the whole script is there")
	}
	one := sums(strings.Repeat("ab", 32))
	delete(one, "linux-arm64")
	if _, err := Unix(one); err == nil {
		t.Error("a program without a checksum")
	}
}

// Windows PowerShell 5.1 reads a script without a mark as ANSI, and "exit" would close the window.
func TestWindows(t *testing.T) {
	s := Windows()
	for _, r := range s {
		if r > 0x7e || r == '\r' {
			t.Fatalf("%q in the script", r)
		}
	}
	if strings.Contains(s, "\nexit") || strings.Contains(s, "\texit") || strings.Contains(s, "@") && strings.Contains(s, "@COMPANY") || !strings.Contains(s, "'O="+update.Company+"'") {
		t.Error("the script isn't complete, or it closes the window")
	}
}

// Tried on Windows: without these conditions an ordinary user starts a repair, or an installer that is assigned and hasn't run yet, with our
// rights and a server of his own.
func TestNotForEverybody(t *testing.T) {
	b, err := os.ReadFile("windows/agent.wxs")
	for _, c := range []string{`<Launch Condition="NOT REINSTALL"`, `<Launch Condition="Installed OR ProductState &lt;&gt; 1 OR MsiTrueAdminUser"`,
		`<Property Id="JOIN" Secure="yes" Hidden="yes" />`, `<Property Id="Setup" Hidden="yes" />`} { // and no log shows a secret that stands there
		if err != nil || !strings.Contains(string(b), c) {
			t.Error("missing in the installer:", c, err)
		}
	}
}

// The program finds what the installer has put there by this code (starter.UpgradeCode, which is only there on Windows).
func TestUpgradeCode(t *testing.T) {
	a, e1 := os.ReadFile("windows/agent.wxs")
	b, e2 := os.ReadFile("../starter/away_windows.go")
	_, code, ok := strings.Cut(string(a), `UpgradeCode="`)
	if code, _, _ = strings.Cut(code, `"`); e1 != nil || e2 != nil || !ok || len(code) != 36 || !strings.Contains(string(b), `const UpgradeCode = "{`+code+`}"`) {
		t.Error("installer and program have different codes", e1, e2)
	}
}
