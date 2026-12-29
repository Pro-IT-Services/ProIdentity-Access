package remote

import (
	"path/filepath"
	"testing"

	"proidentity/remote/agent/rdp/fakewindows"
)

// The program for it isn't there: the person reads that, and the password goes nowhere.
func TestNoHelper(t *testing.T) {
	_, w, a, _, d := behindWindows(t)
	a.host.Desktop = func() (*DesktopHelper, error) { return startHelper(filepath.Join(t.TempDir(), "rdphelper.exe")) }
	p := a.desktop(t, d.ID)
	p.logIn(fakewindows.Password)
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != codeNoHelper || len(w.Got()) != 0 {
		t.Errorf("%+v", p.end)
	}
	if n := keyboardLayout(); n&0xffff == 0 {
		t.Errorf("the keyboard here is %#x", n)
	}
}
