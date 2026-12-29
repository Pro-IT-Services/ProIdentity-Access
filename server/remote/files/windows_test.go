package files

import "testing"

func TestWindowsPaths(t *testing.T) {
	for p, want := range map[string]string{"/": "", "/C:": `\\?\C:\`, "/C:/Users/anna/Dokumenty č. 1": `\\?\C:\Users\anna\Dokumenty č. 1`} {
		got, err := OnWindows(p)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v", p, got, err)
		}
		if back, err := FromWindows(got); p != "/" && (err != nil || back != p) {
			t.Errorf("%q and back: %q, %v", p, back, err)
		}
	}
	for _, p := range []string{"", "C:/Users", "//server/share", "/server/share", "/c:/Users", "/CC:/Users", "/C:/a/../b", "/C:/a/", `/C:/a\b`, "/C:/a:stream", "/C:/CON", "/C:/a/nul.txt", "/C:/COM1",
		"/C:/a.", "/C:/a ", "/C:/a?", "/C:/a\nb", "/?/C:/a", "/C:/GLOBALROOT:/x"} {
		if got, err := OnWindows(p); err == nil {
			t.Errorf("%q: %q", p, got)
		}
	}
	for _, p := range []string{`\\server\share\a`, `\\?\UNC\server\share`, `\\?\Volume{0}\a`} {
		if got, err := FromWindows(p); err == nil {
			t.Errorf("%q: %q", p, got)
		}
	}
	if got := ShownOnWindows("/C:/Users/anna") + "|" + ShownOnWindows("/C:"); got != `C:\Users\anna|C:\` {
		t.Error(got)
	}
}
