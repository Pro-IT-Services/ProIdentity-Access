package remote

import (
	"path/filepath"
	"testing"

	"proidentity/remote/agent/rdp/fakewindows"
)

// The program for it isn't there: the person reads that, and the password goes nowhere.
func TestNoHelper(t *testing.T) {
	_, w, a, _, d := behindWindows(t)
	a.host.Desktop = func() (*DesktopHelper, error) { return startHelper(filepath.Join(t.TempDir(), "rdphelper")) }
	p := a.desktop(t, d.ID)
	p.logIn(fakewindows.Password)
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != codeNoHelper || len(w.Got()) != 0 {
		t.Errorf("%+v", p.end)
	}
}

func TestLayout(t *testing.T) {
	for _, c := range []struct {
		name, language string
		want           uint32
	}{
		{"com.apple.keylayout.US", "en", 0x409}, {"com.apple.keylayout.ABC", "en", 0x409}, {"com.apple.keylayout.British", "en", 0x809},
		{"com.apple.keylayout.Slovak", "sk", 0x41b}, {"com.apple.keylayout.Slovak-QWERTY", "sk", 0x1041b}, {"com.apple.keylayout.German", "de", 0x407},
		{"com.apple.keylayout.USInternational-PC", "en", 0x409}, {"org.example.mine", "", 0x409}, {"com.apple.keylayout.Serbian-Latin", "sr-Latn", 0xc1a},
	} {
		if got := layoutOf(c.name, c.language); got != c.want {
			t.Errorf("%+v: %#x", c, got)
		}
	}
}
