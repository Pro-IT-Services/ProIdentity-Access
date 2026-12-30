package remote

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/update"
)

// The program for Remote Desktop comes from the newest signed release that a server has given out, and never goes back.
func TestNewerHelper(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("elsewhere it comes only with the app")
	}
	s, _, a, h, d := behindWindows(t)
	s.testKeys()
	own, started := update.Version, ""
	update.Version = "0.9.2"
	startKept = func(path string) (*DesktopHelper, error) {
		// Between the check and the start somebody tries to exchange it.
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("exchanged"), 0o600); err != nil {
			t.Error(err)
		}
		folder := filepath.Dir(path)
		for how, err := range map[string]error{"written": os.WriteFile(path, []byte("exchanged"), 0o600), "replaced": os.Rename(other, path),
			"deleted": os.Remove(path), "its folder renamed": os.Rename(folder, folder+"-away")} {
			if err == nil {
				t.Errorf("between check and start the program can be %s", how)
			}
		}
		b, err := os.ReadFile(path)
		started = string(b)
		if err != nil {
			t.Error(err)
		}
		return h.start()
	}
	t.Cleanup(func() { update.Version, startKept = own, startHelper })
	const system = "windows-amd64-rdphelper"
	// uses is the program with which a Remote Desktop opens. "": the one of the app. Otherwise why there is none.
	uses := func() string {
		t.Helper()
		started = ""
		id, err := a.Desktop(d.ID, false, "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		if st := a.Next(id); st.Do == doEnd {
			return st.Why
		}
		expect(t, a.Next(id), doApproved, "")
		expect(t, a.Next(id), doLogin, "")
		before := h.started
		(&page{TB: t, app: a, id: id}).logIn(fakewindows.Password)
		waits(t, "the helper", func() bool { return h.started > before })
		a.End(id)
		return started
	}
	is := func(want, when string) {
		t.Helper()
		if got := uses(); got != want {
			t.Errorf("%s: %q, expected %q", when, got, want)
		}
	}
	s.agents.folder = ""
	is("", "a server without a release")
	s.release("0.9.1", "0.0.0", map[string][]byte{system: []byte("older")})
	is("", "an older one")
	s.release("0.9.4", "0.0.0", map[string][]byte{system: []byte("newer")})
	is("newer", "a newer one")
	file := filepath.Join(s.agents.folder, "agent-0.9.4-"+system)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	is("newer", "it is loaded once")
	s.release("0.9.3", "0.0.0", map[string][]byte{system: []byte("in between")})
	is("newer", "a server with an older one")

	// Somebody has put another program there: the app loads the right one again, or uses its own.
	path := a.helperPath("0.9.4")
	if err := os.WriteFile(path, []byte("false"), 0o600); err != nil {
		t.Fatal(err)
	}
	is("", "a changed one, and no server that has the right one")
	s.release("0.9.4", "0.0.0", map[string][]byte{system: []byte("newer")})
	is("newer", "a changed one")

	// What the server gives has to be the signed one.
	s.release("0.9.5", "0.0.0", map[string][]byte{system: []byte("newest")})
	file = filepath.Join(s.agents.folder, "agent-0.9.5-"+system)
	if err := os.WriteFile(file, []byte("falsee"), 0o600); err != nil {
		t.Fatal(err)
	}
	is("newer", "another program than the signed one")
	s.release("0.9.6", "0.9.5", map[string][]byte{system: []byte("closed")})
	if err := os.Remove(filepath.Join(s.agents.folder, "agent-0.9.6-"+system)); err != nil {
		t.Fatal(err)
	}
	is(codeOldHelper, "one with a known hole, and nobody has a newer one")
	s.release("0.9.6", "0.9.5", map[string][]byte{system: []byte("closed")})
	is("closed", "the one without the hole")
	if list, _ := filepath.Glob(a.helperPath("*")); len(list) != 1 || !strings.Contains(list[0], "0.9.6") {
		t.Error("those from before stay:", list)
	}
}
