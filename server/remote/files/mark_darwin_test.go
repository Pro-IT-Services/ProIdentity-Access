package files

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"proidentity/remote/text"
)

// macOS itself reads the mark, and there is no address in it. The folder is there from an earlier try that ended
// before it had one.
func TestMark(t *testing.T) {
	folder := t.TempDir()
	a, err := Arrive(folder, text.ID{1})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	p, err := a.File(Item{Path: "set-up.command", Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = p.Write([]byte("x"))
	_ = p.Close()
	if err := errors.Join(a.work.Mkdir("Earlier.app", 0o755), a.Folder("Earlier.app"), a.Folder("Set-up.app")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Release([]string{"set-up.command", "Set-up.app", "Earlier.app"}); err != nil {
		t.Fatal(err)
	}
	const read = `function run(a) { ObjC.import("Foundation"); const v = Ref(); $.NSURL.fileURLWithPath(a[0]).getResourceValueForKeyError(v, "NSURLQuarantinePropertiesKey", null); return JSON.stringify(ObjC.deepUnwrap(v[0])) }`
	for _, path := range a.Released { // a program is a folder there
		b, err := exec.Command("/usr/bin/osascript", "-l", "JavaScript", "-e", read, path).CombinedOutput()
		if s := string(b); err != nil || !strings.Contains(s, `"LSQuarantineAgentName":"ProIdentity Access"`) || strings.Contains(s, "URL") {
			t.Errorf("%s: macOS reads %s %v", path, s, err)
		}
	}
}

// A stick with exFAT has no place for the mark, so macOS keeps it in a second file. A copy that goes on after a
// break leaves that one alone.
func TestMarkOnAStick(t *testing.T) {
	image, stick := filepath.Join(t.TempDir(), "stick.dmg"), t.TempDir()
	if b, err := exec.Command("/usr/bin/hdiutil", "create", "-size", "20m", "-fs", "ExFAT", "-volname", "PI", image).CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	if b, err := exec.Command("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint", stick, image).CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	defer func() { _ = exec.Command("/usr/bin/hdiutil", "detach", "-force", stick).Run() }()
	for _, end := range []bool{false, true} {
		a, err := Arrive(stick, text.ID{1})
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		p, err := a.File(Item{Path: "set-up.command", Size: 1})
		if err := errors.Join(err, a.Folder("Set-up.app")); err != nil {
			t.Fatal(err)
		}
		_ = p.Close()
		if !end {
			continue
		}
		if _, err := a.Release([]string{"set-up.command", "Set-up.app"}); err != nil {
			t.Fatal(err)
		}
		for _, path := range a.Released {
			if n, err := unix.Getxattr(path, "com.apple.quarantine", nil); err != nil || n == 0 {
				t.Errorf("%s has no mark: %v", path, err)
			}
		}
	}
}

// Finder writes "á" as two characters. The other side gets the name as everybody else writes it.
func TestSpelling(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "Za\u0301loha")
	if err := errors.Join(os.Mkdir(folder, 0o700), os.WriteFile(filepath.Join(folder, "u\u0301loha.txt"), []byte("x"), 0o600)); err != nil {
		t.Fatal(err)
	}
	c, err := Choose([]string{folder})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	names, all, _, err := c.List(t.Context())
	if err != nil || names[0] != "Z\u00e1loha" || len(all) != 2 || all[1].Path != "Z\u00e1loha/\u00faloha.txt" {
		t.Fatalf("%+q %+v %v", names, all, err)
	}
	f, err := c.Open(all[1].Path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}
