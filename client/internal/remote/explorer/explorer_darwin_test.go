package explorer

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"wg-client/internal/remote/explorer/fakefinder"
)

// The person's own clipboard is never touched.
func own(t *testing.T) System {
	s := System{board: "pi-test-" + t.Name()}
	t.Cleanup(func() { fakefinder.Forget(s.board) })
	return s
}

func write(t *testing.T, path string) string {
	if err := os.WriteFile(path, []byte("hostname SWITCH-3"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClipboard(t *testing.T) {
	s, folder := own(t), t.TempDir()
	want := []string{write(t, filepath.Join(folder, "Zaloha 1.cfg")), write(t, filepath.Join(folder, "b\nc.cfg")), folder}
	before := s.Number()
	n, err := s.SetFiles(want, func(now uint32) bool { return now == before })
	if err != nil || n == before || n != s.Number() {
		t.Fatal(n, before, err)
	}
	if got, number := s.Files(); !slices.Equal(got, want) || number != n {
		t.Errorf("%q", got)
	}
	// What somebody has copied since stays.
	if n, err := s.SetFiles(want[:1], func(now uint32) bool { return now == before }); n != 0 || err != nil {
		t.Error(n, err)
	}
	if got, _ := s.Files(); len(got) != 3 {
		t.Errorf("%q", got)
	}
}

// A link to a web page isn't a file of this Mac, whatever its path is called.
func TestLinkIsNoFile(t *testing.T) {
	s := own(t)
	fakefinder.Link(s.board, "https://evil.example/etc/hosts")
	if got, _ := s.Files(); len(got) > 0 {
		t.Errorf("%q", got)
	}
}

// What is dragged out is fetched once, when Finder asks for the first of it, and lies there with its mark.
func TestDrag(t *testing.T) {
	here, there := t.TempDir(), t.TempDir()
	files := []string{filepath.Join(here, "a.cfg"), filepath.Join(here, "Logs") + "/"}
	fetched := 0
	err := promised(files, func() error {
		fetched++
		return errors.Join(unix.Setxattr(write(t, files[0]), "com.apple.quarantine", []byte("0081;0;ProIdentity Access;"), 0), os.Mkdir(files[1], 0o700))
	}, dropOn(there))
	if list, _ := os.ReadDir(there); err != nil || fetched != 1 || len(list) != 2 {
		t.Errorf("fetched %d times, %v, %v", fetched, list, err)
	}
	if n, err := unix.Getxattr(filepath.Join(there, "a.cfg"), "com.apple.quarantine", make([]byte, 100)); err != nil {
		t.Error("the mark is gone", n, err)
	}
}

// Nothing that is there already is replaced, and what can't be fetched leaves nothing.
func TestDragThatFails(t *testing.T) {
	here, there := t.TempDir(), t.TempDir()
	write(t, filepath.Join(there, "a.cfg"))
	file := filepath.Join(here, "a.cfg")
	if err := promised([]string{file}, func() error { return os.WriteFile(file, []byte("another"), 0o600) }, dropOn(there)); err == nil {
		t.Error("nobody hears that there was a file already")
	}
	if b, _ := os.ReadFile(filepath.Join(there, "a.cfg")); string(b) != "hostname SWITCH-3" {
		t.Errorf("%q", b)
	}
	empty, no := t.TempDir(), errors.New("too large")
	if err := promised([]string{"/nowhere/a.cfg", "/nowhere/b.cfg"}, func() error { return no }, dropOn(empty)); err != no {
		t.Error(err)
	}
	if left, _ := os.ReadDir(empty); len(left) > 0 {
		t.Errorf("%v lies there", left)
	}
}
