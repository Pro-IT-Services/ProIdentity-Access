//go:build !windows

package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLogIsNeverWrittenThroughALink(t *testing.T) {
	top := t.TempDir()
	victim := filepath.Join(top, "victim")
	os.WriteFile(victim, []byte("important"), 0o600)
	unharmed := func(what string) {
		t.Helper()
		if data, err := os.ReadFile(victim); err != nil || string(data) != "important" {
			t.Fatalf("%s: the linked file is now %q (%v)", what, data, err)
		}
	}

	// A link in place of the file is replaced.
	dir := filepath.Join(top, "logs")
	os.Mkdir(dir, 0o755)
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(victim, filepath.Join(dir, "a.log")); err != nil {
			t.Fatal(err)
		}
		f, err := createLog(dir, "a.log")
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("log")
		f.Close()
		unharmed("link")
		if data, err := os.ReadFile(filepath.Join(dir, "a.log")); err != nil || string(data) != "log" {
			t.Fatalf("log: %q %v", data, err)
		}
		os.Remove(filepath.Join(dir, "a.log"))
	}

	// A link in place of the folder isn't used.
	linked := filepath.Join(top, "linked")
	os.Symlink(dir, linked)
	if f, err := createLog(linked, "b.log"); err == nil {
		f.Close()
		t.Fatal("a linked folder was used")
	}
}

func TestLogFolderIsClosedToOthersAndLogsAreReplaced(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	for _, text := range []string{"a first, longer log", "second"} {
		f, err := createLog(dir, "a.log")
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(text)
		f.Close()
		if data, _ := os.ReadFile(filepath.Join(dir, "a.log")); string(data) != text {
			t.Fatalf("log: %q, want %q", data, text)
		}
		os.Chmod(dir, 0o777)
	}
	f, err := createLog(dir, "b.log")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o755 {
		t.Fatalf("folder left open to others: %v", fi.Mode())
	}
}

func TestLogFolderOfAnotherUserIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		dir := t.TempDir()
		os.Chown(dir, 12345, 12345)
		if f, err := createLog(dir, "a.log"); err == nil {
			f.Close()
			t.Fatal("another user's folder was used")
		}
		return
	}
	if f, err := createLog("/tmp", "proidentity-test.log"); err == nil {
		f.Close()
		os.Remove("/tmp/proidentity-test.log")
		t.Fatal("another user's folder was used")
	}
}
