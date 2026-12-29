// Package child helps tests that start themselves again, as another user. No program has it.
package child

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Folder is one that every user of the machine can get to.
func Folder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for p := dir; len(p) > len(os.TempDir()); p = filepath.Dir(p) {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Program puts this test program where every user may start it. A program with C in it, as
// "go test" often makes one, can't lock itself: its threads need more. So it is built again
// then, the way our programs are built.
func Program(t *testing.T) string {
	t.Helper()
	path := filepath.Join(Folder(t), "again")
	if withC {
		cmd := exec.Command("go", "test", "-c", "-o", path, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return path
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Command starts this test program again.
func Command(t *testing.T, env ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(Program(t))
	cmd.Env = env
	return cmd
}
