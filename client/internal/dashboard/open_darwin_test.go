//go:build darwin

package dashboard

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenReportsAFailure(t *testing.T) {
	err := OpenWithOS(filepath.Join(t.TempDir(), "gone.pdf"))
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a file that doesn't exist: %v", err)
	}
}

func TestOpenDoesNotWaitForASlowProgram(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "20")
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	start := time.Now()
	if err := startAndCheck(cmd, 50*time.Millisecond); err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}
