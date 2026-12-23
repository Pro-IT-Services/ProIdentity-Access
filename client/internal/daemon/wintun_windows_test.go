//go:build windows

package daemon

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWintunOnDiskIsNeverTrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wintun.dll")

	if err := writeWintun(path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, wintunDLL) {
		t.Fatal("missing file not written")
	}

	// Planted beforehand: same size or not, it is replaced before it's loaded.
	for _, planted := range [][]byte{[]byte("not wintun"), bytes.Repeat([]byte{'x'}, len(wintunDLL))} {
		if err := os.WriteFile(path, planted, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeWintun(path); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, wintunDLL) {
			t.Fatal("a different file stayed in place")
		}
	}

	// The right file isn't rewritten (it may be loaded and locked).
	before, _ := os.Stat(path)
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o644)
	if err := writeWintun(path); err != nil {
		t.Fatalf("rewrote a correct file: %v", err)
	}
	after, _ := os.Stat(path)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("a correct file was rewritten")
	}
}
