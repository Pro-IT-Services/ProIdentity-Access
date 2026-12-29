package owncert

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpen(t *testing.T) {
	file := File(filepath.Join(t.TempDir(), "storage.key"))
	made := make(chan tls.Certificate) // the server and "https-code", at the same time
	for range 8 {
		go func() { c, _ := Open(file); made <- c }()
	}
	a := <-made
	for range 7 {
		if c := <-made; len(c.Certificate) == 0 || !bytes.Equal(a.Certificate[0], c.Certificate[0]) {
			t.Fatal("two certificates at once")
		}
	}
	b, err := Open(file) // the next start
	if err != nil || !bytes.Equal(a.Certificate[0], b.Certificate[0]) {
		t.Fatal("another certificate after a restart", err)
	}
	if i, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && i.Mode().Perm() != 0o600 {
		t.Error(i.Mode(), err)
	}
	if err := os.WriteFile(file, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(file); err == nil {
		t.Error("a damaged file was replaced by another certificate, without a word")
	}
}

// The app shows the same code: client/internal/managed/owncert_test.go.
func TestCode(t *testing.T) {
	if c := Code([]byte("a certificate")); c != "QGWN-OYQU-B6TJ-FIKC" {
		t.Error(c)
	}
}
