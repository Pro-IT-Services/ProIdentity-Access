//go:build linux

package storagekey

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A command that root runs must not take the key file away from the user the
// server runs as.
func TestAReplacedKeyFileKeepsItsOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "storage.key")
	f := keyFile{key: newKey(), state: stateEncrypted}
	if err := writeFile(path, f); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 1234, 1235); err != nil {
		t.Skipf("only root can give a file away: %v", err)
	}
	f.state = stateReadable
	if err := writeFile(path, f); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1235 || info.Mode().Perm() != 0o600 {
		t.Errorf("owner %d:%d, mode %v", st.Uid, st.Gid, info.Mode())
	}
}
