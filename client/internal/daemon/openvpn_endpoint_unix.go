//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// newMgmtEndpoint listens on a unix socket in the session's root-only folder,
// which is what keeps other processes out of it.
func newMgmtEndpoint(runDir string) (*mgmtEndpoint, error) {
	path := filepath.Join(runDir, "mgmt.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return &mgmtEndpoint{l: l, host: path, port: "unix"}, nil
}

func (e *mgmtEndpoint) checkPeer(net.Conn, int) error { return nil }

// ensurePrivateDir creates dir for this service alone, and refuses one that
// someone else prepared.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if !ownedBySelf(fi) {
		return fmt.Errorf("%s belongs to another user", dir)
	}
	return os.Chmod(dir, 0o700)
}
