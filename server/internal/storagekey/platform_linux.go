//go:build linux

package storagekey

import (
	"errors"
	"os"
	"syscall"
)

// lockDir locks a folder until the returned file is closed or the program ends:
// shared for a running server, exclusive for a command that needs it stopped.
func lockDir(dir string, exclusive bool) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	// Some network file systems can't lock folders. That is no reason not to run.
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		f.Close()
		return nil, errInUse
	}
	return f, nil
}

// syncDir makes a rename in the folder survive a power failure.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// sameOwner gives a new file the owner of the one it replaces, so that a command
// run by root doesn't take the key away from the service.
func sameOwner(before, after string) error {
	info, err := os.Stat(before)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	return os.Chown(after, int(st.Uid), int(st.Gid))
}

// readableByOthers reports whether more than the owner may use the file.
func readableByOthers(info os.FileInfo) bool { return info.Mode().Perm()&0o077 != 0 }
