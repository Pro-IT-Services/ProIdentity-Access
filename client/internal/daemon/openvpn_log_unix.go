//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// createLog creates name in dir, replacing an earlier one. This service runs as
// root and a user chooses part of the name, so no link may lead it elsewhere: dir
// has to be a real folder of its own, and the file is always a new one.
func createLog(dir, name string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Checked on the open folder, which is also the one that's used.
	opened, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if named, err := os.Lstat(dir); err != nil || !os.SameFile(named, opened) {
		return nil, fmt.Errorf("%s is not a real folder", dir)
	}
	if !ownedBySelf(opened) {
		return nil, fmt.Errorf("%s belongs to another user", dir)
	}
	if opened.Mode().Perm()&0o022 != 0 {
		if err := root.Chmod(".", 0o755); err != nil {
			return nil, err
		}
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
}
