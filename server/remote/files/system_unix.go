//go:build !windows

package files

import "golang.org/x/sys/unix"

var (
	diskFull = []error{unix.ENOSPC, unix.EDQUOT}
	inUse    []error // there an open file can be read
)

func freeSpace(folder string) (uint64, error) {
	var s unix.Statfs_t
	err := unix.Statfs(folder, &s)
	return uint64(s.Bavail) * uint64(s.Bsize), err
}
