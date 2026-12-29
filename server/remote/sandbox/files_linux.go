package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Files is the second half of the lock for a box, after Box: from now on this program and its children read only what lies in these folders and
// files, and change only what lies in own. Nothing in own can be started as a program. What isn't there is left out. It needs no rights and
// works in a container, too, but Linux 5.13 or newer.
func Files(own string, read ...string) error {
	version, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return fmt.Errorf("this kernel can't keep a program away from files (Landlock): %w", e)
	}
	const (
		look = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
		file = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE
	)
	all := uint64(1<<13 - 1) // of the first version
	for since, right := range map[uintptr]uint64{2: unix.LANDLOCK_ACCESS_FS_REFER, 3: unix.LANDLOCK_ACCESS_FS_TRUNCATE, 5: unix.LANDLOCK_ACCESS_FS_IOCTL_DEV} {
		if version >= since {
			all |= right
		}
	}
	rules := unix.LandlockRulesetAttr{Handled_access_fs: all}
	if version >= 6 { // whoever breaks in can't end the program that cleans up after it
		rules.Scoped = unix.LANDLOCK_SCOPE_SIGNAL | unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
	}
	set, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&rules)), unsafe.Sizeof(rules), 0)
	if e != 0 {
		return fmt.Errorf("landlock: %w", e)
	}
	defer unix.Close(int(set))
	allow := func(path string, rights uint64) error {
		f, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer unix.Close(f)
		var s unix.Stat_t
		if err := unix.Fstat(f, &s); err != nil {
			return err
		}
		if s.Mode&unix.S_IFMT != unix.S_IFDIR {
			rights &= file | unix.LANDLOCK_ACCESS_FS_WRITE_FILE
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(f)}
		if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, set, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
			return fmt.Errorf("landlock: %s: %w", path, e)
		}
		return nil
	}
	devices := uint64(unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV)
	err := errors.Join(allow(own, all&^devices&^unix.LANDLOCK_ACCESS_FS_EXECUTE), allow("/dev/null", look|unix.LANDLOCK_ACCESS_FS_WRITE_FILE))
	for _, path := range read {
		err = errors.Join(err, allow(path, look|unix.LANDLOCK_ACCESS_FS_EXECUTE))
	}
	if err != nil {
		return err
	}
	// Box has set no_new_privs on all threads. Without C in it, Go can do this on all of them, too.
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, set, 0, 0); e != 0 {
		return fmt.Errorf("landlock: %w", e)
	}
	return nil
}
