//go:build windows

package secretstore

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// Windows doesn't delete a file that another program has open. The secret counts as
// deleted nevertheless, and its file goes once that is possible.
func TestDeletedWhileInUse(t *testing.T) {
	list := func() error { _, err := Names(); return err }
	deleteAgain := func() error { return Delete("openvpn-pw-1") }
	for name, c := range map[string]struct {
		share uint32       // what the other program lets others do with the file
		later func() error // the first time that something looks for it again
	}{
		"writing, listed":     {windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, list},
		"writing, deleted":    {windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, deleteAgain},
		"no writing, listed":  {windows.FILE_SHARE_READ, list},
		"no writing, deleted": {windows.FILE_SHARE_READ, deleteAgain},
	} {
		t.Setenv("APPDATA", t.TempDir())
		if err := Put("openvpn-pw-1", []byte("old")); err != nil {
			t.Fatal(err)
		}
		dir, _ := secretDir()
		path, _ := secretPath("openvpn-pw-1")
		path16, _ := windows.UTF16PtrFromString(path)
		use, err := windows.CreateFile(path16, windows.GENERIC_READ, c.share, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := Delete("openvpn-pw-1"); err == nil {
			t.Errorf("%s: doesn't say that the file is still there", name)
		}
		if value, err := Get("openvpn-pw-1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: still has %q (%v)", name, value, err)
		}
		if names, err := Names(); len(names) != 0 || err != nil {
			t.Errorf("%s: lists %q (%v)", name, names, err)
		}
		// Saving a new one: it has to be that one or none.
		saved := Put("openvpn-pw-1", []byte("new"))
		if value, err := Get("openvpn-pw-1"); (saved == nil) != (string(value) == "new") || saved != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: saved: %v, has %q (%v)", name, saved, value, err)
		}
		if saved == nil {
			_ = Delete("openvpn-pw-1")
		}
		_ = windows.CloseHandle(use)
		if err := c.later(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if files, err := os.ReadDir(dir); len(files) != 0 || err != nil {
			t.Errorf("%s: %v is still there (%v)", name, files, err)
		}
	}
}
