//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/google/uuid"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"

	"wg-client/internal/daemon/platform"
)

// copyFrom notes in installKey which folder tunnels are still to be copied from,
// for when the service is stopped before it's done.
const copyFrom = "CopyTunnelsFrom"

// Limits for a folder that somebody may have filled up. The service has to report
// to Windows within 30 seconds of its start. (Variables for tests.)
var (
	maxCopied   = 1000
	maxCopyTime = 10 * time.Second
	// maxTunnelFile: the app can send a configuration of 1 MB (ipc), and it takes
	// more room when saved.
	maxTunnelFile = 4 << 20
)

// noteCopy returns the folder to copy tunnels from, if any, and notes it. That's
// aside, which was just moved out of the way. But if an earlier start didn't get to
// copy, it's the folder from then, and aside is only what that start had begun.
func noteCopy(aside string) string {
	key, _, err := registry.CreateKey(installRoot, installKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		log.Printf("warn: %s: %v", installKey, err)
		return aside
	}
	defer key.Close()
	if earlier, _, err := key.GetStringValue(copyFrom); err == nil {
		if _, err := os.Lstat(earlier); err == nil {
			return earlier
		}
	}
	if aside != "" {
		if err := key.SetStringValue(copyFrom, aside); err != nil {
			log.Printf("warn: note %s: %v", copyFrom, err)
		}
	}
	return aside
}

// forgetCopy: copying again would bring back tunnels deleted since.
func forgetCopy() {
	key, err := registry.OpenKey(installRoot, installKey, registry.SET_VALUE)
	if err == nil {
		defer key.Close()
		err = key.DeleteValue(copyFrom)
	}
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		log.Printf("warn: remove %s: %v", copyFrom, err)
	}
}

// copySavedTunnels copies the users' saved tunnels from a data folder that was
// moved aside to storageDir, where they get the permissions of the new folder.
//
// The old one may be a stranger's, so only what this service could have saved is
// taken. That's encrypted with a key only the user's own app has, so nobody can
// plant a tunnel for someone else. For themselves they can: loadPersistedConfigDir
// must not trust what's inside. What isn't copied stays where it is.
func copySavedTunnels(from, storageDir string) (copied, left int, err error) {
	until := time.Now().Add(maxCopyTime)
	limit := func() error {
		if copied == maxCopied {
			return fmt.Errorf("more than %d tunnels", maxCopied)
		}
		if time.Now().After(until) {
			return fmt.Errorf("it took more than %s", maxCopyTime)
		}
		return nil
	}
	dir, err := openReal(nil, `\??\`+from, true)
	if err != nil {
		return 0, 0, err
	}
	defer func() { dir.Close() }()
	for _, name := range []string{filepath.Base(storageDir), "users"} {
		sub, err := openReal(dir, name, true)
		if errors.Is(err, fs.ErrNotExist) {
			return 0, 0, nil // no tunnels
		}
		if err != nil {
			return 0, 0, err
		}
		dir.Close()
		dir = sub
	}

	// A folder that can't be read to its end is reported, but what was read is copied.
	var unread error
	list := func(d *os.File) []string {
		names, err := d.Readdirnames(maxCopied + 1) // one more, so that limit sees it
		if err != nil && err != io.EOF {
			unread = err
		}
		return names
	}
	for _, user := range list(dir) {
		if err := limit(); err != nil {
			return copied, left, err
		}
		// Up to 0.7.36 the service made these two here as well, always empty.
		if user == "run" || user == "updates" {
			continue
		}
		// The folder is named after the user's SID (safeOwnerID).
		if sid, err := windows.StringToSid(user); err != nil || sid.String() != user {
			left++
			continue
		}
		saved, err := openReal(dir, user, true)
		if err != nil {
			log.Printf("warn: tunnels of %s not copied: %v", user, err)
			left++
			continue
		}
		for _, name := range list(saved) {
			if err := limit(); err != nil {
				saved.Close()
				return copied, left, err
			}
			if err := copyTunnel(saved, name, filepath.Join(storageDir, "users", user)); err != nil {
				log.Printf("warn: tunnel %s of %s not copied: %v", name, user, err)
				left++
				continue
			}
			copied++
		}
		saved.Close()
	}
	return copied, left, unread
}

func copyTunnel(from *os.File, name, to string) error {
	id, err := uuid.Parse(strings.TrimSuffix(name, ".json"))
	if err != nil || name != id.String()+".json" {
		return errors.New("not a name of a saved tunnel")
	}
	f, err := openReal(from, name, false)
	if err != nil {
		return err
	}
	defer f.Close()
	if !trustedHandle(windows.Handle(f.Fd())) {
		return errors.New("made by someone else")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxTunnelFile)+1))
	if err != nil {
		return err
	}
	if len(data) > maxTunnelFile {
		return errors.New("too large")
	}
	if !looksEncrypted(data) {
		return errors.New("not encrypted")
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	// Under its name only when complete, in case the service is stopped now.
	path := filepath.Join(to, name)
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		os.Remove(path + ".tmp")
		return err
	}
	return os.Rename(path+".tmp", path)
}

// looksEncrypted reports whether data can be from persistConfig: a nonce, the
// encrypted tunnel and a tag, all of it random bytes and so never valid text. A
// tunnel in plain text would be loaded whoever wrote it (loadPersistedConfigDir).
func looksEncrypted(data []byte) bool {
	const nonceAndTag = 12 + 16
	return len(data) > nonceAndTag && !utf8.Valid(data)
}

// openReal opens the file or folder called name in dir, or at the NT path name if
// dir is nil. Going by the open folder and not by its path, nobody can lead this
// service somewhere else in between. A link is refused, not followed.
func openReal(dir *os.File, name string, folder bool) (*os.File, error) {
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	if dir != nil {
		oa.RootDirectory = windows.Handle(dir.Fd())
	}
	for i := 0; ; i++ {
		var h windows.Handle
		var iosb windows.IO_STATUS_BLOCK
		// Without FILE_COMPLETE_IF_OPLOCKED, a program with an oplock on the file could
		// keep this service waiting forever.
		err := windows.NtCreateFile(&h, windows.GENERIC_READ|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
			windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_COMPLETE_IF_OPLOCKED, 0, 0)
		if err == nil {
			err = checkReal(h, folder)
		}
		if err == nil {
			return os.NewFile(uintptr(h), name), nil
		}
		if h != 0 {
			windows.CloseHandle(h) // open, but with an oplock on it
		}
		if status, ok := err.(windows.NTStatus); ok {
			err = status.Errno()
		}
		// Something else may have it open for a moment, such as a virus scanner.
		busy := errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_OPLOCK_BREAK_IN_PROGRESS)
		if !busy || i == 4 {
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// checkReal refuses links of any kind, also a file that has other names elsewhere.
func checkReal(h windows.Handle, folder bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("a link")
	}
	if folder != (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) {
		return errors.New("not a file or folder as expected")
	}
	if !folder && info.NumberOfLinks != 1 {
		return errors.New("has more than one name")
	}
	return nil
}

// logEvent writes to the Windows event log (Application), where an admin can find
// it: this service has no log of its own. A variable for tests.
var logEvent = func(msg string) {
	log.Printf("warn: %s", msg)
	// So that Event Viewer shows the text as it is. An error only means that it's
	// registered already, or that Event Viewer adds a remark.
	_ = eventlog.InstallAsEventCreate(platform.ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	l, err := eventlog.Open(platform.ServiceName)
	if err != nil {
		log.Printf("warn: event log: %v", err)
		return
	}
	defer l.Close()
	if err := l.Warning(1, msg); err != nil {
		log.Printf("warn: event log: %v", err)
	}
}
