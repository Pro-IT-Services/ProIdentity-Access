//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Where it's noted that the data folder is this service's own. Users can't write
// there, unlike in ProgramData.
const (
	installKey = `SOFTWARE\Pro-IT-Services\ProIdentity Access`
	// ownFolder says which folder it is (folderID).
	ownFolder = "DataFolderCreated"
	// upgraded is set by the installer when it replaces an earlier version
	// (Product.wxs). Those up to 0.7.36 left no note of their own.
	upgraded = "UpgradedInstall"
)

// Variables for tests, which run as an ordinary user.
var (
	installRoot = registry.LOCAL_MACHINE
	// serviceOnlySDDL: this service and administrators.
	serviceOnlySDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// readableSDDL: the same, and users may read (the logs).
	readableSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"
)

// hardenStorageACL creates the service's ProgramData tree, or locks the one
// that's there. Users can create folders in ProgramData, so one may have got
// here before this service. Such a folder is moved aside, not adopted: a handle
// its maker still holds keeps working whatever the permissions become, and could
// add them back later.
//
// That goes for any folder but the one noted in the registry, also one of
// SYSTEM's: users can rename those they have full control of to this path. The
// personal tunnels saved in it are copied, as it may well be this service's: from
// before an uninstall, or restored from a backup.
func hardenStorageACL(storageDir string) error {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	absStorage, err := filepath.Abs(storageDir)
	if err != nil {
		return err
	}
	absProgramData, err := filepath.Abs(programData)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(absStorage), strings.ToLower(absProgramData)+string(filepath.Separator)) {
		return nil
	}

	enableOwnerPrivileges() // a folder's maker may have shut this service out of it
	parent := filepath.Dir(storageDir)
	noted, err := notedDataFolder()
	if err != nil {
		return fmt.Errorf("read %s: %w", installKey, err)
	}
	// The parent first: once it's locked, nobody else can add anything to it.
	aside, err := claimDir(parent, readableSDDL, func(h windows.Handle) bool { return trustedHandle(h) && noted(h) })
	aside = noteCopy(aside) // also after an error: the next start won't find it any more
	if err != nil {
		return fmt.Errorf("program data dir: %w", err)
	}
	// Before anything is stored in it: without the note, the next start would
	// move it aside.
	if err := noteDataFolder(parent); err != nil {
		return fmt.Errorf("write %s: %w", installKey, err)
	}
	private := []string{storageDir, filepath.Join(parent, "updates"), filepath.Join(parent, "run")}
	for _, dir := range private {
		if err := ensurePrivateDir(dir); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	logs := filepath.Join(parent, "logs")
	if _, err := claimDir(logs, readableSDDL, trustedHandle); err != nil {
		return fmt.Errorf("%s: %w", logs, err)
	}
	if err := lockTree(parent, readableSDDL, private...); err != nil {
		return fmt.Errorf("program data dir: %w", err)
	}
	if aside != "" {
		copied, left, err := copySavedTunnels(aside, storageDir)
		msg := fmt.Sprintf("%s was not the data folder of this installation. It was moved to %s and is not used. "+
			"Personal tunnels copied from it: %d. Not copied: %d.", parent, aside, copied, left)
		if err != nil {
			msg += " Copying ended early: " + err.Error()
		}
		logEvent(msg)
	}
	forgetCopy()
	return nil
}

// notedDataFolder returns the check for whether an open folder is the one this
// service noted as its own. If there's no such note, no folder is: whatever is
// there was put there by somebody else.
//
// An earlier version noted a 1, or left it to the installer. Neither says which
// folder, so they count only until this service has noted that.
func notedDataFolder() (func(windows.Handle) bool, error) {
	none := func(windows.Handle) bool { return false }
	key, err := registry.OpenKey(installRoot, installKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	noted, _, err := key.GetStringValue(ownFolder)
	if err == nil {
		return func(h windows.Handle) bool {
			id, err := folderID(h)
			return err == nil && id == noted
		}, nil
	}
	if !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType) {
		return nil, err
	}
	for _, name := range []string{ownFolder, upgraded} {
		v, _, err := key.GetIntegerValue(name)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return nil, err
		}
		if err == nil && v == 1 {
			return func(windows.Handle) bool { return true }, nil
		}
	}
	return none, nil
}

// folderID tells an open folder from any other, also from a copy of it and from
// one that was at the same path before.
func folderID(h windows.Handle) (string, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return "", err
	}
	return fmt.Sprintf("%08x-%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

func noteDataFolder(dir string) error {
	h, err := openNoFollow(dir, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	id, err := folderID(h)
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(installRoot, installKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(ownFolder, id)
}

// ensurePrivateDir creates dir for this service alone, replacing anything at
// its path that isn't a real folder and moving aside one made by someone else.
func ensurePrivateDir(dir string) error {
	if _, err := claimDir(dir, serviceOnlySDDL, trustedHandle); err != nil {
		return err
	}
	return lockTree(dir, serviceOnlySDDL)
}

// claimAttempts is how often claimDir clears the way before it gives up.
const claimAttempts = 10

// claimDir makes dir a real folder with the permissions in sddl. A new one is
// created with them in one step, so it's never open to anyone else. One that is
// already there is used only if ours says that it's this service's. Anything else
// is moved out of the way, again if another program keeps putting it back. aside
// is where the first one went, if any.
func claimDir(dir, sddl string, ours func(windows.Handle) bool) (aside string, err error) {
	for i := 0; i < claimAttempts; i++ {
		if i > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		if err = makeDir(dir, sddl); !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return aside, err
		}
		if err = removeIfLink(dir); err != nil {
			continue
		}
		var adopted bool
		if adopted, err = adoptDir(dir, sddl, ours); adopted {
			return aside, nil
		}
		moved, merr := moveAsideUnless(dir, ours)
		if merr != nil {
			err = merr
		}
		if aside == "" {
			aside = moved
		}
	}
	if err == nil {
		err = fmt.Errorf("another program keeps creating %s", dir)
	}
	return aside, err
}

// makeDir creates dir with exactly the permissions in sddl, nothing inherited (a
// variable for tests). The owner is this service's: SYSTEM or Administrators.
var makeDir = func(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(path, &sa)
}

// adoptDir locks a folder that is already there, and reports false if it isn't
// ours. It works on a single handle that doesn't follow links, so what it checked
// is what it locks.
func adoptDir(dir, sddl string, ours func(windows.Handle) bool) (bool, error) {
	h, err := openNoFollow(dir, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	if !ours(h) {
		return false, nil
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return false, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false, err
	}
	const kind = windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT
	return info.FileAttributes&kind == windows.FILE_ATTRIBUTE_DIRECTORY, nil
}

func openNoFollow(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// untrustedMark is in the name of everything moved aside.
const untrustedMark = ".untrusted-"

// moveAsideUnless renames dir out of the way unless it's ours, so what's used from
// here on is a new folder nobody has a handle to, and returns where it went, if
// anywhere. Failing means someone is holding it open, and is reported: that's over
// by the next start after a reboot.
func moveAsideUnless(dir string, ours func(windows.Handle) bool) (string, error) {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if checkPath(dir, ours) {
		return "", nil
	}
	name := []rune(filepath.Base(dir))
	if len(name) > 100 {
		name = name[:100] // with the rest added, a longer one could be too long
	}
	aside := filepath.Join(filepath.Dir(dir), fmt.Sprintf("%s%s%d", string(name), untrustedMark, time.Now().UnixNano()))
	for i := 0; ; i++ {
		err := os.Rename(dir, aside)
		if err == nil {
			log.Printf("warn: %s isn't this service's: moved to %s, not used", dir, aside)
			return aside, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil // just deleted
		}
		if i == 4 {
			return "", fmt.Errorf("%s isn't this service's and can't be moved aside: %w", dir, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func trustedOwner(path string) bool { return checkPath(path, trustedHandle) }

func checkPath(path string, check func(windows.Handle) bool) bool {
	h, err := openNoFollow(path, windows.READ_CONTROL)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return check(h)
}

// trustedHandle reports whether SYSTEM or Administrators own what h has open. It's
// a variable for tests, whose folders belong to an ordinary user.
var trustedHandle = func(h windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// removeIfLink removes a link, junction or file at path, leaving a folder alone.
func removeIfLink(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		return nil
	}
	return os.Remove(path)
}

// lockTree applies sddl to dir and takes everything inside back to only what it
// inherits from there. skip lists folders with permissions of their own.
//
// What someone else made inside is moved aside, like dir itself would be. If that
// fails, so does this. Something of this service's own that can't be relabelled is
// only logged rather than keeping the service from starting.
func lockTree(dir, sddl string, skip ...string) error {
	if err := applyFileSDDL(dir, sddl); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if path == dir {
			return nil
		}
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("warn: lock %s: %v", path, err)
			}
			return nil
		}
		for _, s := range skip {
			if strings.EqualFold(path, s) {
				return filepath.SkipDir
			}
		}
		// A link planted inside must not lead this service anywhere else.
		if d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			if err := os.Remove(path); err != nil {
				log.Printf("warn: remove link %s: %v", path, err)
			}
			return nil
		}
		if !trustedOwner(path) {
			if !strings.Contains(d.Name(), untrustedMark) { // else done at an earlier start
				if _, err := moveAsideUnless(path, trustedHandle); err != nil {
					return err
				}
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err := resetToInherited(path); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			log.Printf("warn: lock %s: %v", path, err)
		}
		return nil
	})
}

func applyFileSDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// The owner first: on a folder someone else made, that's what allows
	// writing the permissions at all.
	if err := setOwner(path); err != nil {
		return fmt.Errorf("take ownership: %w", err)
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// resetToInherited removes path's own permissions, leaving those of its folder.
func resetToInherited(path string) error {
	if err := setOwner(path); err != nil {
		return fmt.Errorf("take ownership: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return err
	}
	empty, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		empty,
		nil,
	)
}

// setOwner makes SYSTEM the owner of path (a variable for tests, which don't
// run with the rights to do that).
var setOwner = func(path string) error {
	enableOwnerPrivileges()
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, system, nil, nil, nil)
}

// enableOwnerPrivileges turns on what taking over someone else's folder needs.
// The service account holds these privileges, but they start disabled.
var enableOwnerPrivileges = sync.OnceFunc(func() {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return
	}
	defer token.Close()
	for _, name := range []string{"SeTakeOwnershipPrivilege", "SeRestorePrivilege"} {
		namePtr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, namePtr, &luid); err != nil {
			continue
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
	}
})
