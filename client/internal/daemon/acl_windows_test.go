//go:build windows

package daemon

import (
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"wg-client/internal/ipc"
)

// Without elevation a test can't make SYSTEM the owner, and that same process
// would then lose access, so these keep the owner as it is and check the rest.
func keepOwner(t *testing.T) {
	t.Helper()
	orig := setOwner
	setOwner = func(string) error { return nil }
	t.Cleanup(func() { setOwner = orig })
	trustUnless(t, func(string) bool { return false })
}

// trustUnless stands in for the owner check: everything here belongs to the
// test's user, so foreign says which paths someone else is supposed to have made.
func trustUnless(t *testing.T, foreign func(path string) bool) {
	t.Helper()
	orig := trustedHandle
	trustedHandle = func(h windows.Handle) bool {
		buf := make([]uint16, 1024)
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			t.Errorf("path of a handle: %v", err)
			return false
		}
		return !foreign(windows.UTF16ToString(buf[:n]))
	}
	t.Cleanup(func() { trustedHandle = orig })
}

func anyFolder(windows.Handle) bool { return true }
func noFolder(windows.Handle) bool  { return false }

// testTree points ProgramData at a temporary folder and gives the test's user
// SYSTEM's place in the permissions. Everyone stands in for the local users.
func testTree(t *testing.T) (parent string) {
	t.Helper()
	keepOwner(t)
	private, readable := serviceOnlySDDL, readableSDDL
	serviceOnlySDDL = sddlForTest(t)
	readableSDDL = serviceOnlySDDL + "(A;OICI;GRGX;;;WD)"
	t.Cleanup(func() { serviceOnlySDDL, readableSDDL = private, readable })
	t.Setenv("ProgramData", t.TempDir())
	testRegistry(t)
	testEvents(t)
	return filepath.Join(os.Getenv("ProgramData"), "ProIdentity")
}

// testEvents collects what would go to the Windows event log.
func testEvents(t *testing.T) *[]string {
	t.Helper()
	events := new([]string)
	orig := logEvent
	logEvent = func(msg string) { *events = append(*events, msg) }
	t.Cleanup(func() { logEvent = orig })
	return events
}

// testRegistry has a key of the test's user stand in for the computer's.
func testRegistry(t *testing.T) {
	t.Helper()
	name := `Software\ProIdentity-test-` + filepath.Base(t.TempDir()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	key, _, err := registry.CreateKey(registry.CURRENT_USER, name, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	orig := installRoot
	installRoot = key
	t.Cleanup(func() {
		installRoot = orig
		for sub := installKey; sub != "."; sub = filepath.Dir(sub) {
			registry.DeleteKey(key, sub)
		}
		key.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, name); err != nil {
			t.Errorf("test key left behind: %v", err)
		}
	})
}

// installerReplacedAnEarlierVersion does what Product.wxs does in an upgrade.
func installerReplacedAnEarlierVersion(t *testing.T) {
	t.Helper()
	key, _, err := registry.CreateKey(installRoot, installKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if err := key.SetDWordValue(upgraded, 1); err != nil {
		t.Fatal(err)
	}
}

// The test process must keep access to clean up: its own user replaces SYSTEM.
func sddlForTest(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return "D:P(A;OICI;FA;;;" + u.User.Sid.String() + ")"
}

func daclOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestLockTreeTakesBackWhatIsInside(t *testing.T) {
	keepOwner(t)
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	planted := filepath.Join(root, "sub", "planted.txt")
	if err := os.MkdirAll(filepath.Dir(planted), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicitly open to everyone, as someone preparing the folder would leave it.
	if err := applyFileSDDL(planted, "D:P(A;;FA;;;WD)"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(daclOf(t, planted), ";;;WD)") {
		t.Fatal("test setup: explicit entry not applied")
	}

	if err := lockTree(root, sddlForTest(t)); err != nil {
		t.Fatal(err)
	}
	got := daclOf(t, planted)
	if strings.Contains(got, ";;;WD)") {
		t.Fatalf("explicit entry for everyone survived: %s", got)
	}
	if strings.Contains(got, "D:P") {
		t.Fatalf("still protected from inheriting: %s", got)
	}
}

func TestLockTreeRemovesPlantedLinks(t *testing.T) {
	keepOwner(t)
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	outside := filepath.Join(dir, "outside")
	victim := filepath.Join(outside, "victim.txt")
	os.MkdirAll(root, 0o700)
	os.MkdirAll(outside, 0o700)
	os.WriteFile(victim, []byte("x"), 0o600)
	before := daclOf(t, victim)

	link := filepath.Join(root, "link")
	// A junction needs no privilege, so it's what a normal user would plant.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := lockTree(root, sddlForTest(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("junction still there: %v", err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("followed the junction: %v", err)
	}
	if daclOf(t, victim) != before {
		t.Fatal("permissions changed behind the junction")
	}
}

func TestLockTreeLeavesSkippedFolders(t *testing.T) {
	keepOwner(t)
	root := filepath.Join(t.TempDir(), "root")
	private := filepath.Join(root, "tunnels")
	os.MkdirAll(private, 0o700)
	sddl := sddlForTest(t)
	if err := applyFileSDDL(private, sddl); err != nil {
		t.Fatal(err)
	}
	before := daclOf(t, private)
	if err := lockTree(root, sddl, private); err != nil {
		t.Fatal(err)
	}
	if got := daclOf(t, private); got != before {
		t.Fatalf("private folder changed: %s -> %s", before, got)
	}
}

func TestRemoveIfLinkKeepsFolders(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o700)
	if err := removeIfLink(real); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(real); err != nil {
		t.Fatal("a real folder was removed")
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, nil, 0o600)
	if err := removeIfLink(file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatal("a file in place of the folder was kept")
	}
	if err := removeIfLink(filepath.Join(dir, "missing")); err != nil {
		t.Fatal(err)
	}
}

// Fails closed: when the owner can't be set, the folder isn't reported as locked.
func TestApplySDDLFailsWithoutOwnership(t *testing.T) {
	orig := setOwner
	setOwner = func(string) error { return windows.ERROR_ACCESS_DENIED }
	defer func() { setOwner = orig }()
	if err := applyFileSDDL(t.TempDir(), "D:P(A;;FA;;;WD)"); err == nil {
		t.Fatal("expected an error")
	}
}

// A folder someone else made is left behind, along with any handle they hold.
func TestFolderFromAnUntrustedOwnerIsMovedAsideNotAdopted(t *testing.T) {
	orig := trustedHandle
	defer func() { trustedHandle = orig }()

	root := t.TempDir()
	dir := filepath.Join(root, "ProIdentity")
	os.Mkdir(dir, 0o700)
	planted := filepath.Join(dir, "planted.txt")
	os.WriteFile(planted, []byte("x"), 0o600)

	trustedHandle = anyFolder
	if _, err := moveAsideUnless(dir, trustedHandle); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(planted); err != nil {
		t.Fatal("a trusted folder was moved")
	}

	trustedHandle = noFolder
	if _, err := moveAsideUnless(dir, trustedHandle); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("still at its path: %v", err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "ProIdentity.untrusted-") {
		t.Fatalf("not moved aside: %v", entries)
	}

	// A folder that isn't there is simply created later.
	if _, err := moveAsideUnless(dir, trustedHandle); err != nil {
		t.Fatal(err)
	}

	// Refuse to go on rather than use a folder that can't be moved.
	os.Mkdir(dir, 0o700)
	held, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(held)
	if _, err := moveAsideUnless(dir, trustedHandle); err == nil {
		t.Fatal("a folder held open was used")
	}
}

// This test process is an ordinary user, and its temp folders are what such a
// user would prepare.
func TestRealOwnerCheckDoesNotTrustAnOrdinaryUser(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("an elevated process's folders may belong to Administrators")
	}
	if trustedOwner(t.TempDir()) {
		t.Fatal("a folder made by an ordinary user counts as trusted")
	}
	if trustedOwner(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("an unreadable owner counts as trusted")
	}
	if !trustedOwner(os.Getenv("SystemRoot")+`\System32\drivers`) && !trustedOwner(os.Getenv("ProgramData")) {
		t.Log("no system folder with a SYSTEM or Administrators owner to compare with")
	}
}

// A folder is created with its final permissions, not opened up first and
// locked afterwards: nothing from the folder above gets in.
func TestNewFolderIsLockedFromTheStart(t *testing.T) {
	keepOwner(t)
	above := t.TempDir()
	if err := applyFileSDDL(above, sddlForTest(t)+"(A;OICI;FA;;;WD)"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(above, "ProIdentity")
	if err := makeDir(dir, sddlForTest(t)); err != nil {
		t.Fatal(err)
	}
	got := daclOf(t, dir)
	if !strings.HasPrefix(got, "D:P") || strings.Contains(got, ";;;WD)") {
		t.Fatalf("new folder is open to others: %s", got)
	}
	if err := makeDir(dir, sddlForTest(t)); !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Fatalf("an existing folder: %v", err)
	}
}

// raceForFolder makes another program create the folder just before this
// service does, the first n times.
func raceForFolder(t *testing.T, n int) (made *int) {
	t.Helper()
	made = new(int)
	orig := makeDir
	makeDir = func(dir, sddl string) error {
		if *made < n {
			if err := os.Mkdir(dir, 0o700); err == nil {
				*made++
				os.WriteFile(filepath.Join(dir, "planted.txt"), nil, 0o600)
			}
		}
		return orig(dir, sddl)
	}
	t.Cleanup(func() { makeDir = orig })
	return made
}

func TestFolderCreatedByAnotherProgramInBetweenIsNotUsed(t *testing.T) {
	keepOwner(t)
	trustUnless(t, func(string) bool { return true })
	root := t.TempDir()
	dir := filepath.Join(root, "ProIdentity")
	made := raceForFolder(t, 3)
	if _, err := claimDir(dir, sddlForTest(t), trustedHandle); err != nil {
		t.Fatal(err)
	}
	if *made != 3 {
		t.Fatalf("the other program was first %d times, want 3", *made)
	}
	if _, err := os.Stat(filepath.Join(dir, "planted.txt")); !os.IsNotExist(err) {
		t.Fatal("the other program's folder is in use")
	}
	if got := daclOf(t, dir); !strings.HasPrefix(got, "D:P") {
		t.Fatalf("not locked: %s", got)
	}
	aside, _ := filepath.Glob(dir + untrustedMark + "*")
	if len(aside) != 3 {
		t.Fatalf("moved aside: %v", aside)
	}
}

func TestClaimGivesUpWhenAnotherProgramKeepsWinning(t *testing.T) {
	keepOwner(t)
	trustUnless(t, func(string) bool { return true })
	dir := filepath.Join(t.TempDir(), "ProIdentity")
	raceForFolder(t, 1000)
	for _, ours := range []func(windows.Handle) bool{trustedHandle, noFolder} {
		if _, err := claimDir(dir, sddlForTest(t), ours); err == nil {
			t.Fatal("reported a folder it never made")
		}
	}
}

// A junction in place of the folder is replaced, and what it points to is left
// alone, whoever owns that.
func TestClaimReplacesAJunction(t *testing.T) {
	keepOwner(t)
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	os.Mkdir(outside, 0o700)
	before := daclOf(t, outside)
	dir := filepath.Join(root, "ProIdentity")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if adopted, err := adoptDir(dir, sddlForTest(t), anyFolder); adopted || err != nil {
		t.Fatalf("junction adopted: %v %v", adopted, err)
	}
	if _, err := claimDir(dir, sddlForTest(t), trustedHandle); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		t.Fatalf("not a real folder: %v %v", fi, err)
	}
	if daclOf(t, outside) != before {
		t.Fatal("permissions changed behind the junction")
	}
}

// A handle its maker holds outlives any new permissions, so what someone else
// put inside isn't kept in place either.
func TestLockTreeMovesAsideWhatOthersMade(t *testing.T) {
	keepOwner(t)
	root := filepath.Join(t.TempDir(), "root")
	users := filepath.Join(root, "users")
	mine := filepath.Join(root, "mine.json")
	planted := filepath.Join(root, "planted.json")
	os.MkdirAll(users, 0o700)
	os.WriteFile(filepath.Join(users, "inside.json"), nil, 0o600)
	os.WriteFile(mine, []byte("x"), 0o600)
	os.WriteFile(planted, nil, 0o600)
	trustUnless(t, func(path string) bool {
		return strings.Contains(path, `\users`) || strings.Contains(path, "planted")
	})

	for start := 1; start <= 2; start++ { // the second start leaves them as they are
		if err := lockTree(root, sddlForTest(t)); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(mine); err != nil || string(data) != "x" {
			t.Fatalf("this service's own file: %q %v", data, err)
		}
		for _, p := range []string{users, planted} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("start %d: %s still in place: %v", start, p, err)
			}
			if aside, _ := filepath.Glob(p + untrustedMark + "*"); len(aside) != 1 {
				t.Fatalf("start %d: %s moved to %v", start, p, aside)
			}
		}
	}

	os.Mkdir(users, 0o700)
	held, err := windows.CreateFile(windows.StringToUTF16Ptr(users), windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(held)
	if err := lockTree(root, sddlForTest(t)); err == nil {
		t.Fatal("someone else's folder that can't be moved was accepted")
	}
}

// The whole tree on a new computer, and with folders another user prepared.
func TestStorageTreeIsLockedWhateverWasThere(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		parent := testTree(t)
		storage := filepath.Join(parent, "tunnels")
		if prepared {
			for _, dir := range []string{storage, filepath.Join(parent, "logs"), filepath.Join(parent, "run")} {
				os.MkdirAll(dir, 0o700)
				os.WriteFile(filepath.Join(dir, "planted.txt"), nil, 0o600)
			}
			// Only the parent is this service's: an old version left it open to users.
			installerReplacedAnEarlierVersion(t)
			trustUnless(t, func(path string) bool {
				rel := path[strings.LastIndex(path, `ProIdentity`)+len(`ProIdentity`):]
				return strings.Contains(path, untrustedMark) || rel == `\tunnels` || rel == `\logs` || rel == `\run`
			})
			// What it creates itself must not count as foreign.
			orig, made := makeDir, map[string]bool{}
			makeDir = func(dir, sddl string) error {
				err := orig(dir, sddl)
				if err == nil {
					made[dir] = true
				}
				return err
			}
			foreign := trustedHandle
			trustedHandle = func(h windows.Handle) bool {
				buf := make([]uint16, 1024)
				n, _ := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
				return made[strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)] || foreign(h)
			}
			t.Cleanup(func() { makeDir = orig })
		}
		if err := hardenStorageACL(storage); err != nil {
			t.Fatalf("prepared=%v: %v", prepared, err)
		}
		for _, name := range []string{"tunnels", "updates", "run"} {
			dir := filepath.Join(parent, name)
			if got := daclOf(t, dir); !strings.HasPrefix(got, "D:P") || strings.Contains(got, ";;;WD)") {
				t.Errorf("prepared=%v: %s is not private: %s", prepared, name, got)
			}
		}
		if entries, err := os.ReadDir(filepath.Join(parent, "logs")); err != nil || len(entries) != 0 {
			t.Errorf("prepared=%v: logs: %v %v", prepared, entries, err)
		}
		if entries, _ := os.ReadDir(storage); len(entries) != 0 {
			t.Errorf("prepared=%v: planted files in use: %v", prepared, entries)
		}
	}
}

// A user can rename a folder of SYSTEM's that users have full control of to the
// service's path, and keep a handle to it. Its owner looks right.
func TestFolderRenamedIntoPlaceBeforeTheFirstInstallIsNotUsed(t *testing.T) {
	parent := testTree(t) // every owner counts as trusted
	storage := filepath.Join(parent, "tunnels")
	for _, dir := range []string{storage, filepath.Join(parent, "updates")} {
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, "planted.txt"), nil, 0o600)
	}
	kept, err := openNoFollow(parent, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(kept)

	if err := hardenStorageACL(storage); err != nil {
		t.Fatal(err)
	}
	everyone, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	dacl, _, _ := everyone.DACL()
	if err := windows.SetSecurityInfo(kept, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if got := daclOf(t, parent); strings.Contains(got, "FA;;;WD)") {
		t.Fatalf("the handle opens the folder in use: %s", got)
	}
	for _, name := range []string{"tunnels", "updates"} {
		if entries, err := os.ReadDir(filepath.Join(parent, name)); err != nil || len(entries) != 0 {
			t.Errorf("%s: %v %v", name, entries, err)
		}
	}

	// From now on it's known to be the service's own, and stays.
	mine := filepath.Join(storage, "mine.json")
	os.WriteFile(mine, []byte("x"), 0o600)
	if err := hardenStorageACL(storage); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(mine); err != nil || string(data) != "x" {
		t.Fatalf("lost at the next start: %q %v", data, err)
	}
	if aside, _ := filepath.Glob(parent + untrustedMark + "*"); len(aside) != 1 {
		t.Fatalf("moved aside: %v", aside)
	}
}

// Not knowing whose folder it is must neither use it nor move it aside.
func TestDataFolderIsLeftAloneIfTheRegistryCannotBeRead(t *testing.T) {
	parent := testTree(t)
	os.MkdirAll(parent, 0o700)
	installRoot = registry.Key(0)
	if err := hardenStorageACL(filepath.Join(parent, "tunnels")); err == nil {
		t.Fatal("went on")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("changed: %v %v", entries, err)
	}
}

// The installer and the service have to mean the same value: if they don't, an
// upgrade from 0.7.36 loses all tunnels.
func TestInstallerNotesAnUpgrade(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "installer", "Product.wxs"))
	if err != nil {
		t.Fatal(err)
	}
	var wix struct {
		Components []struct {
			Condition string `xml:"Condition,attr"`
			Registry  []struct {
				Root  string `xml:"Root,attr"`
				Key   string `xml:"Key,attr"`
				Name  string `xml:"Name,attr"`
				Type  string `xml:"Type,attr"`
				Value string `xml:"Value,attr"`
			} `xml:"RegistryValue"`
		} `xml:"Fragment>ComponentGroup>Component"`
	}
	if err := xml.Unmarshal(data, &wix); err != nil {
		t.Fatal(err)
	}
	for _, c := range wix.Components {
		for _, v := range c.Registry {
			if v.Root == "HKLM" && v.Key == installKey && v.Name == upgraded {
				if c.Condition != "WIX_UPGRADE_DETECTED" || v.Type != "integer" || v.Value != "1" {
					t.Fatalf("set to %s %s if %q", v.Type, v.Value, c.Condition)
				}
				return
			}
		}
	}
	t.Fatalf("Product.wxs doesn't set %s in %s", upgraded, installKey)
}

// A name that would be too long with the rest added must not keep the service
// from starting.
func TestAnEntryWithALongNameIsMovedAside(t *testing.T) {
	keepOwner(t)
	root := filepath.Join(t.TempDir(), "root")
	os.Mkdir(root, 0o700)
	for _, name := range []string{strings.Repeat("a", 240), strings.Repeat("\U0001F512", 120)} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trustUnless(t, func(path string) bool { return filepath.Base(path) != "root" })
	if err := lockTree(root, sddlForTest(t)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 2 || !strings.Contains(entries[0].Name(), untrustedMark) || !strings.Contains(entries[1].Name(), untrustedMark) {
		t.Fatalf("not moved aside: %v", entries)
	}
}

// An update keeps what an earlier version stored.
func TestStorageTreeKeepsExistingTunnelsAndSettings(t *testing.T) {
	parent := testTree(t)
	installerReplacedAnEarlierVersion(t)
	storage := filepath.Join(parent, "tunnels")
	files := []string{
		filepath.Join(storage, "old.json"),
		filepath.Join(storage, "users", "S-1-5-21-1", "a.json"),
		filepath.Join(parent, "updates", prefsFile),
		filepath.Join(parent, "logs", "openvpn-1.log"),
	}
	for _, f := range files {
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, []byte(f), 0o600)
	}
	for start := 0; start < 2; start++ {
		if err := hardenStorageACL(storage); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if data, err := os.ReadFile(f); err != nil || string(data) != f {
				t.Errorf("%s: %q %v", f, data, err)
			}
		}
	}
	if left, _ := filepath.Glob(parent + `*` + untrustedMark + `*`); len(left) != 0 {
		t.Errorf("moved aside: %v", left)
	}
}

// Saving a personal tunnel must not open the users' folder to everyone.
func TestSavingATunnelLeavesTheUsersFolderPrivate(t *testing.T) {
	parent := testTree(t)
	storage := filepath.Join(parent, "tunnels")
	m, err := NewTunnelManager(storage, nil)
	if err != nil {
		t.Fatal(err)
	}
	user := ipc.Principal{Platform: "test", UserID: "S-1-5-21-1"}
	if err := m.SetEncryptionKey(user, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	info, err := m.ImportTunnel(user, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(storage, "users")
	for _, p := range []string{users, filepath.Join(users, user.UserID), filepath.Join(users, user.UserID, info.ID+".json")} {
		if got := daclOf(t, p); strings.Contains(got, ";;;WD)") {
			t.Errorf("%s is readable by others: %s", p, got)
		}
	}
	if entries, _ := os.ReadDir(users); len(entries) != 1 {
		t.Errorf("unexpected folders next to the user's: %v", entries)
	}
}

// The note is about one folder. After an admin deleted that one, somebody else's at
// its path isn't trusted, whatever its owner.
func TestNoteDoesNotVouchForAnotherFolder(t *testing.T) {
	parent := testTree(t) // every owner counts as trusted
	storage := filepath.Join(parent, "tunnels")
	installerReplacedAnEarlierVersion(t) // stays in the registry, but counts only once
	os.MkdirAll(parent, 0o700)
	startService(t, storage)
	if left := movedAside(t, parent); len(left) != 0 {
		t.Fatalf("an upgrade moved the folder: %v", left)
	}

	if err := os.RemoveAll(parent); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(filepath.Dir(parent), "of SYSTEM")
	os.MkdirAll(filepath.Join(theirs, "updates"), 0o700)
	os.WriteFile(filepath.Join(theirs, "updates", "planted.txt"), nil, 0o600)
	if err := os.Rename(theirs, parent); err != nil {
		t.Fatal(err)
	}
	startService(t, storage)
	if entries, err := os.ReadDir(filepath.Join(parent, "updates")); err != nil || len(entries) != 0 {
		t.Fatalf("the other folder is in use: %v %v", entries, err)
	}
	if left := movedAside(t, parent); len(left) != 1 {
		t.Fatalf("moved aside: %v", left)
	}
}

// A 1 from a version before the identity was noted counts once.
func TestOldNoteIsReplacedByTheIdentity(t *testing.T) {
	parent := testTree(t)
	storage := filepath.Join(parent, "tunnels")
	saveTunnel(t, storage, "corp")
	key := openInstallKey(t)
	if err := key.SetDWordValue(ownFolder, 1); err != nil {
		t.Fatal(err)
	}
	for start := 1; start <= 2; start++ {
		if _, names := startService(t, storage); len(names) != 1 {
			t.Fatalf("start %d: tunnels: %v", start, names)
		}
		if id, _, err := key.GetStringValue(ownFolder); err != nil || len(id) != len("00000000-0000000000000000") {
			t.Fatalf("start %d: note: %q %v", start, id, err)
		}
	}
	if left := movedAside(t, parent); len(left) != 0 {
		t.Fatalf("moved aside: %v", left)
	}
}

// Uninstalling removes what the installer wrote, but neither the folder nor the
// note. The next installation goes on with the same folder.
func TestReinstallKeepsTheFolder(t *testing.T) {
	parent := testTree(t)
	installerReplacedAnEarlierVersion(t)
	storage := filepath.Join(parent, "tunnels")
	saveTunnel(t, storage, "corp")
	if err := openInstallKey(t).DeleteValue(upgraded); err != nil {
		t.Fatal(err)
	}
	if _, names := startService(t, storage); len(names) != 1 {
		t.Fatalf("tunnels: %v", names)
	}
	if left := movedAside(t, parent); len(left) != 0 {
		t.Fatalf("moved aside: %v", left)
	}
}

// Restored from a backup, or on another disk, it's another folder with the same
// content. That isn't used, but the tunnels are still there.
func TestRestoredBackupKeepsSavedTunnels(t *testing.T) {
	parent := testTree(t)
	storage := filepath.Join(parent, "tunnels")
	saveTunnel(t, storage, "corp")
	backup := filepath.Join(filepath.Dir(parent), "backup")
	if err := os.CopyFS(backup, os.DirFS(parent)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, parent); err != nil {
		t.Fatal(err)
	}
	for start := 1; start <= 2; start++ {
		if _, names := startService(t, storage); len(names) != 1 || names[0] != "corp" {
			t.Fatalf("start %d: tunnels: %v", start, names)
		}
		if left := movedAside(t, parent); len(left) != 1 {
			t.Fatalf("start %d: moved aside: %v", start, left)
		}
	}
}
