//go:build windows

package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"wg-client/internal/ipc"
)

var (
	copyUser = ipc.Principal{Platform: "test", UserID: "S-1-5-21-1-2-3-1001"}
	copyKey  = []byte("0123456789abcdef0123456789abcdef")
)

// startService does what the service does at its start, and signs in the user's
// app. It returns the names of the user's tunnels.
func startService(t *testing.T, storage string) (*TunnelManager, []string) {
	t.Helper()
	m, err := NewTunnelManager(storage, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEncryptionKey(copyUser, copyKey); err != nil {
		t.Fatal(err)
	}
	list, err := m.ListTunnels(copyUser)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, info := range list {
		names = append(names, info.Name)
	}
	return m, names
}

func saveTunnel(t *testing.T, storage, name string) (path string) {
	t.Helper()
	m, _ := startService(t, storage)
	info, err := m.ImportTunnel(copyUser, name, testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(storage, "users", copyUser.UserID, info.ID+".json")
}

func openInstallKey(t *testing.T) registry.Key {
	t.Helper()
	key, _, err := registry.CreateKey(installRoot, installKey, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { key.Close() })
	return key
}

func movedAside(t *testing.T, parent string) []string {
	t.Helper()
	list, err := filepath.Glob(parent + untrustedMark + "*")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// Uninstalling a version that left no note and then installing this one: the data
// folder is moved aside, but nobody loses a tunnel, and an admin can read why.
func TestInstallAfterAnUninstallKeepsSavedTunnels(t *testing.T) {
	parent := testTree(t)
	events := testEvents(t)
	storage := filepath.Join(parent, "tunnels")
	saved := saveTunnel(t, storage, "corp")
	if err := openInstallKey(t).DeleteValue(ownFolder); err != nil {
		t.Fatal(err)
	}

	m, names := startService(t, storage)
	if len(names) != 1 || names[0] != "corp" {
		t.Fatalf("tunnels after the installation: %v", names)
	}
	aside := movedAside(t, parent)
	if len(aside) != 1 {
		t.Fatalf("moved aside: %v", aside)
	}
	if len(*events) != 1 || !strings.Contains((*events)[0], aside[0]) || !strings.Contains((*events)[0], "copied from it: 1. Not copied: 0.") {
		t.Fatalf("event log: %q", *events)
	}
	// It has the rights of the new folder, none of its own.
	if got := daclOf(t, saved); strings.Contains(got, "D:P") || strings.Contains(got, ";;;WD)") {
		t.Fatalf("rights of the copy: %s", got)
	}

	// Copied once: what the user deletes stays deleted.
	list, _ := m.ListTunnels(copyUser)
	if err := m.DeleteTunnel(copyUser, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, names := startService(t, storage); len(names) != 0 {
		t.Fatalf("back after the next start: %v", names)
	}
	if len(movedAside(t, parent)) != 1 || len(*events) != 1 {
		t.Fatalf("moved again: %v, %q", movedAside(t, parent), *events)
	}
}

// The folder may be a stranger's. Only what this service could have saved itself
// is taken from it.
func TestOnlyTunnelsSavedByTheServiceAreCopied(t *testing.T) {
	keepOwner(t)
	root := t.TempDir()
	old, storage := filepath.Join(root, "old"), filepath.Join(root, "new", "tunnels")
	users := filepath.Join(old, "tunnels", "users")
	mine := filepath.Join(users, copyUser.UserID)
	outside := filepath.Join(root, "outside")
	for _, dir := range []string{mine, outside, storage} {
		os.MkdirAll(dir, 0o700)
	}
	encrypted, err := encryptAES256GCM(copyKey, []byte(strings.Repeat(`{"id":"x"}`, 20)))
	if err != nil {
		t.Fatal(err)
	}
	encrypted[0], encrypted[1] = '{', 0x80 // by chance, encrypted data can start like JSON
	put := func(dir, name string, data []byte) string {
		t.Helper()
		os.MkdirAll(dir, 0o700)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	name := func() string { return uuid.New().String() + ".json" }

	good := name()
	put(mine, good, encrypted)
	azureAD := "S-1-12-1-1-2-3-4"
	put(filepath.Join(users, azureAD), good, encrypted)

	plain := `{"id":"x","name":"planted","interface":{},"peers":[]}`
	bad := map[string]string{}
	bad["plaintext"] = put(mine, name(), []byte(plain))
	bad["plaintext after a byte order mark"] = put(mine, name(), []byte("\ufeff"+plain))
	bad["a nonce and nothing else"] = put(mine, name(), encrypted[:28])
	bad["another extension"] = put(mine, uuid.New().String()+".conf", encrypted)
	bad["not a tunnel ID"] = put(mine, "corp.json", encrypted)
	bad["an ID in another form"] = put(mine, "{"+uuid.New().String()+"}.json", encrypted)
	bad["someone else's"] = put(mine, name(), encrypted)
	foreign := filepath.Base(bad["someone else's"])
	trustUnless(t, func(path string) bool { return filepath.Base(path) == foreign })
	bad["too large"] = put(mine, name(), append(encrypted, make([]byte, maxTunnelFile)...))
	bad["a folder"] = filepath.Join(mine, name())
	os.Mkdir(bad["a folder"], 0o700)
	bad["a second name of another file"] = filepath.Join(mine, name())
	if err := os.Link(put(outside, "linked", encrypted), bad["a second name of another file"]); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(mine, name())
	if err := os.Symlink(put(outside, "target", encrypted), symlink); err == nil { // needs a privilege
		bad["a symbolic link"] = symlink
	}
	bad["a folder that isn't a SID"] = put(filepath.Join(users, "BA"), name(), encrypted)
	junction := "S-1-5-21-1-2-3-1002"
	put(outside, good, encrypted)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(users, junction), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	bad["behind a junction"] = filepath.Join(users, junction, good)

	// Left by versions up to 0.7.36. Not tunnels, so not counted as missing.
	os.Mkdir(filepath.Join(users, "run"), 0o700)
	os.Mkdir(filepath.Join(users, "updates"), 0o700)

	copied, left, err := copySavedTunnels(old, storage)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	filepath.WalkDir(storage, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(filepath.Join(storage, "users"), path)
			got = append(got, rel)
		}
		return nil
	})
	want := map[string]bool{filepath.Join(copyUser.UserID, good): true, filepath.Join(azureAD, good): true}
	for _, rel := range got {
		if want[rel] {
			delete(want, rel)
			continue
		}
		what := "?"
		for k, path := range bad {
			if strings.HasSuffix(path, rel) {
				what = k
			}
		}
		t.Errorf("copied %s: %s", what, rel)
	}
	if len(want) != 0 {
		t.Errorf("not copied: %v", want)
	}
	if copied != 2 || left != len(bad) {
		t.Errorf("copied %d, left %d, want 2 and %d", copied, left, len(bad))
	}
	for what, path := range bad {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s is gone from the old folder: %v", what, err)
		}
	}
}

// A junction in place of any folder on the way leads nowhere.
func TestTunnelsAreNotCopiedThroughAJunction(t *testing.T) {
	keepOwner(t)
	for _, link := range []string{"", "tunnels", `tunnels\users`} {
		root := t.TempDir()
		old, outside, storage := filepath.Join(root, "old"), filepath.Join(root, "outside"), filepath.Join(root, "new", "tunnels")
		data, _ := encryptAES256GCM(copyKey, make([]byte, 100))
		data[0] = 0x80
		tunnel := filepath.Join(outside, "tunnels", "users", copyUser.UserID, uuid.New().String()+".json")
		os.MkdirAll(filepath.Dir(tunnel), 0o700)
		os.MkdirAll(filepath.Dir(filepath.Join(old, link)), 0o700)
		if err := os.WriteFile(tunnel, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(old, link), filepath.Join(outside, link)).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}
		if copied, _, err := copySavedTunnels(old, storage); copied != 0 || err == nil {
			t.Errorf("junction at %q: copied %d, %v", link, copied, err)
		}
	}
}

func TestCopyingTunnelsHasLimits(t *testing.T) {
	keepOwner(t)
	n, d := maxCopied, maxCopyTime
	defer func() { maxCopied, maxCopyTime = n, d }()
	old := t.TempDir()
	for _, user := range []string{"S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"} {
		dir := filepath.Join(old, "tunnels", "users", user)
		os.MkdirAll(dir, 0o700)
		for range 3 {
			data, _ := encryptAES256GCM(copyKey, make([]byte, 100))
			data[0] = 0x80
			os.WriteFile(filepath.Join(dir, uuid.New().String()+".json"), data, 0o600)
		}
	}
	for _, c := range []struct {
		n    int
		d    time.Duration
		want int
	}{{1000, time.Minute, 6}, {4, time.Minute, 4}, {1000, -1, 0}} {
		maxCopied, maxCopyTime = c.n, c.d
		copied, _, err := copySavedTunnels(old, filepath.Join(t.TempDir(), "tunnels"))
		if copied != c.want || (err != nil) != (c.want < 6) {
			t.Errorf("at most %d in %s: copied %d, %v", c.n, c.d, copied, err)
		}
	}
	// Also when a single user has more: the rest must not go missing unnoticed.
	maxCopied, maxCopyTime = 2, time.Minute
	os.RemoveAll(filepath.Join(old, "tunnels", "users", "S-1-5-21-1-2-3-1002"))
	if copied, _, err := copySavedTunnels(old, filepath.Join(t.TempDir(), "tunnels")); copied != 2 || err == nil {
		t.Errorf("one user with more than the limit: copied %d, %v", copied, err)
	}
}

// Users know their own key, so they can plant a tunnel for themselves. Its ID must
// not lead the service, which deletes by ID, to a file somewhere else.
func TestPlantedTunnelCannotDeleteOtherFiles(t *testing.T) {
	keepOwner(t)
	root := t.TempDir()
	other := filepath.Join(root, "Other", "settings.json")
	os.MkdirAll(filepath.Dir(other), 0o700)
	os.WriteFile(other, []byte("{}"), 0o600)

	old := filepath.Join(root, "old")
	dir := filepath.Join(old, "tunnels", "users", copyUser.UserID)
	os.MkdirAll(dir, 0o700)
	id := `..\..\..\..\Other\settings`
	plain, _ := json.Marshal(persistedTunnel{ID: id, OwnerID: copyUser.UserID, Name: "planted"})
	data := []byte("text")
	for utf8.Valid(data) {
		data, _ = encryptAES256GCM(copyKey, plain)
	}
	os.WriteFile(filepath.Join(dir, uuid.New().String()+".json"), data, 0o600)

	storage := filepath.Join(root, "new", "tunnels")
	if copied, left, err := copySavedTunnels(old, storage); copied != 1 {
		t.Fatalf("copied %d, left %d, %v", copied, left, err) // it can't be told apart here
	}
	m, err := NewTunnelManager(storage, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEncryptionKey(copyUser, copyKey); err != nil {
		t.Fatal(err)
	}
	if list, _ := m.ListTunnels(copyUser); len(list) != 0 {
		t.Errorf("the planted tunnel was loaded: %v", list)
	}
	_ = m.DeleteTunnel(copyUser, id)
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file outside the folder is gone: %v", err)
	}
}

// A program with an oplock on a file is asked to let go before others can open it.
// One that never answers must not keep the service from starting.
func TestCopyingDoesNotWaitForAnOplock(t *testing.T) {
	keepOwner(t)
	old := t.TempDir()
	dir := filepath.Join(old, "tunnels", "users", copyUser.UserID)
	os.MkdirAll(dir, 0o700)
	held := filepath.Join(dir, uuid.New().String()+".json")
	os.WriteFile(held, make([]byte, 100), 0o600)
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(held), windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	const fsctlRequestOplockLevel1 = 0x90000
	var ov windows.Overlapped
	if err := windows.DeviceIoControl(h, fsctlRequestOplockLevel1, nil, 0, nil, 0, nil, &ov); !errors.Is(err, windows.ERROR_IO_PENDING) {
		windows.CloseHandle(h)
		t.Skipf("no oplock here: %v", err)
	}

	done := make(chan int)
	go func() {
		copied, left, _ := copySavedTunnels(old, filepath.Join(t.TempDir(), "tunnels"))
		done <- copied*10 + left
	}()
	select {
	case got := <-done:
		windows.CloseHandle(h)
		if got != 1 {
			t.Fatalf("copied %d, left %d", got/10, got%10)
		}
	case <-time.After(10 * time.Second):
		windows.CloseHandle(h) // lets the copy go on
		<-done
		t.Fatal("waited for the other program")
	}
}

// Stopped, or failed, after moving the folder and before copying: the next start
// still copies, from the folder that had the tunnels.
func TestTunnelsAreCopiedAfterAnInterruptedStart(t *testing.T) {
	for _, noted := range []bool{true, false} {
		parent := testTree(t)
		events := testEvents(t)
		storage := filepath.Join(parent, "tunnels")
		saveTunnel(t, storage, "corp")
		if err := openInstallKey(t).DeleteValue(ownFolder); err != nil {
			t.Fatal(err)
		}

		orig := makeDir
		makeDir = func(dir, sddl string) error {
			if err := orig(dir, sddl); err != nil {
				return err
			}
			if noted == (dir == storage) { // before or after the new folder is noted
				return windows.ERROR_DISK_FULL
			}
			return nil
		}
		if _, err := NewTunnelManager(storage, nil); !errors.Is(err, windows.ERROR_DISK_FULL) {
			t.Fatalf("noted=%v: %v", noted, err)
		}
		makeDir = orig

		if _, names := startService(t, storage); len(names) != 1 || names[0] != "corp" {
			t.Errorf("noted=%v: tunnels after the second start: %v", noted, names)
		}
		if len(*events) != 1 {
			t.Errorf("noted=%v: event log: %q", noted, *events)
		}
	}
}

// Nothing in the old folder, and nothing about copying, keeps the service from
// starting.
func TestServiceStartsIfTunnelsCannotBeCopied(t *testing.T) {
	parent := testTree(t)
	events := testEvents(t)
	storage := filepath.Join(parent, "tunnels")
	os.MkdirAll(parent, 0o700)
	os.WriteFile(storage, []byte("a file, not a folder"), 0o600)
	if _, names := startService(t, storage); len(names) != 0 {
		t.Fatalf("tunnels: %v", names)
	}
	if len(*events) != 1 || !strings.Contains((*events)[0], "ended early") {
		t.Fatalf("event log: %q", *events)
	}
}
