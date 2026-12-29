package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wg-client/internal/ipc"
)

const testWireGuardConfig = `[Interface]
PrivateKey = test-private-key
Address = 10.0.0.2/32

[Peer]
PublicKey = test-public-key
AllowedIPs = 0.0.0.0/0
`

func TestImportTunnelRequiresEncryptionKeyBeforePersisting(t *testing.T) {
	dir := t.TempDir()
	m, err := NewTunnelManager(dir, nil)
	if err != nil {
		t.Fatalf("NewTunnelManager() error = %v", err)
	}

	principal := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	if _, err := m.ImportTunnel(principal, "corp", testWireGuardConfig); err == nil {
		t.Fatal("ImportTunnel() succeeded without encryption key")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ImportTunnel() wrote files without encryption key: %#v", entries)
	}
}

func TestImportTunnelPersistsEncryptedConfigWhenKeyIsSet(t *testing.T) {
	dir := t.TempDir()
	m, err := NewTunnelManager(dir, nil)
	if err != nil {
		t.Fatalf("NewTunnelManager() error = %v", err)
	}
	principal := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	if err := m.SetEncryptionKey(principal, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatalf("SetEncryptionKey() error = %v", err)
	}

	info, err := m.ImportTunnel(principal, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatalf("ImportTunnel() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "users", "user-a", info.ID+".json"))
	if err != nil {
		t.Fatalf("ReadFile(persisted config) error = %v", err)
	}
	if json.Valid(data) || strings.Contains(string(data), "test-private-key") { // its random first byte can be a "{"
		t.Fatalf("persisted config is plaintext: %q", string(data))
	}
}

// Encrypted data starts with random bytes, so one tunnel in 256 starts like JSON.
func TestEncryptedTunnelThatStartsLikeJSONIsLoaded(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	data := []byte{0}
	for data[0] != '{' {
		var err error
		if data, err = encryptAES256GCM(key, []byte(`{"id":"t1","name":"corp"}`)); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "users", "user-a", "t1.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewTunnelManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	user := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	if err := m.SetEncryptionKey(user, key); err != nil {
		t.Fatal(err)
	}
	if list, _ := m.ListTunnels(user); len(list) != 1 || list[0].Name != "corp" {
		t.Fatalf("tunnels: %v", list)
	}
}

func TestTunnelOperationsAreIsolatedByOwner(t *testing.T) {
	dir := t.TempDir()
	m, err := NewTunnelManager(dir, nil)
	if err != nil {
		t.Fatalf("NewTunnelManager() error = %v", err)
	}
	ownerA := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	ownerB := ipc.Principal{Platform: "test", UserID: "user-b", Username: "user-b"}
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := m.SetEncryptionKey(ownerA, key); err != nil {
		t.Fatalf("SetEncryptionKey(ownerA) error = %v", err)
	}
	if err := m.SetEncryptionKey(ownerB, key); err != nil {
		t.Fatalf("SetEncryptionKey(ownerB) error = %v", err)
	}

	info, err := m.ImportTunnel(ownerA, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatalf("ImportTunnel(ownerA) error = %v", err)
	}
	if info.OwnerID != ownerA.UserID {
		t.Fatalf("ImportTunnel() owner = %q, want %q", info.OwnerID, ownerA.UserID)
	}

	listA, err := m.ListTunnels(ownerA)
	if err != nil {
		t.Fatalf("ListTunnels(ownerA) error = %v", err)
	}
	if len(listA) != 1 {
		t.Fatalf("ListTunnels(ownerA) len = %d, want 1", len(listA))
	}
	listB, err := m.ListTunnels(ownerB)
	if err != nil {
		t.Fatalf("ListTunnels(ownerB) error = %v", err)
	}
	if len(listB) != 0 {
		t.Fatalf("ListTunnels(ownerB) len = %d, want 0", len(listB))
	}
	if err := m.DeleteTunnel(ownerB, info.ID); err == nil {
		t.Fatal("DeleteTunnel(ownerB) deleted ownerA tunnel")
	}
	if err := m.DeleteTunnel(ownerA, info.ID); err != nil {
		t.Fatalf("DeleteTunnel(ownerA) error = %v", err)
	}
}

// The app exports a saved tunnel to put it on the person's other devices. It has
// the private key, so nobody else gets it, and a VPN session's never leaves.
func TestExportTunnel(t *testing.T) {
	m, err := NewTunnelManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ownerA := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	ownerB := ipc.Principal{Platform: "test", UserID: "user-b", Username: "user-b"}
	if err := m.SetEncryptionKey(ownerA, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	saved, err := m.ImportTunnel(ownerA, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.ExportTunnel(ownerA, saved.ID)
	if err != nil || got.Name != "corp" || got.ConfigContent != testWireGuardConfig {
		t.Fatalf("ExportTunnel() = %+v, %v", got, err)
	}
	if got, err := m.ExportTunnel(ownerB, saved.ID); err == nil {
		t.Fatalf("another user got the tunnel: %+v", got)
	}
	session, err := m.ImportEphemeralTunnel(ownerA, "session", testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.ExportTunnel(ownerA, session.ID); err == nil {
		t.Fatalf("a session's keys left the service: %+v", got)
	}
}

// The person may delete the file once the import says that it worked. The profile
// must not be gone then after the next start of the service.
func TestImportTunnelThatCannotBeSavedFails(t *testing.T) {
	dir := t.TempDir()
	changed := 0
	m, err := NewTunnelManager(dir, func(ipc.Event) { changed++ })
	if err != nil {
		t.Fatal(err)
	}
	user := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	if err := m.SetEncryptionKey(user, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	// A file where the user's folder has to be.
	if err := os.WriteFile(filepath.Join(dir, "users"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := m.ImportTunnel(user, "corp", testWireGuardConfig); err != ipc.ErrNotSaved {
		t.Fatalf("ImportTunnel() = %+v, %v", info, err)
	}
	if list, _ := m.ListTunnels(user); len(list) != 0 || changed != 0 {
		t.Fatalf("half imported: %+v, %d events", list, changed)
	}
}

// The person must not believe that a profile is gone when its file, with the private
// key, brings it back at the next start.
func TestTunnelThatCannotBeDeletedStays(t *testing.T) {
	dir := t.TempDir()
	user := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	start := func() (*TunnelManager, []ipc.TunnelInfo) {
		t.Helper()
		m, err := NewTunnelManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetEncryptionKey(user, []byte("0123456789abcdef0123456789abcdef")); err != nil {
			t.Fatal(err)
		}
		list, _ := m.ListTunnels(user)
		return m, list
	}
	// The user's own folder, and the one of an old version, where a file stays when it
	// couldn't be moved.
	for _, folder := range []string{filepath.Join(dir, "users", "user-a"), dir} {
		m, _ := start()
		info, err := m.ImportTunnel(user, "corp", testWireGuardConfig)
		if err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(filepath.Join(dir, "users", "user-a", info.ID+".json"))
		if err != nil {
			t.Fatal(err)
		}
		// It can't be deleted: a folder with something in it has its name.
		file := filepath.Join(folder, info.ID+".json")
		_ = os.Remove(file)
		if err := os.MkdirAll(filepath.Join(file, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteTunnel(user, info.ID); err != ipc.ErrNotDeleted {
			t.Errorf("%s: %v", folder, err)
		}
		if list, _ := m.ListTunnels(user); len(list) != 1 {
			t.Errorf("%s: not on the list any more", folder)
		}
		if err := os.RemoveAll(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, saved, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteTunnel(user, info.ID); err != nil {
			t.Errorf("%s, trying again: %v", folder, err)
		}
		if _, list := start(); len(list) != 0 {
			t.Fatalf("%s: back after the next start", folder)
		}
	}
	// A file that is gone already holds up nothing.
	m, _ := start()
	info, err := m.ImportTunnel(user, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "users", "user-a", info.ID+".json")); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteTunnel(user, info.ID); err != nil {
		t.Errorf("no file: %v", err)
	}
	if list, _ := m.ListTunnels(user); len(list) != 0 {
		t.Error("no file: still on the list")
	}
}

// Nothing half-saved stays, and what was there before is still whole.
func TestFailedSaveLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	m, err := NewTunnelManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	user := ipc.Principal{Platform: "test", UserID: "user-a", Username: "user-a"}
	if err := m.SetEncryptionKey(user, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	info, err := m.ImportTunnel(user, "corp", testWireGuardConfig)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, "users", "user-a")
	names := func() (list []string) {
		entries, _ := os.ReadDir(folder)
		for _, e := range entries {
			list = append(list, e.Name())
		}
		return list
	}
	if got := names(); len(got) != 1 || got[0] != info.ID+".json" {
		t.Fatalf("after an import: %q", got)
	}
	cfg := m.tunnels[info.ID].Config
	saved, _ := os.ReadFile(filepath.Join(folder, info.ID+".json"))

	// It can't be written: a folder is in the way of the new file.
	if err := os.MkdirAll(filepath.Join(folder, info.ID+".json.tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.persistConfig(cfg); err == nil {
		t.Fatal("no error")
	}
	if now, _ := os.ReadFile(filepath.Join(folder, info.ID+".json")); len(saved) == 0 || string(now) != string(saved) {
		t.Fatal("the saved profile was changed")
	}

	// It is written and can't take its place.
	cfg.ID = "t2"
	if err := os.MkdirAll(filepath.Join(folder, "t2.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.persistConfig(cfg); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(folder, "t2.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("a part stays: %v", err)
	}
}
