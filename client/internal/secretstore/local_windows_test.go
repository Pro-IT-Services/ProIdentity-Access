package secretstore

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The own key of the app on a computer lies in the local part of the profile, and goes with everything else when somebody uninstalls.
func TestLocalSecret(t *testing.T) {
	roaming, local := t.TempDir(), t.TempDir()
	t.Setenv("APPDATA", roaming)
	t.Setenv("LOCALAPPDATA", local)
	name := LocalPrefix + "0123"
	if err := Put(name, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(local, "ProIdentity", "secrets", name+".bin")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(roaming, "ProIdentity")); !os.IsNotExist(err) {
		t.Error("something of it lies in the part that is copied:", err)
	}
	if b, err := Get(name); err != nil || string(b) != "secret" {
		t.Error(string(b), err)
	}
	if list, err := Names(); err != nil || !slices.Contains(list, name) {
		t.Error(list, err)
	}
	if err := Delete(name); err != nil {
		t.Error(err)
	}
}
