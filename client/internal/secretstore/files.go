package secretstore

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// filesMu is held while a secret's file is open: Windows doesn't delete it then.
var filesMu sync.Mutex

// deletedMark is added to the name of a secret's file for a second, empty one if the
// secret was to be deleted while another program had its file open. From then on the
// secret counts as deleted, and deleting the file is tried again whenever it is looked for.
const deletedMark = ".deleted"

// isDeleted reports whether the secret in a file was deleted before, see deletedMark.
// Called with filesMu held.
func isDeleted(path string) bool {
	if _, err := os.Stat(path + deletedMark); err != nil {
		return false
	}
	if err := os.Remove(path); err == nil || os.IsNotExist(err) {
		_ = os.Remove(path + deletedMark)
	}
	return true
}

func secretDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ProIdentity", "secrets"), nil
}

// LocalPrefix begins the names of secrets that stay on this computer: on Windows they lie in the local part of the profile, which isn't copied to
// a file server or to other computers.
const LocalPrefix = "local-"

func localDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ProIdentity", "secrets"), nil
}

func secretPath(name string) (string, error) {
	dir, err := secretDir()
	if strings.HasPrefix(name, LocalPrefix) {
		dir, err = localDir()
	}
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, safeName(name)+".bin"), nil
}

func safeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	if b.Len() == 0 {
		return "secret"
	}
	return b.String()
}

func writeSecretFile(name string, data []byte) error {
	path, err := secretPath(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	filesMu.Lock()
	defer filesMu.Unlock()
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	if err := os.Remove(path + deletedMark); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readSecretFile(name string) ([]byte, error) {
	path, err := secretPath(name)
	if err != nil {
		return nil, err
	}
	filesMu.Lock()
	defer filesMu.Unlock()
	if isDeleted(path) {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, ErrNotFound
	}
	return data, err
}

func listSecretFiles() (names []string, err error) {
	filesMu.Lock()
	defer filesMu.Unlock()
	for _, where := range []func() (string, error){secretDir, localDir} {
		dir, err := where()
		if err != nil {
			return nil, err
		}
		files, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		for _, f := range files {
			if name, ok := strings.CutSuffix(f.Name(), ".bin"); ok && !isDeleted(filepath.Join(dir, f.Name())) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func deleteSecretFile(name string) error {
	path, err := secretPath(name)
	if err != nil {
		return err
	}
	filesMu.Lock()
	defer filesMu.Unlock()
	if isDeleted(path) {
		return nil
	}
	err = os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		_ = os.WriteFile(path+deletedMark, nil, 0600)
	}
	return err
}
