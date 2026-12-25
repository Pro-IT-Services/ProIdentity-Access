package storagekey

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// state says how the database is meant to be. It stands in the key file and not
// in the database: whoever can write there could otherwise put readable values
// in and have the next start take them for old ones.
type state string

const (
	// stateReadable: encrypting isn't finished, or was undone.
	stateReadable state = "database-readable"
	// stateEncrypted: from now on, readable values are refused.
	stateEncrypted state = "database-encrypted"
)

const fileFormat = "proidentity-storage-key-1"

const fileComment = `# Storage key of a ProIdentity Access server.
# Without this file nobody can read the secrets in its database any more.
# Keep a copy in a safe place, apart from the backups of the database.
# Don't change it, don't delete it and don't send it to anyone.
`

// keyFile is what the file holds.
type keyFile struct {
	key   Key
	state state
}

func (f keyFile) text() []byte {
	return []byte(fileComment + fileFormat + " " + string(f.state) + " " + base64.StdEncoding.EncodeToString(f.key.secret()) + "\n")
}

var errFileDamaged = errors.New("it isn't a storage key, or it is damaged")

// parseFile reads the text of a key file. Its errors never repeat any of it.
func parseFile(text []byte) (keyFile, error) {
	var f keyFile
	found := false
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		part := strings.Fields(line)
		if found || len(part) != 3 || part[0] != fileFormat {
			return keyFile{}, errFileDamaged
		}
		f.state = state(part[1])
		raw, err := base64.StdEncoding.DecodeString(part[2])
		if err != nil || len(raw) != keySize || (f.state != stateReadable && f.state != stateEncrypted) {
			return keyFile{}, errFileDamaged
		}
		f.key = keyOf(raw)
		found = true
	}
	if !found {
		return keyFile{}, errFileDamaged
	}
	return f, nil
}

// readFile returns nil when there is no file. Any other trouble is an error: it
// must never look like "no key yet".
func readFile(path string) (*keyFile, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the storage key can't be read: %w", err)
	}
	f, err := parseFile(text)
	if err != nil {
		return nil, fmt.Errorf("the storage key %s can't be used: %w. Put your copy of the file in its place", path, err)
	}
	return &f, nil
}

// writeText is replaced in tests, to write something wrong.
var writeText = (*os.File).Write

// writeFile stores the key file so that at every moment either the old or the
// new one is complete on disk, and checks that it can be read back.
func writeFile(path string, f keyFile) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("the storage key can't be stored in %s: %w. The server needs to write to this folder", path, err)
		}
	}()
	next := path + ".new"
	// Left by a start that was interrupted here. Nothing depends on it: a key is
	// used only from the file with the right name.
	if err := os.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	out, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = writeText(out, f.text())
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = sameOwner(path, next)
	}
	if err == nil {
		err = sameAs(next, f)
	}
	if err != nil {
		os.Remove(next)
		return err
	}
	if err := os.Rename(next, path); err != nil {
		os.Remove(next)
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	return sameAs(path, f)
}

// sameAs reads a file and compares it with what should be in it.
func sameAs(path string, want keyFile) error {
	got, err := readFile(path)
	if err != nil {
		return err
	}
	if got == nil || got.state != want.state || !got.key.equal(want.key) {
		return errors.New("what was written isn't what is read back")
	}
	return nil
}

// tighten takes the file away from everyone but its owner. A copy put back by
// hand often has the usual rights of a new file.
func tighten(path string) {
	info, err := os.Stat(path)
	if err != nil || !readableByOthers(info) {
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		log.Printf("WARNING: other users of this machine can read the storage key %s: %v", path, err)
		return
	}
	log.Printf("storage key: %s was readable for others, only its owner can read it now", path)
}
