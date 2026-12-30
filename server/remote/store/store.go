// Package store keeps the small files of a device. After a power cut there is either the old one or the new one.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Save writes v as JSON. mode counts on Linux and the Mac, whatever the umask is.
func Save(path string, mode fs.FileMode, v any) error { return SaveFor(path, mode, -1, v) }

// SaveFor is Save for a file that belongs to this group. -1: to that of this program.
func SaveFor(path string, mode fs.FileMode, group int, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return write(path, mode, group, b)
}

// Write writes a new file and puts it in the place of the old one.
func Write(path string, mode fs.FileMode, b []byte) error { return write(path, mode, -1, b) }

func write(path string, mode fs.FileMode, group int, b []byte) error {
	f, err := os.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if group >= 0 {
			err = f.Chown(-1, group)
		}
		err = errors.Join(err, f.Chmod(mode))
	}
	if err == nil {
		_, err = f.Write(b)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return errors.Join(Rename(path+".new", path), Sync(filepath.Dir(path)))
}

// Rename waits a moment if Windows says no: somebody reads the old file just now, or a virus scanner looks at the new one.
func Rename(from, to string) (err error) {
	for range 40 {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// Sync returns once the names in a folder are on the disk, too. Windows does that by itself.
func Sync(folder string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(folder)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Unread says whether an error of Load says nothing about the file: it is there, and may be read the next time.
func Unread(err error) bool {
	var disk *fs.PathError
	return errors.As(err, &disk) && !errors.Is(err, fs.ErrNotExist)
}

// Load reads what Save has written. On Windows somebody else may have it open for a moment, for example an antivirus right after Save.
func Load(path string, v any) error {
	b, err := os.ReadFile(path)
	for n := 0; n < 50 && Unread(err); n++ {
		time.Sleep(20 * time.Millisecond)
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}
