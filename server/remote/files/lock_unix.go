//go:build !windows

package files

import (
	"io/fs"
	"os"
)

// shut takes everybody the right to open the file, its owner included. Whoever has it open goes on.
func shut(f *os.File) error { return f.Chmod(0) }

// open gives the file its usual rights again.
func open(in *os.Root, name string, mode fs.FileMode) error { return in.Chmod(name, mode) }
