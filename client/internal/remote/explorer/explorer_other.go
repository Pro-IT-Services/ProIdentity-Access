//go:build !windows && !darwin

package explorer

import (
	"errors"
	"os"
	"path/filepath"
)

// System has no files in its clipboard. This app is only for Windows and the Mac.
type System struct{}

var errNot = errors.New("this isn't possible here")

func (System) Number() uint32 { return 0 }

func (System) Files() ([]string, uint32) { return nil, 0 }

func (System) SetFiles([]string, func(uint32) bool) (uint32, error) { return 0, errNot }

func Drag([]string, func() error) error { return errNot }
func Show(string) error                 { return errNot }
func Dropped(paths []string) []string   { return paths }

func Downloads() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads")
}
