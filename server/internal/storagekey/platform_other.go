//go:build !linux

package storagekey

import "os"

// The server runs on Linux only. Elsewhere it is built for tests and development.

func lockDir(dir string, _ bool) (*os.File, error) { return os.Open(dir) }
func syncDir(string) error                         { return nil }
func sameOwner(_, _ string) error                  { return nil }
func readableByOthers(os.FileInfo) bool            { return false }
