//go:build !windows

package remote

import "strings"

// onThisComputer says whether a file lies on the disk of this computer, and not on a USB stick or in the network: on a Mac those stand in /Volumes.
func onThisComputer(path string) bool { return !strings.HasPrefix(path, "/Volumes/") }
