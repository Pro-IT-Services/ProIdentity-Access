package remote

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// onThisComputer says whether a file lies on a disk of this computer, and not on a USB stick or in the network.
func onThisComputer(path string) bool {
	root, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	return err != nil || windows.GetDriveType(root) == windows.DRIVE_FIXED
}
