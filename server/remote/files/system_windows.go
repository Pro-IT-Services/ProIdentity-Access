package files

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	diskFull = []error{windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL}
	inUse    = []error{windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION, windows.ERROR_USER_MAPPED_FILE}
)

func freeSpace(folder string) (free uint64, err error) {
	p, err := windows.UTF16PtrFromString(folder)
	if err == nil {
		err = windows.GetDiskFreeSpaceEx(p, &free, nil, nil)
	}
	return free, err
}

const marksFolders = false // Windows has no mark for them

func spelled(name string) string { return name }

// setMark says "from the internet", like a browser does, and names neither server nor device: whoever
// gets the file later could read that. The mark is made through the open file, so it can't land
// beside it.
func setMark(f *os.File) error {
	name, err := windows.NewNTUnicodeString(":Zone.Identifier")
	if err != nil {
		return err
	}
	var h windows.Handle
	var io windows.IO_STATUS_BLOCK
	a := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(f.Fd()), ObjectName: name}
	a.Length = uint32(unsafe.Sizeof(a))
	err = windows.NtCreateFile(&h, windows.FILE_GENERIC_WRITE, &a, &io, nil, 0, windows.FILE_SHARE_READ, windows.FILE_OVERWRITE_IF,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE, 0, 0)
	if err != nil {
		return errors.Join(&Stop{WhyNoMark, ""}, err)
	}
	s := os.NewFile(uintptr(h), "mark")
	_, err = s.WriteString("[ZoneTransfer]\r\nZoneId=3\r\n")
	return errors.Join(err, s.Close())
}
