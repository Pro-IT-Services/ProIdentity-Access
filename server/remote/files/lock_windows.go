package files

import (
	"errors"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// shut takes everybody the right to open the file, this account included. Whoever has it open goes on. The owner can change that again (open).
func shut(f *os.File) error {
	if err := rights(f, "", "D:(D;;FA;;;WD)", windows.PROTECTED_DACL_SECURITY_INFORMATION); err != nil {
		return errors.Join(&Stop{WhyNoMark, ""}, err)
	}
	return nil
}

// open gives the file the rights of its folder again.
func open(in *os.Root, name string, _ fs.FileMode) error {
	f, err := in.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	return rights(f, name, "D:", windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
}

// rights changes the list of a file: name in an open folder, or the open file itself without a name. So nobody can put another one in its place.
func rights(at *os.File, name, list string, kind windows.SECURITY_INFORMATION) error {
	d, err := windows.SecurityDescriptorFromString(list)
	if err != nil {
		return err
	}
	acl, _, err := d.DACL()
	if err != nil {
		return err
	}
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return err
	}
	var h windows.Handle
	var io windows.IO_STATUS_BLOCK
	a := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(at.Fd()), ObjectName: n}
	a.Length = uint32(unsafe.Sizeof(a))
	// Nothing more: the owner of a file that is shut has only these two.
	if err = windows.NtCreateFile(&h, windows.WRITE_DAC|windows.READ_CONTROL, &a, &io, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0, 0); err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|kind, nil, nil, acl, nil)
}
