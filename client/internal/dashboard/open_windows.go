//go:build windows

package dashboard

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

// OpenWithOS opens target with its default handler: ShellExecute "open",
// with no arguments and no shell. The target must have been validated.
func OpenWithOS(target string) error {
	if target == "" || target[0] == '-' {
		return ErrDashOption
	}
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	// Some handlers are COM based; ShellExecute wants COM initialised on the
	// calling thread (STA, no OLE1 DDE).
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE (already initialised) also needs a matching CoUninitialize.
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err == nil || err == windows.Errno(1) {
		defer windows.CoUninitialize()
	}
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("open: %w", err)
	}
	return nil
}
