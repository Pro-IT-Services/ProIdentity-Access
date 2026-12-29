package remote

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"

	"proidentity/remote/rdphelper"
)

// StartDesktop starts the RDP helper in its box. rdphelper.exe lies beside this program.
func StartDesktop() (*DesktopHelper, error) {
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return startHelper(filepath.Join(filepath.Dir(program), "rdphelper.exe"))
}

// openHeld opens a file so that nobody can write, delete or rename it, or a folder above it, until it is closed. If somebody has it open for
// writing already, it fails.
func openHeld(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func startHelper(program string) (*DesktopHelper, error) {
	p, err := rdphelper.Start(program, 0, "")
	if err != nil {
		return nil, err
	}
	memory, done, err := rdphelper.View(p.Memory)
	if err != nil {
		p.Close()
		return nil, err
	}
	return &DesktopHelper{Helper: rdphelper.New(p.In, p.Out, memory), Socket: p.Socket, Layout: keyboardLayout(), End: p.Close, Forget: done}, nil
}

const english = 0x409

var (
	user32      = windows.NewLazySystemDLL("user32.dll")
	pGUIThread  = user32.NewProc("GetGUIThreadInfo")
	pLayout     = user32.NewProc("GetKeyboardLayout")
	pActivate   = user32.NewProc("ActivateKeyboardLayout")
	pLayoutName = user32.NewProc("GetKeyboardLayoutNameW")
)

// keyboardLayout is the one with which the person types now, so that every key does there what it does here.
func keyboardLayout() uint32 {
	var g struct {
		size, flags                                  uint32
		active, focus, capture, menu, move, caretWnd windows.HWND
		caret                                        [4]int32
	}
	g.size = uint32(unsafe.Sizeof(g))
	var thread uint32
	if ok, _, _ := pGUIThread.Call(0, uintptr(unsafe.Pointer(&g))); ok != 0 && g.focus != 0 {
		thread, _ = windows.GetWindowThreadProcessId(g.focus, nil)
	}
	layout, _, _ := pLayout.Call(uintptr(thread))
	// Windows tells the number that Remote Desktop needs only for the layout of the calling thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var name [9]uint16
	before, _, _ := pActivate.Call(layout, 0)
	defer pActivate.Call(before, 0)
	if ok, _, _ := pLayoutName.Call(uintptr(unsafe.Pointer(&name[0]))); ok == 0 {
		return english
	}
	n, err := strconv.ParseUint(windows.UTF16ToString(name[:]), 16, 32)
	if err != nil {
		return english
	}
	return uint32(n)
}
