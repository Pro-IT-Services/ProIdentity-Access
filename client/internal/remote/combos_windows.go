package remote

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows asks this process before it does anything with a key, in a thread of its own. If the process ends, or
// doesn't answer in time, Windows goes on without it. The message loop here never waits for the page.

var (
	pForeground = user32.NewProc("GetForegroundWindow")
	pAsyncState = user32.NewProc("GetAsyncKeyState")
	pPlaceOf    = user32.NewProc("MapVirtualKeyW")
	pSetHook    = user32.NewProc("SetWindowsHookExW")
	pUnhook     = user32.NewProc("UnhookWindowsHookEx")
	pNextHook   = user32.NewProc("CallNextHookEx")
	pGetMessage = user32.NewProc("GetMessageW")
	pSetTimer   = user32.NewProc("SetTimer")
	pKillTimer  = user32.NewProc("KillTimer")
)

// keyboard is the only one, as this computer has one.
var keyboard = &combos{
	front: func() uintptr {
		var process uint32
		window, _, _ := pForeground.Call()
		if _, err := windows.GetWindowThreadProcessId(windows.HWND(window), &process); err != nil || process != uint32(os.Getpid()) {
			return 0
		}
		return window
	},
	held: func(key uint32) bool { state, _, _ := pAsyncState.Call(uintptr(key)); return state&0x8000 != 0 },
}

func init() { keyboard.begin = func() { go keyboard.listen() } }

type hookedKey struct {
	key, scan, flags, time uint32
	extra                  uintptr
}

var keyHook = windows.NewCallback(func(code int32, what uintptr, k *hookedKey) uintptr {
	const extended, up, toPlace = 1, 0x80, 4
	// Arrows and those above them. The digits have them, too.
	const firstOfBlock, lastOfBlock = 0x21, 0x2E
	if code == 0 && keyboard.ours() { // otherwise nobody looks which key it is
		place := k.scan&0xff | k.flags&extended<<8
		switch {
		case k.key == keyPrint:
			place = 311 // with Alt it says another one
		case modifiers[k.key] != 0:
			place = modifiers[k.key] // it says that the right Shift is extended
		case k.scan == 0: // from a program, like the keyboard on the screen
			code, _, _ := pPlaceOf.Call(uintptr(k.key), toPlace)
			if place = uint32(code & 0xff); code > 0xff || k.key >= firstOfBlock && k.key <= lastOfBlock {
				place |= extended << 8
			}
		}
		if keyboard.see(k.key, place, k.flags&up == 0) {
			return 1
		}
	}
	next, _, _ := pNextHook.Call(0, uintptr(code), what, uintptr(unsafe.Pointer(k)))
	return next
})

func (c *combos) listen() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const lowLevelKeyboard, often = 13, 200
	var module windows.Handle
	_ = windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module)
	hook, _, _ := pSetHook.Call(lowLevelKeyboard, keyHook, uintptr(module), 0)
	if hook != 0 {
		defer pUnhook.Call(hook)
	}
	timer, _, _ := pSetTimer.Call(0, 0, often, 0)
	defer pKillTimer.Call(0, timer)
	var message [64]byte
	for !c.rest() {
		_, _, _ = pGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0) // the timer, or keyHook inside
	}
}
