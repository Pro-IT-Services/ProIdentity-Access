// Package explorer is what the app shares with Windows' Explorer and other programs of this computer
// when files are copied: the clipboard, dragging out of the window, and the folder Downloads.
package explorer

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")

	openClipboard   = user32.NewProc("OpenClipboard")
	closeClipboard  = user32.NewProc("CloseClipboard")
	emptyClipboard  = user32.NewProc("EmptyClipboard")
	getClipboard    = user32.NewProc("GetClipboardData")
	setClipboard    = user32.NewProc("SetClipboardData")
	hasFormat       = user32.NewProc("IsClipboardFormatAvailable")
	sequenceNumber  = user32.NewProc("GetClipboardSequenceNumber")
	registerFormat  = user32.NewProc("RegisterClipboardFormatW")
	attachInput     = user32.NewProc("AttachThreadInput")
	releaseCapture  = user32.NewProc("ReleaseCapture")
	peekMessage     = user32.NewProc("PeekMessageW")
	dispatchMessage = user32.NewProc("DispatchMessageW")
	keyState        = user32.NewProc("GetAsyncKeyState")

	globalAlloc  = kernel32.NewProc("GlobalAlloc")
	globalFree   = kernel32.NewProc("GlobalFree")
	globalLock   = kernel32.NewProc("GlobalLock")
	globalUnlock = kernel32.NewProc("GlobalUnlock")

	dragQueryFile    = shell32.NewProc("DragQueryFileW")
	createDataObject = shell32.NewProc("SHCreateDataObject")

	oleInitialize   = ole32.NewProc("OleInitialize")
	oleUninitialize = ole32.NewProc("OleUninitialize")
	doDragDrop      = ole32.NewProc("DoDragDrop")
)

const (
	cfHDrop    = 15
	dropCopy   = 1 // DROPEFFECT_COPY
	maxFiles   = 1001
	moveable   = 2
	clipboards = 10 // tries, because another program may have it open right now
)

// System is the clipboard of this computer.
type System struct{}

func withClipboard(f func() error) error {
	runtime.LockOSThread() // it belongs to the thread that has opened it
	defer runtime.UnlockOSThread()
	for n := 1; ; n++ {
		if ok, _, err := openClipboard.Call(0); ok != 0 {
			break
		} else if n == clipboards {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer closeClipboard.Call()
	return f()
}

// Number is another one as soon as something else lies there. It doesn't look at what.
func (System) Number() uint32 {
	n, _, _ := sequenceNumber.Call()
	return uint32(n)
}

// Files are those in the clipboard.
func (s System) Files() (paths []string, number uint32) {
	number = s.Number()
	if ok, _, _ := hasFormat.Call(cfHDrop); ok == 0 {
		return nil, number
	}
	_ = withClipboard(func() error {
		h, _, err := getClipboard.Call(cfHDrop)
		if h == 0 {
			return err
		}
		count, _, _ := dragQueryFile.Call(h, 0xffffffff, 0, 0)
		for i := range min(count, maxFiles) { // package files refuses more than 1000
			size, _, _ := dragQueryFile.Call(h, i, 0, 0)
			b := make([]uint16, size+1)
			dragQueryFile.Call(h, i, uintptr(unsafe.Pointer(&b[0])), size+1)
			paths = append(paths, windows.UTF16ToString(b))
		}
		return nil
	})
	return paths, number
}

// Dropped are the files that somebody has just dropped on the window, as Wails says.
func Dropped(paths []string) []string { return paths }

// SetFiles puts files there, if over says yes to the number of what lies there now. While it is asked, no
// other program can put anything there. Otherwise the number is 0.
func (s System) SetFiles(paths []string, over func(uint32) bool) (uint32, error) {
	yes := false
	err := withClipboard(func() error {
		if yes = over(s.Number()); !yes {
			return nil
		}
		if ok, _, err := emptyClipboard.Call(); ok == 0 {
			return err
		}
		return eachFormat(paths, func(format uint16, h uintptr) error {
			if ok, _, err := setClipboard.Call(uintptr(format), h); ok == 0 {
				globalFree.Call(h)
				return err
			}
			return nil // the clipboard owns it now
		})
	})
	if !yes {
		return 0, err
	}
	return s.Number(), err
}

// eachFormat gives the list of files as Windows' programs hand it on, and that they are to be copied
// and not moved. f takes over the memory.
func eachFormat(paths []string, f func(format uint16, memory uintptr) error) error {
	effect, _, err := registerFormat.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Preferred DropEffect"))))
	if effect == 0 {
		return err
	}
	list := []uint16{20, 0, 0, 0, 0, 0, 0, 0, 1, 0} // DROPFILES: where the names begin, no point, UTF-16
	for _, p := range paths {
		list = append(append(list, utf16.Encode([]rune(p))...), 0)
	}
	for _, x := range []struct {
		format uint16
		data   []uint16
	}{{cfHDrop, append(list, 0)}, {uint16(effect), []uint16{dropCopy, 0}}} {
		h, _, err := globalAlloc.Call(moveable, uintptr(len(x.data)*2))
		if h == 0 {
			return err
		}
		p, _, err := globalLock.Call(h)
		if p == 0 {
			return err
		}
		copy(unsafe.Slice(*(**uint16)(unsafe.Pointer(&p)), len(x.data)), x.data)
		globalUnlock.Call(h)
		if err := f(x.format, h); err != nil {
			return err
		}
	}
	return nil
}

// Downloads is the person's folder for that.
func Downloads() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads")
}

// Show opens a folder that the person has chosen. "explore" does nothing with anything else.
func Show(folder string) error {
	verb, _ := windows.UTF16PtrFromString("explore")
	p, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, p, nil, nil, windows.SW_SHOWNORMAL)
}

// --- dragging --------------------------------------------------------------------------------

const (
	sOK             = 0
	noInterface     = 0x80004002 // E_NOINTERFACE
	sDrop           = 0x40100    // DRAGDROP_S_DROP
	sCancel         = 0x40101
	sDefaultCursors = 0x40102
	buttons         = 1 | 2 | 0x10 // of the mouse
)

type formatEtc struct {
	format uint16
	device uintptr
	aspect uint32
	index  int32
	tymed  uint32
}

type medium struct {
	tymed   uint32
	memory  uintptr
	release uintptr
}

// object is a COM object of Windows: its first field leads to its functions.
type object struct{ calls *[8]uintptr }

const (
	release = 2
	setData = 7
)

// call: the arguments may be pointers, as with LazyProc.Call.
//
//go:uintptrescapes
func (o *object) call(n int, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(o.calls[n], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return r
}

func failed(result uintptr) bool { return int32(result) < 0 }

var (
	unknown    = windows.GUID{Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	dataObject = windows.GUID{Data1: 0x10e, Data4: unknown.Data4}
	dropSource = windows.GUID{Data1: 0x121, Data4: unknown.Data4}
)

// source is IDropSource. Windows asks it again and again how the dragging goes on.
type source struct {
	calls  *[5]uintptr
	effect uint32 // what the program under the mouse would do
	fetch  func() error
	err    error
}

var sourceCalls = sync.OnceValue(func() *[5]uintptr {
	one := func(*source) uintptr { return 1 } // it lives as long as Drag, whoever counts
	return &[5]uintptr{
		windows.NewCallback(func(s *source, id *windows.GUID, out **source) uintptr {
			if *id != unknown && *id != dropSource {
				*out = nil
				return noInterface
			}
			*out = s
			return sOK
		}),
		windows.NewCallback(one), windows.NewCallback(one),
		windows.NewCallback(func(s *source, escape, keys uintptr) uintptr { // QueryContinueDrag
			switch {
			case uint32(escape) != 0 || escaped():
				return sCancel
			case keys&buttons != 0:
				return sOK
			case s.effect == 0: // nobody takes it there
				return sCancel
			}
			if s.err = pumping(s.fetch); s.err != nil {
				return sCancel
			}
			return sDrop
		}),
		windows.NewCallback(func(s *source, effect uintptr) uintptr { // GiveFeedback
			s.effect = uint32(effect)
			return sDefaultCursors
		}),
	}
})

// escaped says whether Esc was pressed since it was asked last. The key goes to the window, which belongs
// to another thread, so Windows itself doesn't see it here.
func escaped() bool {
	r, _, _ := keyState.Call(windows.VK_ESCAPE)
	return r&0x8001 != 0
}

// pumping waits for f and meanwhile takes the messages of this thread, as Windows expects it from
// everybody who drags.
func pumping(f func() error) error {
	releaseCapture.Call()
	done := make(chan error, 1)
	go func() { done <- f() }()
	var message [64]byte // MSG
	for {
		select {
		case err := <-done:
			return err
		case <-time.After(15 * time.Millisecond):
		}
		for {
			if any, _, _ := peekMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0, 1); any == 0 {
				break
			}
			dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
		}
	}
}

var oneDrag sync.Mutex

// Drag lets the person drag files out of the window of this app, whose mouse button is down now. They
// needn't be there yet: fetch gets them when the button is let go over a program that takes them, and
// only when it has returned, this program reads them. It returns when the dragging is over.
func Drag(paths []string, fetch func() error) error {
	if !oneDrag.TryLock() {
		return errors.New("something is being dragged already")
	}
	defer oneDrag.Unlock()
	over := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // for good: the thread ends with this, and with it all that OLE has made
		over <- drag(paths, fetch)
	}()
	return <-over
}

func drag(paths []string, fetch func() error) error {
	if r, _, _ := oleInitialize.Call(0); failed(r) {
		return windows.Errno(r)
	}
	defer oleUninitialize.Call()

	// The window belongs to another thread. With a common input this one sees the mouse, too.
	window := windows.GetForegroundWindow()
	var process uint32
	ui, err := windows.GetWindowThreadProcessId(window, &process)
	if err != nil || process != windows.GetCurrentProcessId() {
		return errors.New("the window isn't in front any more")
	}
	me := windows.GetCurrentThreadId()
	var message [64]byte
	peekMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0, 0) // from now on it has a queue
	if ok, _, err := attachInput.Call(uintptr(me), uintptr(ui), 1); ok == 0 {
		return err
	}
	apart := sync.OnceFunc(func() { attachInput.Call(uintptr(me), uintptr(ui), 0) })
	defer apart()

	var data *object
	if r, _, _ := createDataObject.Call(0, 0, 0, 0, uintptr(unsafe.Pointer(&dataObject)), uintptr(unsafe.Pointer(&data))); failed(r) {
		return windows.Errno(r)
	}
	defer data.call(release)
	err = eachFormat(paths, func(format uint16, h uintptr) error {
		f, m := formatEtc{format: format, aspect: 1, index: -1, tymed: 1}, medium{tymed: 1, memory: h}
		if r := data.call(setData, uintptr(unsafe.Pointer(&f)), uintptr(unsafe.Pointer(&m)), 1); failed(r) {
			globalFree.Call(h)
			return windows.Errno(r)
		}
		return nil
	})
	if err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	s := &source{calls: sourceCalls(), fetch: func() error {
		apart() // it may take a while, and the window has to go on meanwhile
		return fetch()
	}}
	pin.Pin(s)
	pin.Pin(s.calls)
	escaped() // an older one doesn't count
	var effect uint32
	r, _, _ := doDragDrop.Call(uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(s)), dropCopy, uintptr(unsafe.Pointer(&effect)))
	if failed(r) {
		return windows.Errno(r)
	}
	return s.err
}
