package browse

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestMain: the test itself is the window's process, too. It runs on a desktop that nobody sees.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != Word {
		os.Exit(m.Run())
	}
	if os.Getenv("PI_HIDDEN") != "" {
		if path := os.Getenv("PI_SAVE"); path != "" {
			askWhere = func(_ windows.HWND, proposed string) string {
				return filepath.Join(path, cmp.Or(os.Getenv("PI_NAME"), filepath.Base(proposed)))
			}
		}
		if os.Getenv("PI_CLOSE") != "" {
			go closesInTheMiddle()
		}
		if script := os.Getenv("PI_CLICK"); script != "" {
			go clicks(script)
		}
		if path := os.Getenv("PI_HAND"); path != "" {
			go hand(path)
		}
		if folder := os.Getenv("PI_SHOTS"); folder != "" {
			go barShots(folder)
		}
		Main()
		return
	}
	os.Setenv("PI_HIDDEN", "1")
	name := windows.StringToUTF16Ptr("pi-page-test")
	desktop, _, err := user32.NewProc("CreateDesktopW").Call(ptr(name), 0, 0, 0, 0x1ff, 0)
	if desktop == 0 {
		log.Fatal(err)
	}
	program, _ := os.Executable()
	line, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{program, Word}))
	s := windows.StartupInfo{Desktop: name, Flags: windows.STARTF_USESTDHANDLES, StdInput: windows.Handle(os.Stdin.Fd()), StdOutput: windows.Handle(os.Stdout.Fd()), StdErr: windows.Handle(os.Stderr.Fd())}
	for _, h := range []windows.Handle{s.StdInput, s.StdOutput, s.StdErr} {
		_ = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	}
	s.Cb = uint32(sizeofStartup)
	var p windows.ProcessInformation
	if err := windows.CreateProcess(nil, line, nil, nil, true, 0, nil, nil, &s, &p); err != nil {
		log.Fatal(err)
	}
	_, _ = windows.WaitForSingleObject(p.Process, windows.INFINITE)
}

// What is different here in the common tests.
const (
	marked = "ZoneId=3"
	aFile  = "file:///C:/Windows/win.ini"
	// The browser doesn't say when a file without its length is over, so the window guesses, and says it once more.
	tellsEarly = true
)

var elsewise = map[string]string{"WebRTC": "0", "notification": "denied"} // it is there, but finds no way

func mark(path string) string {
	b, _ := os.ReadFile(path + ":Zone.Identifier")
	return string(b)
}

func lessMemory(t *testing.T) {
	before := mostMemory
	mostMemory = 1 << 30
	t.Cleanup(func() { mostMemory = before })
}

const sizeofStartup = unsafe.Sizeof(windows.StartupInfo{})

func ptr[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }

// cpu is what window and browser have used until now.
func (w *Window) cpu() time.Duration {
	var a struct {
		user, kernel, u, k           int64
		faults, total, active, ended uint32
	}
	_ = windows.QueryInformationJobObject(w.job, 1, ptr(&a), uint32(unsafe.Sizeof(a)), nil)
	return time.Duration((a.user + a.kernel) * 100)
}

// barShots are pictures of the bar, to look at. The app never gets them.
func barShots(folder string) {
	for n := range 30 {
		time.Sleep(700 * time.Millisecond)
		if the != nil && the.bar.web != nil {
			the.later(func() {
				if n == 7 {
					whole(filepath.Join(folder, "window-"+os.Getenv("PI_NAME")+".bmp"))
				}
				_ = the.bar.png(func(b []byte, _ error) {
					_ = os.WriteFile(filepath.Join(folder, fmt.Sprintf("bar-%s-%02d.png", os.Getenv("PI_NAME"), n)), b, 0o600)
				})
			})
		}
	}
}

// whole asks Windows for the picture of the window with its frame.
func whole(path string) {
	var r windows.Rect
	user32.NewProc("GetWindowRect").Call(uintptr(the.hwnd), ptr(&r))
	wide, high := r.Right-r.Left, r.Bottom-r.Top
	screen, _, _ := user32.NewProc("GetDC").Call(0)
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(screen)
	m, _, _ := gdi32.NewProc("CreateCompatibleBitmap").Call(screen, uintptr(wide), uintptr(high))
	gdi32.NewProc("SelectObject").Call(dc, m)
	user32.NewProc("PrintWindow").Call(uintptr(the.hwnd), dc, 2)
	head := struct {
		size          uint32
		w, h          int32
		planes, bits  uint16
		compression   uint32
		image         uint32
		x, y          int32
		used, matters uint32
	}{size: 40, w: wide, h: -high, planes: 1, bits: 32}
	b := make([]byte, int(wide)*int(high)*4)
	gdi32.NewProc("GetDIBits").Call(dc, m, 0, uintptr(high), ptr(&b[0]), ptr(&head), 0)
	out := append([]byte{'B', 'M'}, binary.LittleEndian.AppendUint32(nil, uint32(54+len(b)))...)
	out = append(binary.LittleEndian.AppendUint32(append(out, 0, 0, 0, 0), 54), unsafe.Slice((*byte)(unsafe.Pointer(&head)), 40)...)
	_ = os.WriteFile(path, append(out, b...), 0o600)
}

// closesInTheMiddle is a person who closes the window while a file is being saved.
func closesInTheMiddle() {
	for {
		time.Sleep(200 * time.Millisecond)
		if the != nil && the.hwnd != 0 {
			the.later(func() {
				if len(the.files) > 0 && the.files[0].came > 0 {
					postTo.Call(uintptr(the.hwnd), wmClose, 0, 0)
				}
			})
		}
	}
}

// clicks does something every second as if the person had clicked, which a page itself can't.
func clicks(script string) {
	expression, _ := json.Marshal(map[string]any{"expression": script, "userGesture": true})
	method, parameters := windows.StringToUTF16Ptr("Runtime.evaluate"), windows.StringToUTF16Ptr(string(expression))
	for {
		time.Sleep(time.Second)
		if the != nil && the.front != nil {
			the.later(func() { _ = the.front.web.call(callDevTools, ptr(method), ptr(parameters), 0) })
		}
	}
}

// downloads is the person's own folder.
func downloads() string { p, _ := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); return p }
