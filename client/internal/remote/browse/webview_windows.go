package browse

import (
	"bytes"
	"errors"
	"image"
	"image/draw"
	"image/png"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/combridge"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"

	"proidentity/remote/screen/tiles"
)

// The functions of WebView2 that the window needs, by their places in Microsoft's WebView2.h. The library's
// own package for them calls many of them wrongly (a bool as the address of one, for example).
const (
	queryInterface = 0
	release        = 2

	// ICoreWebView2 and its later ones
	getSettings       = 3
	getSource         = 4
	navigate          = 5
	navigateToString  = 6
	onNavigation      = 7
	onSourceChanged   = 11
	onHistoryChanged  = 13
	onFrame           = 17
	onPermission      = 23
	onProcessFailed   = 25
	addScript         = 27
	capture           = 30
	reload            = 31
	postMessage       = 32
	onMessage         = 34
	callDevTools      = 36
	canGoBack         = 38
	goBack            = 40
	devToolsEvent     = 42
	onNewWindow       = 44
	onTitleChanged    = 46
	getTitle          = 48
	onCloseRequested  = 59
	navigateWith      = 63 // _2
	onDownload        = 75  // _4
	onLogin           = 97  // _10
	onMenu            = 100 // _11
	getProfile        = 105 // _13
	onCertificate     = 106 // _14
	onExternalProgram = 117 // _18

	// ICoreWebView2Environment10
	createRequest     = 8
	createMenuItem    = 19
	controllerOptions = 20
	createController  = 21
	putInPrivate      = 6

	// ICoreWebView2Controller
	putVisible = 4
	putBounds  = 6
	moveFocus  = 12
	closeView  = 24
	getView    = 25

	// ICoreWebView2Settings and its later ones
	putWebMessages = 6
	putStatusBar   = 10
	putDevTools    = 12
	putMenus       = 14
	putHostObjects = 16
	putKeys        = 24 // 3
	putPasswords   = 26 // 4
	putAutofill    = 28
	putPDFButtons  = 34 // 7, those that aren't there
	putReputation  = 36 // 8

	putDownloads = 7 // ICoreWebView2Profile

	complete = 3 // ICoreWebView2Deferral

	streamRead = 3 // IStream
	streamSeek = 5
)

var (
	web18         = windows.GUID{Data1: 0x7a626017, Data2: 0x28be, Data3: 0x49b2, Data4: [8]byte{0xb8, 0x65, 0x3b, 0xa2, 0xb3, 0x52, 0x2d, 0x90}}
	environment10 = windows.GUID{Data1: 0xee0eb9df, Data2: 0x6f12, Data3: 0x46ce, Data4: [8]byte{0xb5, 0x3f, 0x3f, 0x47, 0xb9, 0xc9, 0x28, 0xe0}}
	settings8     = windows.GUID{Data1: 0x9e6b0e8f, Data2: 0x86ad, Data3: 0x4e81, Data4: [8]byte{0x81, 0x47, 0xa9, 0xb5, 0xed, 0xb6, 0x86, 0x50}}
	// The menu and its parts come without anybody asking for these, so ours asks whether they are what it knows.
	menuTarget    = windows.GUID{Data1: 0xb8611d99, Data2: 0xeed6, Data3: 0x4f3f, Data4: [8]byte{0x90, 0x2c, 0xa1, 0x98, 0x50, 0x2a, 0xd4, 0x72}}
	menuItems     = windows.GUID{Data1: 0xf562a2f5, Data2: 0xc415, Data3: 0x45cf, Data4: [8]byte{0xb9, 0x09, 0xd4, 0xb7, 0xc1, 0xe2, 0x76, 0xd3}}
	menuItem      = windows.GUID{Data1: 0x7aed49e3, Data2: 0xa93f, Data3: 0x497a, Data4: [8]byte{0x81, 0x1c, 0x74, 0x9c, 0x6b, 0x6b, 0x6c, 0x65}}
	unknown       = windows.GUID{Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// object is a COM object: its first field leads to its functions. A later interface begins with the
// functions of the ones before.
type object struct{ calls *[128]uintptr }

// call: the arguments may be pointers, as with LazyProc.Call.
//
//go:uintptrescapes
func (o *object) call(n int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.calls[n], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return windows.Errno(r)
	}
	return nil
}

func (o *object) set(n int, on bool) error {
	v := uintptr(0)
	if on {
		v = 1
	}
	return o.call(n, v)
}

func (o *object) setText(n int, s string) error {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return err
	}
	return o.call(n, uintptr(unsafe.Pointer(p)))
}

func (o *object) text(n int) string {
	var p *uint16
	if o.call(n, uintptr(unsafe.Pointer(&p))) != nil || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

func (o *object) number(n int) (v int32) {
	_ = o.call(n, uintptr(unsafe.Pointer(&v)))
	return v
}

func (o *object) long(n int) (v int64) {
	_ = o.call(n, uintptr(unsafe.Pointer(&v)))
	return v
}

func (o *object) get(n int) (p *object, err error) {
	if err = o.call(n, uintptr(unsafe.Pointer(&p))); err == nil && p == nil {
		err = errors.New("nothing there")
	}
	return p, err
}

// as asks for a later interface. A web view that is too old has none.
func (o *object) as(id *windows.GUID) (p *object, err error) {
	err = o.call(queryInterface, uintptr(unsafe.Pointer(id)), uintptr(unsafe.Pointer(&p)))
	return p, err
}

// is: o has exactly this interface, whose functions never change their places.
func (o *object) is(id *windows.GUID) bool {
	p, err := o.as(id)
	if err != nil || p == nil {
		return false
	}
	p.release()
	return p == o
}

func (o *object) release() { _ = o.call(release) }

// heard is what WebView2 calls when something has happened. All its interfaces for that have one function
// with two arguments: who and what, or how it has ended and what came of it. It lives until everybody has
// let go of it.
type heard struct {
	calls *[4]uintptr
	does  func(who uintptr, what *object)
	count atomic.Int32
	pin   runtime.Pinner
}

var heardCalls = sync.OnceValue(func() *[4]uintptr {
	return &[4]uintptr{
		windows.NewCallback(func(h *heard, id *windows.GUID, out **heard) uintptr {
			if *id != unknown {
				*out = nil
				return uintptr(windows.E_NOINTERFACE)
			}
			h.count.Add(1)
			*out = h
			return 0
		}),
		windows.NewCallback(func(h *heard) uintptr { return uintptr(h.count.Add(1)) }),
		windows.NewCallback(func(h *heard) uintptr { return h.drop() }),
		windows.NewCallback(func(h *heard, who uintptr, what *object) uintptr { h.does(who, what); return 0 }),
	}
})

func (h *heard) drop() uintptr {
	n := h.count.Add(-1)
	if n == 0 {
		h.pin.Unpin()
	}
	return uintptr(n)
}

// hears calls function n of o with something that hears f, between the other arguments.
func (o *object) hears(n int, f func(who uintptr, what *object), before []uintptr, after ...uintptr) error {
	h := &heard{calls: heardCalls(), does: f}
	h.count.Store(1)
	h.pin.Pin(h)
	h.pin.Pin(h.calls)
	defer h.drop()
	return o.call(n, append(append(before, uintptr(unsafe.Pointer(h))), after...)...)
}

// on hears of an event for as long as the view is there.
func (o *object) on(n int, f func(what *object)) error {
	token := new(int64)
	var pin runtime.Pinner
	pin.Pin(token)
	defer pin.Unpin()
	return o.hears(n, func(_ uintptr, what *object) { f(what) }, nil, uintptr(unsafe.Pointer(token)))
}

// devTools asks something of the browser that only its interface for developers has. The tools themselves stay off.
func (o *object) devTools(method, with string, done func(error)) error {
	m, w := windows.StringToUTF16Ptr(method), windows.StringToUTF16Ptr(with)
	defer runtime.KeepAlive(m)
	defer runtime.KeepAlive(w)
	return o.hears(callDevTools, func(code uintptr, _ *object) {
		if int32(code) < 0 {
			done(windows.Errno(code))
		} else {
			done(nil)
		}
	}, []uintptr{uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(w))})
}

type environmentMade func(*object, error)

func (f environmentMade) EnvironmentCompleted(code webviewloader.HRESULT, e *combridge.IUnknownImpl) webviewloader.HRESULT {
	if code < 0 || e == nil {
		f(nil, windows.Errno(uint32(code)))
		return 0
	}
	f((*object)(unsafe.Pointer(e)).as(&environment10))
	return 0
}

// newEnvironment starts a browser of its own with this folder. made is called later, on this thread.
func newEnvironment(folder, arguments string, made func(*object, error)) error {
	return webviewloader.CreateCoreWebView2EnvironmentWithOptions(environmentMade(made), webviewloader.WithUserDataFolder(folder),
		webviewloader.WithAdditionalBrowserArguments(arguments), webviewloader.WithExclusiveUserDataFolderAccess(true))
}

// view is one page in the window.
type view struct{ controller, web, settings *object }

// newView makes one in private mode, so nothing of it is kept. made is called later. The browser begins to load a file before the person has said where it
// goes, and what comes meanwhile lies in downloads, not in the person's own folder: there it would stay, if nothing is saved in the end.
func newView(environment *object, window windows.HWND, downloads string, made func(view, error)) error {
	options, err := environment.get(controllerOptions)
	if err != nil {
		return err
	}
	defer options.release()
	if err := options.set(putInPrivate, true); err != nil {
		return err
	}
	return environment.hears(createController, func(code uintptr, c *object) {
		if int32(code) < 0 || c == nil {
			made(view{}, windows.Errno(code))
			return
		}
		_ = c.call(1) // AddRef: it is ours from now on
		v := view{controller: c}
		w, err := c.get(getView)
		if err == nil {
			v.web, err = w.as(&web18)
		}
		if err == nil {
			w, err = v.web.get(getSettings)
		}
		if err == nil {
			v.settings, err = w.as(&settings8)
		}
		if err == nil {
			w, err = v.web.get(getProfile)
		}
		if err == nil {
			err = w.setText(putDownloads, downloads)
		}
		made(v, err)
	}, []uintptr{uintptr(window), uintptr(unsafe.Pointer(options))})
}

// place: left, top, right, bottom in the window.
func (v view) place(r windows.Rect) {
	_ = v.controller.call(putBounds, uintptr(unsafe.Pointer(&r))) // 16 bytes go by address
}

func (v view) show(on bool) { _ = v.controller.set(putVisible, on) }

var newStream = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHCreateMemStream")

// photo takes a picture of what the page shows. done is called later, on this thread, and reading it takes a while.
func (v view) photo(done func(read func() (*tiles.Image, error), err error)) error {
	return v.png(func(b []byte, err error) { done(func() (*tiles.Image, error) { return fromPNG(b) }, err) })
}

func fromPNG(b []byte) (*tiles.Image, error) {
	m, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	all := image.NewRGBA(m.Bounds())
	draw.Draw(all, all.Bounds(), m, m.Bounds().Min, draw.Src)
	p := &tiles.Image{W: all.Rect.Dx(), H: all.Rect.Dy(), Pix: all.Pix}
	for i := 0; i < len(p.Pix); i += 4 {
		p.Pix[i], p.Pix[i+2] = p.Pix[i+2], p.Pix[i]
	}
	return p, nil
}

func (v view) png(done func([]byte, error)) error {
	r, _, err := newStream.Call(0, 0)
	if r == 0 {
		return err
	}
	stream := *(**object)(unsafe.Pointer(&r))
	err = v.web.hears(capture, func(code uintptr, _ *object) {
		defer stream.release()
		if int32(code) < 0 {
			done(nil, windows.Errno(code))
			return
		}
		var size uint64
		if err := errors.Join(stream.call(streamSeek, 0, 2, uintptr(unsafe.Pointer(&size))), stream.call(streamSeek, 0, 0, 0)); err != nil || size == 0 || size > 1<<30 {
			done(nil, errors.Join(errors.New("no picture"), err))
			return
		}
		b, n := make([]byte, size), uint32(0)
		err := stream.call(streamRead, uintptr(unsafe.Pointer(&b[0])), uintptr(size), uintptr(unsafe.Pointer(&n)))
		done(b[:n], err)
	}, []uintptr{0, r})
	if err != nil {
		stream.release()
	}
	return err
}
