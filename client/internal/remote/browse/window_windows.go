package browse

import (
	"bytes"
	"cmp"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"proidentity/remote/files"
)

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	dwm    = windows.NewLazySystemDLL("dwmapi.dll")
	dialog = windows.NewLazySystemDLL("comdlg32.dll")

	registerClass    = user32.NewProc("RegisterClassExW")
	createWindow     = user32.NewProc("CreateWindowExW")
	defWindowProc    = user32.NewProc("DefWindowProcW")
	destroyWindow    = user32.NewProc("DestroyWindow")
	postQuit         = user32.NewProc("PostQuitMessage")
	getMessage       = user32.NewProc("GetMessageW")
	translateMessage = user32.NewProc("TranslateMessage")
	dispatchMessage  = user32.NewProc("DispatchMessageW")
	postTo           = user32.NewProc("PostMessageW")
	setTimer         = user32.NewProc("SetTimer")
	clientRect       = user32.NewProc("GetClientRect")
	setWindowPos     = user32.NewProc("SetWindowPos")
	showWindow       = user32.NewProc("ShowWindow")
	isIconic         = user32.NewProc("IsIconic")
	setForeground    = user32.NewProc("SetForegroundWindow")
	loadCursor       = user32.NewProc("LoadCursorW")
	loadIcon         = user32.NewProc("LoadIconW")
	dpiOfWindow      = user32.NewProc("GetDpiForWindow")
	dpiAwareness     = user32.NewProc("SetProcessDpiAwarenessContext")
	workArea         = user32.NewProc("SystemParametersInfoW")
	solidBrush       = gdi32.NewProc("CreateSolidBrush")
	windowAttribute  = dwm.NewProc("DwmSetWindowAttribute")
	saveFileName     = dialog.NewProc("GetSaveFileNameW")
)

const (
	wmDestroy    = 0x02
	wmSize       = 0x05
	wmSetFocus   = 0x07
	wmClose      = 0x10
	wmTimer      = 0x113
	wmDPIChanged = 0x2e0
	wmDo         = 0x8000 // WM_APP: something waits in window.todo
)

// The browser gets nowhere but to the proxy, and asks nobody for a name. What it would like to send to its
// maker is refused there, too. A page can neither write a file itself, past the question and the check, nor hand one
// to other programs.
const arguments = `--proxy-server=http://%s --proxy-bypass-list=<-loopback> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" ` +
	`--disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp ` +
	`--disable-background-networking --disable-component-update --disable-domain-reliability --disable-sync --no-pings --no-first-run ` +
	`--disable-blink-features=FileSystemAccessLocal,WebShare ` +
	`--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeIncognito,msSmartScreenProtection`

// system is the window, and the browser in it.
type system struct {
	hwnd        windows.HWND
	environment *object
	bar         view
	numbers     int // of files that were saved
}

func (w *window) showBar(state string) {
	if w.bar.web != nil {
		_ = w.bar.web.setText(postMessage, state)
	}
}

func (w *window) toTheFront() {
	if w.hidden() {
		showWindow.Call(uintptr(w.hwnd), windows.SW_RESTORE)
	}
	setForeground.Call(uintptr(w.hwnd))
}

// hidden: it lies in the task bar.
func (w *window) hidden() bool {
	r, _, _ := isIconic.Call(uintptr(w.hwnd))
	return r != 0
}

func (w *window) end() { postTo.Call(uintptr(w.hwnd), wmClose, 0, 0) }

func (w *window) fail(err error) {
	_ = w.say(News{Do: Failed, Detail: err.Error()})
	postQuit.Call(0)
}

func (v view) open(address string) { _ = v.web.setText(navigate, address) }
func (v view) back()               { _ = v.web.call(goBack) }
func (v view) again()              { _ = v.web.call(reload) }
func (v view) shut()               { _ = v.controller.call(closeView) }
func (v view) mayGoBack() bool     { return v.web.number(canGoBack) != 0 }

func (w *window) run() error {
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != windows.Errno(windows.S_FALSE) { // that one: it is so already
		return err
	}
	if err := errors.Join(w.neverPrints(), w.create()); err != nil {
		return err
	}
	go w.listen()
	var failed error
	fail := func(err error) {
		if err != nil {
			failed = cmp.Or(failed, err)
			postQuit.Call(0)
		}
	}
	fail(newEnvironment(w.Folder, fmt.Sprintf(arguments, w.Proxy), func(e *object, err error) {
		if fail(err); err != nil {
			return
		}
		w.environment = e
		fail(newView(e, w.hwnd, w.Folder, func(v view, err error) {
			if err == nil {
				err = w.setBar(v)
			}
			fail(err)
		}))
	}))
	var message [64]byte // MSG
	for {
		r, _, err := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(r) == 0 {
			return failed
		} else if int32(r) < 0 {
			return err
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&message)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
}

// neverPrints: a page could open the dialog for printing itself, and "Save as PDF" there makes a file that nobody has
// checked. This is the browser's own setting, for every frame. Its folder is new for each window.
func (w *window) neverPrints() error {
	profile := filepath.Join(w.Folder, "EBWebView", "Default")
	return errors.Join(os.MkdirAll(profile, 0o700), os.WriteFile(filepath.Join(profile, "Preferences"), []byte(`{"printing":{"enabled":false}}`), 0o600))
}

// later does something on the window's thread, when nothing else is going on there.
func (w *window) later(f func()) {
	w.todo <- f
	postTo.Call(uintptr(w.hwnd), wmDo, 0, 0)
}

func (w *window) create() error {
	perMonitor := -4 // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2. The app's manifest says it already, tests have none
	dpiAwareness.Call(uintptr(perMonitor))
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &instance); err != nil {
		return err
	}
	colour, caption := uintptr(0x120f0d), uintptr(0x1d1815) // blue, green, red: the background of the app, and of the bar
	if w.Light {
		colour, caption = 0xfbfaf9, 0xffffff
	}
	brush, _, _ := solidBrush.Call(colour)
	cursor, _, _ := loadCursor.Call(0, 32512) // the arrow
	icon, _, _ := loadIcon.Call(uintptr(instance), 3)
	name := windows.StringToUTF16Ptr("ProIdentityAccessPage")
	class := struct {
		size, style               uint32
		proc                      uintptr
		_, _                      int32
		instance, icon, cursor, b uintptr
		_, name                   *uint16
		small                     uintptr
	}{style: 3, proc: windows.NewCallback(windowProc), instance: uintptr(instance), icon: icon, cursor: cursor, b: brush, name: name}
	class.size = uint32(unsafe.Sizeof(class))
	if r, _, err := registerClass.Call(uintptr(unsafe.Pointer(&class))); r == 0 {
		return err
	}
	var work windows.Rect
	workArea.Call(0x30, 0, uintptr(unsafe.Pointer(&work)), 0) // SPI_GETWORKAREA
	const overlapped, clipChildren = 0xcf0000, 0x02000000
	h, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(w.Name))), overlapped|clipChildren,
		uintptr(work.Left), uintptr(work.Top), 800, 600, 0, 0, uintptr(instance), 0)
	if h == 0 {
		return err
	}
	w.hwnd = windows.HWND(h)
	dark := uint32(1)
	if w.Light {
		dark = 0
	}
	windowAttribute.Call(h, 20, uintptr(unsafe.Pointer(&dark)), 4)    // DWMWA_USE_IMMERSIVE_DARK_MODE
	windowAttribute.Call(h, 35, uintptr(unsafe.Pointer(&caption)), 4) // DWMWA_CAPTION_COLOR, from Windows 11 on
	wide, high := min(w.scaled(1280), work.Right-work.Left), min(w.scaled(860), work.Bottom-work.Top)
	setWindowPos.Call(h, 0, uintptr(work.Left+(work.Right-work.Left-wide)/2), uintptr(work.Top+(work.Bottom-work.Top-high)/2), uintptr(wide), uintptr(high), 4)
	w.barHeight = w.scaled(49)
	showWindow.Call(h, windows.SW_SHOWNORMAL)
	setForeground.Call(h)
	setTimer.Call(h, 1, uintptr(pictureTime/time.Millisecond), 0)
	return nil
}

// scaled is so many points of a normal screen on this one.
func (w *window) scaled(n int32) int32 {
	dpi, _, _ := dpiOfWindow.Call(uintptr(w.hwnd))
	return n * int32(dpi) / 96
}

func windowProc(h windows.HWND, message uint32, a, b uintptr) uintptr {
	w := the
	switch message {
	case wmDo:
		(<-w.todo)()
	case wmTimer:
		w.tick()
	case wmSize:
		w.layout()
	case wmDPIChanged:
		r := *(**windows.Rect)(unsafe.Pointer(&b))
		setWindowPos.Call(uintptr(h), 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 4)
	case wmSetFocus:
		w.focus()
	case wmClose:
		w.saved(true)
		_ = w.say(News{Do: Closed})
		destroyWindow.Call(uintptr(h))
	case wmDestroy:
		postQuit.Call(0)
	default:
		r, _, _ := defWindowProc.Call(uintptr(h), uintptr(message), a, b)
		return r
	}
	return 0
}

func (w *window) focus() {
	if w.front != nil {
		_ = w.front.controller.call(moveFocus, 0)
	}
}

// room is where the page stands: everything below the bar.
func (w *window) room() (r windows.Rect) {
	clientRect.Call(uintptr(w.hwnd), uintptr(unsafe.Pointer(&r)))
	r.Top = min(w.barHeight, r.Bottom)
	return r
}

func (w *window) area() (wide, high int) {
	r := w.room()
	return int(max(r.Right, 1)), int(max(r.Bottom-r.Top, 1))
}

func (w *window) layout() {
	r := w.room()
	if w.bar.controller != nil {
		w.bar.place(windows.Rect{Right: r.Right, Bottom: r.Top})
	}
	if w.front != nil {
		w.front.place(r)
	}
}

func (w *window) setBar(v view) error {
	w.bar = v
	w.layout()
	err := errors.Join(v.settings.set(putDevTools, false), v.settings.set(putMenus, false), v.settings.set(putHostObjects, false),
		v.web.on(onMessage, func(what *object) { w.pressed(what.text(5)) }))
	if err != nil {
		return err
	}
	v.show(true)
	return v.web.setText(navigateToString, barPage)
}

// newTab makes one with every protection before ready may load something in it.
func (w *window) newTab(ready func(*tab)) error {
	return newView(w.environment, w.hwnd, w.Folder, func(v view, err error) {
		t := &tab{view: v}
		if err == nil {
			err = w.protect(t, func() {
				w.tabs = append(w.tabs, t)
				w.toFront(t)
				ready(t)
			})
		}
		if err != nil {
			w.fail(err)
		}
	})
}

func (w *window) protect(t *tab, ready func()) error {
	leads := func() { w.notice(w.Words["leads"]) }
	s, err := windows.UTF16PtrFromString(script)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(s)
	return errors.Join(
		t.settings.set(putWebMessages, false), t.settings.set(putHostObjects, false), t.settings.set(putDevTools, false),
		t.settings.set(putPasswords, false), t.settings.set(putAutofill, false),
		t.settings.set(putKeys, false),        // Ctrl+S would save past the check
		t.settings.call(putPDFButtons, 1|2|4), // and so would its view of a PDF: save, print, save as
		t.web.on(onMenu, func(menu *object) { w.shorten(t, menu) }),
		t.settings.set(putReputation, false), // it would ask Microsoft about each address
		t.web.on(onNavigation, func(what *object) {
			if t.crashed = false; !w.own(what.text(3)) {
				_ = what.set(8, true) // cancel
				leads()
			}
		}),
		t.web.on(onFrame, func(what *object) { // it stays empty. The proxy would refuse it, too
			if a := what.text(3); strings.HasPrefix(a, "http") && !w.own(a) {
				_ = what.set(8, true)
			}
		}),
		t.web.on(onNewWindow, func(what *object) { w.opens(what, leads) }),
		t.web.on(onSourceChanged, func(*object) { w.moved(t, t.web.text(getSource)) }),
		t.web.on(onHistoryChanged, func(*object) { w.update() }),
		t.web.on(onTitleChanged, func(*object) { t.title = t.web.text(getTitle); w.update() }),
		t.web.on(onCloseRequested, func(*object) { w.later(func() { w.closeTab(t) }) }),
		t.web.on(onPermission, func(what *object) { _ = what.call(7, 2) }), // denied
		t.web.on(onExternalProgram, func(what *object) { _ = what.set(7, true); leads() }),
		t.web.on(onDownload, w.download),
		t.web.on(onLogin, w.logsIn),
		t.web.on(onCertificate, func(what *object) {
			action := uintptr(1) // cancel
			if c, err := what.get(5); err == nil {
				if b, _ := pem.Decode([]byte(c.text(9))); b != nil && bytes.Equal(b.Bytes, w.Certificate) {
					action = 0
				}
				c.release()
			}
			_ = what.call(7, action)
		}),
		t.web.on(onProcessFailed, func(what *object) {
			switch what.number(3) {
			case 0: // the browser as a whole
				w.fail(errors.New("the browser has ended"))
			case 1: // what shows the page
				t.crashed = true
				if t == w.front {
					w.pictures.asked = 0 // the answer may never come
				}
				w.notice(w.Words["crashed"])
			}
		}),
		t.web.hears(addScript, func(uintptr, *object) {
			done := func(err error) {
				if err != nil {
					w.fail(err)
				} else {
					ready()
				}
			}
			if err := t.keepsDrags(done); err != nil {
				done(err)
			}
		}, []uintptr{uintptr(unsafe.Pointer(s))}),
	)
}

// keepsDrags: nothing can be dragged out, a picture would become a file without the question, the check and the
// recording. The browser stops it and not a script, because in some frames none runs. The page has to hear that it is
// over, otherwise it takes no more clicks.
func (v view) keepsDrags(done func(error)) error {
	name := windows.StringToUTF16Ptr("Input.dragIntercepted")
	var drags *object
	if err := v.web.call(devToolsEvent, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&drags))); err != nil {
		return err
	}
	return errors.Join(drags.on(3, func(*object) {
		_ = v.web.devTools("Input.dispatchDragEvent", `{"type":"dragCancel","x":0,"y":0,"data":{"items":[],"dragOperationsMask":0}}`, func(error) {})
	}), v.web.devTools("Input.setInterceptDrags", `{"enabled":true}`, done))
}

// stays is what is left of the browser's own menu. The rest would save past the check, print, share or search the web.
var stays = []string{"back", "reload", "cut", "copy", "paste", "selectAll"}

// savers are the entries for a picture and for what lies behind a link, and where in the menu's target its address stands. In their place come
// our own with the same words: the browser would ask where to, and then we once more.
var savers = map[string]int{"saveImageAs": 13, "saveLinkAs": 9}

func (w *window) shorten(t *tab, menu *object) {
	items, e1 := menu.get(3)
	target, e2 := menu.get(4)
	err := errors.Join(e1, e2)
	left := 0
	if err == nil {
		defer items.release()
		defer target.release()
		knows := items.is(&menuItems) && target.is(&menuTarget) // a WebView2 in which something else stands there: then there is no way of ours
		for i := items.number(3) - 1; i >= 0 && err == nil; i-- {
			var item, own *object
			if err = items.call(4, uintptr(i), uintptr(unsafe.Pointer(&item))); err != nil {
				break
			}
			name, may := item.text(3), item.number(10) != 0
			if slices.Contains(stays, name) {
				left++
			} else if err = items.call(5, uintptr(i)); err == nil && knows && savers[name] != 0 && may && item.is(&menuItem) && w.ofDevice(target.text(savers[name])) {
				if own, err = w.saver(t, item.text(4), target.text(savers[name])); err == nil {
					err = items.call(6, uintptr(i), uintptr(unsafe.Pointer(own)))
					own.release()
					left++
				}
			}
			item.release()
		}
	}
	if err != nil || left == 0 {
		_ = menu.set(8, true) // handled: there is none
	}
}

// saver is an entry of the menu that loads something from this address of the device. No script of a page has a part in it: the browser goes
// there itself, and the proxy makes a file of whatever comes (saveHeader). Then it takes the way of every file.
func (w *window) saver(t *tab, label, address string) (item *object, err error) {
	words, e1 := windows.UTF16PtrFromString(label)
	uri, e2 := windows.UTF16PtrFromString(address)
	if err := errors.Join(e1, e2); err != nil {
		return nil, err
	}
	get, header := windows.StringToUTF16Ptr("GET"), windows.StringToUTF16Ptr(saveHeader+": 1\r\n")
	if err = w.environment.call(createMenuItem, uintptr(unsafe.Pointer(words)), 0, 0, uintptr(unsafe.Pointer(&item))); err != nil {
		return nil, err
	}
	return item, item.on(14, func(*object) {
		var request *object
		if w.environment.call(createRequest, uintptr(unsafe.Pointer(uri)), uintptr(unsafe.Pointer(get)), 0, uintptr(unsafe.Pointer(header)), uintptr(unsafe.Pointer(&request))) == nil {
			_ = t.web.call(navigateWith, uintptr(unsafe.Pointer(request)))
			request.release()
		}
	})
}

// logsIn answers the proxy. A login that the device asks for is the person's.
func (w *window) logsIn(what *object) {
	if u, err := url.Parse(what.text(3)); err != nil || u.Host != w.Proxy {
		return
	}
	if r, err := what.get(5); err == nil {
		_ = errors.Join(r.setText(4, w.User), r.setText(6, w.Password))
		r.release()
	}
}

// opens is a page that wants another window: it gets a tab.
func (w *window) opens(what *object, leads func()) {
	_ = what.set(6, true) // handled
	if a := what.text(3); a != "" && !w.own(a) {
		leads()
		return
	}
	if what.number(8) == 0 { // nobody has clicked anything, so it stays shut, as in every browser
		return
	}
	waits, err := what.get(9)
	if err != nil {
		return
	}
	_ = what.call(1) // until it is there
	done := func(t *tab) {
		if t != nil {
			_ = what.call(4, uintptr(unsafe.Pointer(t.web)))
		}
		_ = waits.call(complete)
		waits.release()
		what.release()
	}
	if w.newTab(done) != nil {
		done(nil)
	}
}

// saving is a file from the device that the browser is writing.
type saving struct {
	file *object
	name string
	came int64 // bytes
	said int64 // so many of them, or less than none
	rest int   // so many times in a row nothing more had come
	// Only with Begin.Checks.
	number int
	path   string // where it belongs
	asked  bool   // the app has it checked now
}

// download asks where. The browser marks the file as one from the internet.
func (w *window) download(what *object) {
	_ = what.set(9, true) // handled: without the browser's own list
	waits, e1 := what.get(10)
	file, e2 := what.get(3)
	if errors.Join(e1, e2) != nil {
		_ = what.set(5, true) // cancel
		return
	}
	_ = what.call(1)
	w.later(func() {
		path := askWhere(w.hwnd, proposed(what.text(6)))
		name := filepath.Base(path)
		bad := path != "" && files.CheckName(name) != nil
		if bad {
			w.notice(w.Words["badName"])
		}
		to := path
		if w.Checks {
			w.numbers++
			to = filepath.Join(w.Folder, PartName(w.numbers))
		}
		if path == "" || bad || what.setText(7, to) != nil {
			_ = what.set(5, true)
			file.release()
		} else {
			f := saving{file: file, name: name, said: -1, number: w.numbers, path: path}
			w.files = append(w.files, f)
			_ = w.say(News{Do: Saving, Detail: f.name})
		}
		_ = waits.call(complete)
		waits.release()
		what.release()
	})
}

// atRest is how often in a row nothing more has come of a file whose length the device doesn't say, until that
// is told: 3 seconds. If it goes on all the same, it is told once more.
const atRest = 6

// saved says how files have ended, also when the window closes. It asks the browser and not the disk, where a
// file can be somewhere else at once. The browser's own state never says that one is whole: without its maker's
// check of files, which is off here, it waits for that for ever. It only says when one was broken off.
func (w *window) saved(closes bool) {
	left := w.files[:0]
	for _, f := range w.files {
		if came := f.file.long(13); came > f.came {
			f.came, f.rest = came, 0
		} else {
			f.rest++
		}
		all := f.file.long(12)
		over, do, words := true, Saved, w.Words["saved"]
		if f.file.number(16) == 1 || f.file.number(17) != 0 || closes && f.came < all { // interrupted
			do, words = Unsaved, w.Words["notSaved"]
		} else if all <= 0 { // the device doesn't say it
			over = closes
		} else {
			over = f.came >= all
		}
		if w.Checks && do == Saved { // only the app says that it is saved
			whole := over || all <= 0 && f.came > 0 && f.rest >= atRest
			if closes {
				over, do, words = true, Unsaved, w.Words["notSaved"]
			} else if over = false; whole && !f.asked {
				f.asked = true
				_ = w.say(News{Do: Arrived, Detail: f.name, Size: uint64(f.came), Number: f.number, Path: f.path})
			}
		}
		if do == Saved && w.Checks {
		} else if over && f.came > f.said || do == Unsaved || f.came > max(f.said, 0) && all <= 0 && f.rest >= atRest {
			f.said = f.came
			_ = w.say(News{Do: do, Detail: f.name, Size: uint64(f.came)})
			w.notice(strings.ReplaceAll(words, "{file}", f.name))
		}
		if over {
			f.file.release()
		} else {
			left = append(left, f)
		}
	}
	w.files = left
}

// told: the app is done with this file.
func (w *window) told(number int) {
	w.files = slices.DeleteFunc(w.files, func(f saving) bool {
		if f.asked && f.number == number {
			f.file.release()
			return true
		}
		return false
	})
}

// askWhere is the system's own dialog. It begins with path, which the browser proposes: in Downloads. The
// type stands below the name, because Windows hides it there. Tests have another dialog.
var askWhere = func(owner windows.HWND, path string) string {
	file := make([]uint16, 4096)
	copy(file[:len(file)-1], windows.StringToUTF16(path))
	kind := filepath.Ext(path)
	var all []uint16
	for _, s := range slices.Compact([]string{"*" + cmp.Or(kind, ".*"), "*.*"}) {
		all = append(all, slices.Concat(windows.StringToUTF16(s), windows.StringToUTF16(s))...)
	}
	all = append(all, 0)
	extension := windows.StringToUTF16Ptr(strings.TrimPrefix(kind, ".")) // for a name that was typed without it
	o := struct {
		size      uint32
		owner     windows.HWND
		_         uintptr
		filter, _ *uint16
		_, _      uint32
		file      *uint16
		most      uint32
		_         *uint16
		_         uint32
		_, _      *uint16
		flags     uint32
		_, _      uint16
		extension *uint16
		_, _      uintptr
		_         *uint16
		_         uintptr
		_, _      uint32
	}{owner: owner, filter: &all[0], file: &file[0], most: uint32(len(file)), extension: extension, flags: 0x2 | 0x4 | 0x8 | 0x800} // ask before replacing, no read-only, keep the folder, the path exists
	o.size = uint32(unsafe.Sizeof(o))
	if r, _, _ := saveFileName.Call(uintptr(unsafe.Pointer(&o))); r == 0 {
		return ""
	}
	return windows.UTF16ToString(file)
}
