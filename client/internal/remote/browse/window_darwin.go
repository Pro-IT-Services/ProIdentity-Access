package browse

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=13.0 -Wall
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework Cocoa -framework Network -framework Security -framework WebKit
#include <stdlib.h>
#include "window_darwin.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"proidentity/remote/files"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/text"
)

func init() { runtime.LockOSThread() } // a window belongs to the first thread of a process

// mostMemory is for the process that shows a page: one of a device that never ends would otherwise fill this Mac
// within a minute. macOS has no limit for that, so the window looks twice a second.
var mostMemory uint64 = 2 << 30

// Hidden is for tests: the window stands outside the screen, never gets the keyboard, and asks nobody. answers is what
// a test says then instead of a person.
var (
	Hidden  bool
	answers func(question string) (string, bool)
)

type system struct {
	ready  map[C.int]func(*tab) // tabs that are still empty
	photos map[C.int]func(func() (*tiles.Image, error), error)
	photo  C.int
}

type view struct{ number C.int }

func (w *window) run() error {
	w.ready, w.photos = map[C.int]func(*tab){}, map[C.int]func(func() (*tiles.Image, error), error){}
	list, err := rules(w.Own)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(w.Proxy)
	if err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"name": w.Name, "unsafe": w.Unsafe, "light": w.Light, "ours": w.Ours, "folder": w.Folder, "words": w.Words, "port": port, "user": w.User, "password": w.Password,
		"certificate": w.Certificate, "rules": list, "script": script, "bar": barPage, "quiet": Hidden})
	if err != nil {
		return err
	}
	go w.listen()
	s := C.CString(string(b))
	C.pi_run(s)
	return nil
}

// rules is WebKit's own list for these places: nothing, and then exactly them. It goes through all rules, and the
// last one that fits counts. It knows no "or", and only ASCII: another name is one that nobody can reach.
func rules(own []string) (string, error) {
	type rule struct {
		Trigger map[string]string `json:"trigger"`
		Action  map[string]string `json:"action"`
	}
	list := []rule{{map[string]string{"url-filter": ".*"}, map[string]string{"type": "block"}}}
	allow := func(filter string) {
		list = append(list, rule{map[string]string{"url-filter": filter}, map[string]string{"type": "ignore-previous-rules"}})
	}
	for _, place := range own {
		address, port, _ := strings.Cut(place, " ")
		scheme, host, ok := strings.Cut(address, "://")
		socket := map[string]string{"http": "ws", "https": "wss"}[scheme]
		if !ok || socket == "" || port == "" {
			return "", fmt.Errorf("%q isn't a place", place)
		}
		if strings.ContainsFunc(host, func(r rune) bool { return r > 0x7e }) {
			continue
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		end := ":" + port + "/"
		if port == map[string]string{"http": "80", "https": "443"}[scheme] {
			end = "(:" + port + ")?/"
		}
		for _, s := range []string{scheme, socket, "blob:" + scheme} {
			allow("^" + s + "://" + regexp.QuoteMeta(host) + end)
		}
	}
	allow("^data:") // what stands in the page itself
	b, err := json.Marshal(list)
	return string(b), err
}

// --- what the common part wants ------------------------------------------------------------------

func with[T any](s string, f func(*C.char) T) T {
	c := C.CString(s)
	defer C.free(unsafe.Pointer(c))
	return f(c)
}

func (w *window) later(f func()) {
	w.todo <- f
	C.pi_later()
}

func (w *window) showBar(state string) { with(state, func(s *C.char) int { C.pi_bar(s); return 0 }) }

func (w *window) layout() {
	front := C.int(0)
	if w.front != nil {
		front = w.front.number
	}
	C.pi_layout(C.int(w.barHeight), front)
}

func (w *window) area() (int, int) {
	var wide, high C.int
	C.pi_area(&wide, &high)
	return int(wide), int(high)
}

func (w *window) hidden() bool { return bool(C.pi_hidden()) }
func (w *window) toTheFront()  { C.pi_front() }
func (w *window) focus()       {} // show does it

// end closes the window, and with it goes everything that belongs to it.
func (w *window) end() {
	w.saved(true)
	_ = w.say(News{Do: Closed})
	os.Exit(0)
}

func (w *window) fail(err error) {
	_ = w.say(News{Do: Failed, Detail: err.Error()})
	os.Exit(0)
}

func (w *window) newTab(ready func(*tab)) error {
	w.ready[C.pi_tab()] = ready
	return nil
}

func (v view) open(address string) {
	with(address, func(s *C.char) int { C.pi_open(v.number, s); return 0 })
}
func (v view) show(on bool)    { C.pi_show(v.number, C.bool(on)) }
func (v view) back()           { C.pi_back(v.number) }
func (v view) again()          { C.pi_again(v.number) }
func (v view) shut()           { C.pi_shut(v.number) }
func (v view) mayGoBack() bool { return bool(C.pi_may_go_back(v.number)) }

func (v view) photo(done func(func() (*tiles.Image, error), error)) error {
	the.photo++
	the.photos[the.photo] = done
	C.pi_photo(v.number, the.photo)
	return nil
}

// click is for tests: a script that runs as if the person had clicked.
func (v view) click(script string) {
	with(script, func(s *C.char) int { C.pi_click(v.number, s); return 0 })
}

// drag is for tests: what may be done with something that is dragged from the page.
func (v view) drag(out bool) int { return int(C.pi_may_drag(v.number, C.bool(out))) }

func (w *window) tab(n C.int) *tab {
	if i := slices.IndexFunc(w.tabs, func(t *tab) bool { return t.number == n }); i >= 0 {
		return w.tabs[i]
	}
	return nil
}

// --- what happens in the window ------------------------------------------------------------------

//export piDo
func piDo() { (<-the.todo)() }

//export piTick
func piTick() {
	for _, t := range the.tabs {
		if uint64(C.pi_memory(t.number)) > mostMemory {
			C.pi_kill(t.number) // piCrashed comes
		}
	}
	the.tick()
}

//export piFail
func piFail(why *C.char) { the.fail(errors.New(C.GoString(why))) }

//export piPressed
func piPressed(what *C.char) { the.pressed(C.GoString(what)) }

//export piCloseFront
func piCloseFront() {
	if the.front != nil {
		the.closeTab(the.front)
	}
}

//export piLayout
func piLayout() { the.layout() }

//export piOwn
func piOwn(address *C.char) C.bool { return C.bool(the.own(C.GoString(address))) }

// piEmpty: the first page is there, and still empty. Only if it has no WebRTC anything is loaded.
//
//export piEmpty
func piEmpty(n C.int, safe C.bool) {
	ready := the.ready[n]
	if delete(the.ready, n); ready == nil {
		return
	}
	if !safe {
		the.fail(errors.New("WebRTC is still there"))
	}
	t := &tab{view: view{n}}
	the.tabs = append(the.tabs, t)
	the.toFront(t)
	ready(t)
}

// piOpened: a page has opened another one.
//
//export piOpened
func piOpened(n C.int) {
	t := &tab{view: view{n}}
	the.tabs = append(the.tabs, t)
	the.later(func() { the.toFront(t) }) // WebKit doesn't know it yet
}

//export piClosed
func piClosed(n C.int) {
	if t := the.tab(n); t != nil {
		the.later(func() { the.closeTab(t) })
	}
}

//export piLeads
func piLeads() { the.notice(the.Words["leads"]) }

//export piTitle
func piTitle(n C.int, title *C.char) {
	if t := the.tab(n); t != nil {
		t.title = C.GoString(title)
		the.update()
	}
}

//export piMoved
func piMoved(n C.int, address *C.char) {
	if t := the.tab(n); t != nil {
		the.moved(t, C.GoString(address))
	}
}

//export piLoads
func piLoads(n C.int) {
	if t := the.tab(n); t != nil {
		t.crashed = false
	}
}

//export piCrashed
func piCrashed(n C.int) {
	t := the.tab(n)
	if t == nil {
		return
	}
	t.crashed = true
	if t == the.front {
		the.pictures.asked = 0 // the answer may never come
	}
	the.notice(the.Words["crashed"])
}

//export piPhoto
func piPhoto(n C.int, points unsafe.Pointer, wide, high C.int) {
	done := the.photos[n]
	delete(the.photos, n)
	if points == nil {
		done(nil, errors.New("no picture"))
		return
	}
	m := &tiles.Image{W: int(wide), H: int(high), Pix: C.GoBytes(points, wide*high*4)}
	done(func() (*tiles.Image, error) { return m, nil }, nil)
}

//export piAnswer
func piAnswer(question *C.char) *C.char {
	if answers != nil {
		if a, ok := answers(C.GoString(question)); ok {
			return C.CString(a)
		}
	}
	return nil
}

// --- saving --------------------------------------------------------------------------------------

// saving is a file from the device. The browser writes it into the folder of this window (part), and only when all of
// it is there it goes to where the person wants it, with its mark.
type saving struct {
	number     C.int
	part, path string
	came       uint64
	moved      chan bool // from when the browser is done: whether it is where the person wants it
}

//export piProposed
func piProposed(name *C.char) *C.char { return C.CString(proposed(text.NFC(C.GoString(name)))) }

// piSave: the person has chosen where. It gives the place for the browser. macOS writes some letters in two parts,
// and everybody else, the recording too, in one.
//
//export piSave
func piSave(n C.int, path *C.char) *C.char {
	f := saving{number: n, part: filepath.Join(the.Folder, PartName(int(n))), path: text.NFC(C.GoString(path))}
	if files.CheckName(filepath.Base(f.path)) != nil {
		the.notice(the.Words["badName"])
		return nil
	}
	the.files = append(the.files, f)
	_ = the.say(News{Do: Saving, Detail: filepath.Base(f.path)})
	return C.CString(f.part)
}

//export piSaved
func piSaved(n C.int, whole C.bool) {
	i := slices.IndexFunc(the.files, func(f saving) bool { return f.number == n })
	if i < 0 {
		return
	}
	the.files[i].came, the.files[i].moved = the.files[i].size(), make(chan bool, 1)
	f := the.files[i]
	if the.Checks && bool(whole) { // the app says how it ends (told). If the window closes before that, nothing is saved
		the.files[i].moved = nil
		_ = the.say(News{Do: Arrived, Detail: filepath.Base(f.path), Size: f.came, Number: int(n), Path: f.path})
		return
	}
	go func() { // to another disk it can take a while
		f.moved <- bool(whole) && place(f) == nil
		the.later(func() { the.over(f) })
	}()
}

// mostWait is how long a window that closes waits for a file that is being moved.
const mostWait = 5 * time.Second

// over tells how a file has ended, and only then it leaves the list. Of one that isn't whole nothing stays.
func (w *window) over(f saving) {
	whole := false
	if f.moved == nil {
		f.came = f.size()
	} else {
		select {
		case whole = <-f.moved:
		case <-time.After(mostWait):
			defer os.Remove(f.path)
		}
	}
	os.Remove(f.part)
	w.files = slices.DeleteFunc(w.files, func(o saving) bool { return o.number == f.number })
	name, do, words := filepath.Base(f.path), Saved, "saved"
	if !whole {
		do, words = Unsaved, "notSaved"
	}
	_ = w.say(News{Do: do, Detail: name, Size: f.came})
	w.notice(strings.ReplaceAll(w.Words[words], "{file}", name))
}

func (f saving) size() uint64 {
	i, err := os.Stat(f.part)
	if err != nil {
		return 0
	}
	return uint64(i.Size())
}

// place gives the file its mark, and then its name. It is a variable for tests.
var place = func(f saving) error {
	from, err := os.OpenFile(f.part, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer from.Close()
	if err := files.Mark(from); err != nil {
		return err
	}
	if err = os.Rename(f.part, f.path); !errors.Is(err, unix.EXDEV) {
		return err
	}
	to, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err = files.Mark(to); err == nil {
		_, err = io.Copy(to, from)
	}
	if err = errors.Join(err, to.Close()); err != nil {
		os.Remove(f.path)
	}
	return err
}

// saved is asked again and again, but WebKit says by itself when a file is over. What isn't when the window closes
// is broken off.
func (w *window) saved(closes bool) {
	for closes && len(w.files) > 0 {
		w.over(w.files[0])
	}
}

// told: the app is done with this file.
func (w *window) told(number int) {
	w.files = slices.DeleteFunc(w.files, func(f saving) bool { return int(f.number) == number })
}

// ofThisMac says whether an address leads to this Mac itself. WebKit doesn't bring those to the proxy, so they are
// never opened.
func ofThisMac(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return true
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	name, _ := os.Hostname()
	name = strings.TrimSuffix(strings.ToLower(name), ".local")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == name || host == name+".local" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	all, err := net.InterfaceAddrs()
	return err != nil || ip.IsLoopback() || ip.IsUnspecified() || slices.ContainsFunc(all, func(a net.Addr) bool { n, ok := a.(*net.IPNet); return ok && n.IP.Equal(ip) })
}
