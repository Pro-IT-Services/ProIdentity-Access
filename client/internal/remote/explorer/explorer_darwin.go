// Package explorer is what the app shares with Finder and other programs of this Mac when files are copied: the
// clipboard, dropping and dragging, and the folder Downloads.
package explorer

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=13.0 -Wall
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework AppKit -framework UniformTypeIdentifiers
#include <stdlib.h>
#include "explorer_darwin.h"
*/
import "C"

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// System is the clipboard of this Mac. Tests have one of their own, so they never touch the person's.
type System struct{ board string }

// list turns paths into what the other side of this package wants, and back.
func list(paths []string) *C.char { return C.CString(strings.Join(paths, "\x00") + "\x00") }

func taken(p *C.char) (paths []string) {
	defer C.free(unsafe.Pointer(p))
	for at := unsafe.Pointer(p); *(*C.char)(at) != 0; {
		one := C.GoString((*C.char)(at))
		paths, at = append(paths, one), unsafe.Add(at, len(one)+1)
	}
	return paths
}

// Number is another one as soon as something else lies there. It doesn't look at what.
func (s System) Number() uint32 {
	b := C.CString(s.board)
	defer C.free(unsafe.Pointer(b))
	return uint32(C.pi_number(b))
}

// Files are those in the clipboard. macOS may ask the person about it, so this is only for when he pastes.
func (s System) Files() (paths []string, number uint32) {
	b := C.CString(s.board)
	defer C.free(unsafe.Pointer(b))
	number = s.Number()
	return taken(C.pi_files(b)), number
}

// SetFiles puts files there, if over says yes to the number of what lies there now. Otherwise the number is 0.
func (s System) SetFiles(paths []string, over func(uint32) bool) (uint32, error) {
	if !over(s.Number()) {
		return 0, nil
	}
	b, l := C.CString(s.board), list(paths)
	defer C.free(unsafe.Pointer(b))
	defer C.free(unsafe.Pointer(l))
	n := uint32(C.pi_set_files(b, l))
	if n == 0 {
		return 0, errors.New("macOS hasn't taken the files into its clipboard")
	}
	return n, nil
}

// Dropped are the files that somebody has just dropped on the window. What Wails says about that isn't used: out of
// a link to a web page it makes the file of this Mac that has the same path.
func Dropped([]string) []string { return taken(C.pi_dropped()) }

// Downloads is the person's folder for that.
func Downloads() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads")
}

// Show selects a folder in Finder. Nothing is opened.
func Show(folder string) error {
	p := C.CString(folder)
	defer C.free(unsafe.Pointer(p))
	if !C.pi_show_folder(p) {
		return errors.New("the folder isn't there any more")
	}
	return nil
}

// --- dragging --------------------------------------------------------------------------------

// drag is one dragging. Its methods come from macOS' threads.
type drag struct {
	fetch func() error // only the first call does something
	mu    sync.Mutex
	left  int
	rest  *time.Timer // nothing more comes
	over  chan error
}

// patience is how long a program may take between two files that it has accepted.
const patience = 10 * time.Second

var (
	drags sync.Map // by number, so whoever asks too late finds nothing
	last  atomic.Uint64
)

func (d *drag) end(err error) {
	select {
	case d.over <- err:
	default:
	}
}

func find(n C.uintptr_t) *drag {
	d, _ := drags.Load(uint64(n))
	one, _ := d.(*drag)
	return one
}

//export piFetch
func piFetch(n C.uintptr_t) C.bool {
	d := find(n)
	if d == nil {
		return false
	}
	d.rest.Stop()
	defer d.rest.Reset(patience)
	if err := d.fetch(); err != nil {
		d.end(err)
		return false
	}
	return true
}

//export piWritten
func piWritten(n C.uintptr_t, why *C.char, cancelled C.bool) {
	d := find(n)
	if d == nil || cancelled {
		return
	}
	d.rest.Reset(patience)
	if why != nil {
		d.end(errors.New(C.GoString(why)))
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.left--; d.left == 0 {
		d.end(nil)
	}
}

//export piLetGo
func piLetGo(n C.uintptr_t, taken C.bool) {
	if d := find(n); d != nil && !taken {
		d.end(nil)
	} else if d != nil {
		d.rest.Reset(patience)
	}
}

// Drag lets the person drag files out of the window of this app, whose mouse button is down now. They needn't be
// there yet: they are only promised, and fetch gets them when Finder asks for the first one. Then they move to where
// Finder wants them. A folder has a / at its end, because macOS wants to know that before. Drag returns when the
// dragging is over.
func Drag(paths []string, fetch func() error) error {
	return promised(paths, fetch, func(n C.uintptr_t, l *C.char) bool { return bool(C.pi_drag(n, l)) })
}

var oneDrag sync.Mutex

func promised(paths []string, fetch func() error, begin func(C.uintptr_t, *C.char) bool) error {
	if !oneDrag.TryLock() {
		return errors.New("something is being dragged already")
	}
	defer oneDrag.Unlock()
	d := &drag{fetch: sync.OnceValue(fetch), left: len(paths), over: make(chan error, 1)}
	d.rest = time.AfterFunc(time.Hour, func() { d.end(nil) })
	defer d.rest.Stop()
	n := last.Add(1)
	drags.Store(n, d)
	defer drags.Delete(n)
	l := list(paths)
	defer C.free(unsafe.Pointer(l))
	if !begin(C.uintptr_t(n), l) {
		return errors.New("the button of the mouse isn't down any more")
	}
	return <-d.over
}

// dropOn is for tests: Drag without a mouse, and the files are dropped on this folder.
func dropOn(folder string) func(C.uintptr_t, *C.char) bool {
	return func(n C.uintptr_t, l *C.char) bool {
		f := C.CString(folder)
		defer C.free(unsafe.Pointer(f))
		C.pi_give(n, l, f)
		return true
	}
}
