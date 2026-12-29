package browse

/*
#cgo CFLAGS: -x objective-c -mmacosx-version-min=13.0
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework AppKit
#import <AppKit/AppKit.h>

// macOS lets only the program in front put another one there.
static void front(int process) {
	dispatch_async(dispatch_get_main_queue(), ^{
		NSRunningApplication *to = [NSRunningApplication runningApplicationWithProcessIdentifier:process];
		if (!to) return; // it has just ended
		if (@available(macOS 14.0, *)) {
			[NSApp yieldActivationToApplication:to];
			[to activateFromApplication:NSRunningApplication.currentApplication options:0];
		}
	});
}
*/
import "C"

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Window is the process from the app's side.
type Window struct {
	pipe    *pipe
	process *os.Process
	over    chan struct{} // it has ended
	in      io.Closer
	folder  string
	shown   sync.Once
	close   sync.Once
}

// Possible says whether this macOS has what a safe window needs: WebKit takes a proxy only from 14 on.
func Possible() bool {
	v, err := unix.Sysctl("kern.osproductversion")
	major, _, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(major)
	return err == nil && n >= 14
}

// Open starts the window. b.Folder is where its folder is made: a new one for each window.
func Open(b Begin) (*Window, error) {
	// The names of a place are written as in Place.
	if slices.ContainsFunc(append(slices.Clone(b.Own), b.Start), func(s string) bool { s, _, _ = strings.Cut(s, " "); return ofThisMac(s) }) {
		return nil, errors.New("this address is one of this Mac itself")
	}
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(b.Folder, 0o700); err != nil {
		return nil, err
	}
	if b.Folder, err = os.MkdirTemp(b.Folder, "page"); err != nil {
		return nil, err
	}
	w := &Window{folder: b.Folder, over: make(chan struct{})}
	if err := w.start(program, b); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func (w *Window) start(program string, b Begin) error {
	c := exec.Command(program, Word)
	in, e1 := c.StdinPipe()
	out, e2 := c.StdoutPipe()
	if err := errors.Join(e1, e2, c.Start()); err != nil {
		return err
	}
	w.in, w.process = in, c.Process
	go func() { _ = c.Wait(); close(w.over) }()
	w.pipe = newPipe(out, in)
	return w.pipe.say(b) // it does nothing before that, and ends when this pipe does: whatever becomes of the app
}

// Dir is the folder of this window. It goes with it.
func (w *Window) Dir() string { return w.folder }

func (w *Window) Tell(o Order) error {
	if o.Do == Front {
		C.front(C.int(w.process.Pid))
	}
	return w.pipe.say(o)
}

func (w *Window) Next() (News, error) {
	n, err := hear[News](w.pipe)
	if err == nil {
		w.shown.Do(func() { _ = w.Tell(Order{Do: Front}) })
	}
	return n, err
}

// Close ends the window with its browser, and deletes everything that the page has stored.
func (w *Window) Close() {
	w.close.Do(func() {
		if w.process != nil {
			w.in.Close()
			_ = w.process.Kill()
			<-w.over
		}
		_ = os.RemoveAll(w.folder)
	})
}
