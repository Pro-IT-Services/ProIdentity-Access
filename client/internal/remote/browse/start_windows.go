package browse

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var allowForeground = user32.NewProc("AllowSetForegroundWindow")

// mostMemory is for each process of the window. A page of a device that never ends would otherwise fill this
// computer within a minute. The browser then ends only what shows the page. Tests need less.
var mostMemory uintptr = 2 << 30

// Window is the process from the app's side.
type Window struct {
	pipe    *pipe
	process int
	in      io.Closer
	job     windows.Handle
	folder  string
	close   sync.Once
}

// Possible: every Windows that the app runs on has what the window needs.
func Possible() bool { return true }

// Open starts the window. b.Folder is where the browser's folder is made: a new one for each window.
func Open(b Begin) (*Window, error) {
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
	w := &Window{folder: b.Folder}
	if err := w.start(program, b); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func (w *Window) start(program string, b Begin) error {
	// Whatever becomes of the app: window and browser end with it.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	w.job = job
	limit := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY}, ProcessMemoryLimit: mostMemory}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limit)), uint32(unsafe.Sizeof(limit))); err != nil {
		return err
	}
	c := exec.Command(program, Word)
	in, e1 := c.StdinPipe()
	out, e2 := c.StdoutPipe()
	if err := errors.Join(e1, e2, c.Start()); err != nil {
		return err
	}
	w.in, w.process = in, c.Process.Pid
	go c.Wait()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err != nil {
		_ = c.Process.Kill()
		return err
	}
	w.pipe = newPipe(out, in)
	return w.pipe.say(b) // it does nothing before that
}

func (w *Window) Tell(o Order) error {
	if o.Do == Front { // Windows lets only the program in front put another one there
		_, _, _ = allowForeground.Call(uintptr(w.process))
	}
	return w.pipe.say(o)
}
func (w *Window) Next() (News, error) { return hear[News](w.pipe) }

// Dir is the folder of this window. It goes with it.
func (w *Window) Dir() string { return w.folder }

// Close ends the window with its browser, and deletes everything that the page has stored.
func (w *Window) Close() {
	w.close.Do(func() {
		if w.in != nil {
			w.in.Close()
		}
		if w.job != 0 {
			_ = windows.TerminateJobObject(w.job, 1)
			windows.CloseHandle(w.job)
		}
		for range 50 { // until the last of its processes is gone
			if os.RemoveAll(w.folder) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
}
