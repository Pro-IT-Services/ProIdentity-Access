package rdphelper

/*
#include <sys/types.h>
int sandbox_check(pid_t pid, const char *operation, int type, ...); // Apple has it in no header

static int boxed(pid_t pid) { return sandbox_check(pid, "network-outbound", 0) == 1; }
*/
import "C"

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Process is a helper in its box, which Start has just started. These are the ends of whoever started it.
type Process struct {
	In, Out *os.File // its standard input and output
	Socket  net.Conn // the other end of its socket
	Memory  *os.File // for View

	process *os.Process
}

// profile is the box: everything is refused but these lines. So the helper has no network, no files, no other
// programs and none of macOS' services, and clipboard, screen, camera, keychain and windows are such services.
// "deny default" leaves out two things, so they are refused by name: what other programs were started with, where
// passwords often stand, and the serial number of this Mac.
// It can read only itself and what each program needs to start (the names in "/", too), and see what kind of
// processor there is. Of all other files it can only find out whether one is there. What it got from Start stays
// open: standard input and output, one socket, and the memory for the picture.
const profile = `(version 1)
(deny default)
(deny process-info* iokit-get-properties)
(allow process-info* (target self))
(allow process-exec* (literal (param "HELPER")))
(allow file-read* (literal "/") (literal "/usr/lib/dyld") (literal (param "HELPER")))
(allow file-map-executable (literal "/usr/lib/dyld") (literal (param "HELPER")))
(allow sysctl-read (sysctl-name-prefix "hw."))`

// sandboxExec is a variable for tests.
var sandboxExec = "/usr/bin/sandbox-exec"

// Start runs the helper (exe is its whole path) with the numbers 3 for the socket and 4 for the memory. The box is
// there before its first instruction. It gets 512 MB, and ends with Close, or by itself when its standard input
// does. Apple calls sandbox-exec outdated, so Start asks macOS whether the box is really there: nothing gets a password
// without it.
func Start(exe string) (p *Process, err error) {
	p = &Process{}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	if exe, err = filepath.EvalSymlinks(exe); err != nil { // the box knows only real paths
		return p, err
	}
	var in, out *os.File
	if in, p.In, err = os.Pipe(); err != nil {
		return p, err
	}
	defer in.Close()
	if p.Out, out, err = os.Pipe(); err != nil {
		return p, err
	}
	defer out.Close()
	var socket *os.File
	if p.Socket, socket, err = pair(); err != nil {
		return p, err
	}
	defer socket.Close()
	if p.Memory, err = memory(); err != nil {
		return p, err
	}
	c := exec.Command(sandboxExec, "-D", "HELPER="+exe, "-p", profile, exe, "3", "4")
	c.Stdin, c.Stdout = in, out // and nothing for errors: FreeRDP's words could hold anything
	c.ExtraFiles = []*os.File{socket, p.Memory}
	c.Env, c.Dir = []string{"WLOG_LEVEL=OFF"}, "/"
	if err = c.Start(); err != nil {
		return p, fmt.Errorf("starting the RDP helper: %w", err)
	}
	p.process = c.Process
	over := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(over)
	}()
	go func() { // macOS has no limit for the memory of a process. A hostile server can fill 2 GB within half a second
		for {
			select {
			case <-over:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if n, err := used(c.Process.Pid); err != nil || n > 512<<20 {
				_ = c.Process.Kill()
			}
		}
	}()
	for range 250 { // sandbox-exec makes it within milliseconds, and then becomes the helper
		if C.boxed(C.pid_t(c.Process.Pid)) != 0 {
			return p, nil
		}
		select {
		case <-over:
		case <-time.After(20 * time.Millisecond):
		}
	}
	return p, errors.New("the box of the RDP helper isn't there")
}

// used is how much memory a process has, as macOS shows it to people.
func used(pid int) (uint64, error) {
	const pidRusage = 9
	var u struct { // rusage_info_v0
		_         [16]byte
		_         [7]uint64
		footprint uint64
		_         [2]uint64
	}
	if _, _, e := unix.Syscall6(unix.SYS_PROC_INFO, pidRusage, uintptr(pid), 0, 0, uintptr(unsafe.Pointer(&u)), 0); e != 0 {
		return 0, e
	}
	return u.footprint, nil
}

// pair are two ends that nobody else can reach. The second one is for the helper.
func pair() (net.Conn, *os.File, error) {
	syscall.ForkLock.RLock() // no other program starts before both are closed to it
	two, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(two[0])
		unix.CloseOnExec(two[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	ours, its := os.NewFile(uintptr(two[0]), "socket"), os.NewFile(uintptr(two[1]), "socket")
	defer ours.Close() // the next line makes a copy
	c, err := net.FileConn(ours)
	if err != nil {
		its.Close()
		return nil, nil, err
	}
	return c, its, nil
}

// memory has no name any more when it is returned, so nobody else can open it, and it never lies on the disk.
func memory() (*os.File, error) {
	name, err := unix.BytePtrFromString("/pi." + rand.Text()[:20])
	if err != nil {
		return nil, err
	}
	syscall.ForkLock.RLock()
	fd, _, e := unix.Syscall(unix.SYS_SHM_OPEN, uintptr(unsafe.Pointer(name)), unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0o600)
	if e == 0 {
		unix.CloseOnExec(int(fd))
	}
	syscall.ForkLock.RUnlock()
	if e != 0 {
		return nil, fmt.Errorf("shm_open: %w", e)
	}
	f := os.NewFile(fd, "memory")
	if _, _, e = unix.Syscall(unix.SYS_SHM_UNLINK, uintptr(unsafe.Pointer(name)), 0, 0); e == 0 {
		err = unix.Ftruncate(int(fd), Memory)
	} else {
		err = fmt.Errorf("shm_unlink: %w", e)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Close ends the helper, and closes what is still open here.
func (p *Process) Close() {
	if p.process != nil {
		_ = p.process.Kill()
	}
	if p.Memory != nil {
		p.Memory.Close()
	}
	p.Release()
}

// Release closes our ends of pipes and socket. The helper sees that and ends, too.
func (p *Process) Release() {
	for _, f := range []*os.File{p.In, p.Out} {
		if f != nil {
			f.Close()
		}
	}
	if p.Socket != nil {
		p.Socket.Close()
	}
}

// View shows the memory for New. It can only be read. done has to be called after the last look.
func View(memory *os.File) (view []byte, done func(), err error) {
	view, err = unix.Mmap(int(memory.Fd()), 0, Memory, unix.PROT_READ, unix.MAP_SHARED)
	return view, func() { _ = unix.Munmap(view) }, err
}
