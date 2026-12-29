package rdphelper

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// This test is also the program in the box: somebody has taken the helper over and tries what he can.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "3" && os.Args[2] == "4" {
		inside()
		return
	}
	os.Exit(m.Run())
}

func inside() {
	view, err := unix.Mmap(4, 0, Memory, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err == nil {
		view[Memory-1] = 7
	}
	fmt.Println("memory", err)
	b := make([]byte, 5)
	n, _ := unix.Read(3, b)
	fmt.Println("socket", n, string(b))

	lines := bufio.NewScanner(os.Stdin)
	next := func() string { lines.Scan(); return lines.Text() }
	file, address := next(), next()
	parent, _ := strconv.Atoi(next())
	other, _ := strconv.Atoi(next())
	try := func(what string, err error) { fmt.Printf("%s: %v\n", what, err == nil) }
	_, err = os.ReadFile(file)
	try("the person's file", err)
	try("a new file beside it", os.WriteFile(file+"2", nil, 0o600))
	_, err = os.ReadDir(filepath.Dir(file))
	try("the names in its folder", err)
	c, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err == nil {
		c.Close()
	}
	try("a port of this computer", err)
	_, err = net.Listen("tcp", "127.0.0.1:0")
	try("a port of its own", err)
	try("a signal to the app", syscall.Kill(parent, 0))
	try("the helper of another session", syscall.Kill(other, 0))
	try("another program", exec.Command("/usr/bin/true").Run())
	_, err = user.LookupId("0")
	try("a service of macOS", err)
	try("the environment of the app", environment(parent))
	fmt.Println("over")
	if next() == "fill" {
		much := make([]byte, 600<<20)
		for i := 0; i < len(much); i += 4096 {
			much[i] = 1
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		fmt.Println(much[4096])
	}
}

// environment reads what another process was started with. Passwords often stand there.
func environment(pid int) error {
	name, b := [3]int32{1, 49, int32(pid)}, make([]byte, 1<<20) // KERN_PROCARGS2
	n := len(b)
	if _, _, e := unix.Syscall6(unix.SYS_SYSCTL, uintptr(unsafe.Pointer(&name)), 3, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0); e != 0 {
		return e
	}
	if !bytes.Contains(b[:n], []byte("PATH=")) {
		return fmt.Errorf("no PATH in %d bytes", n)
	}
	return nil
}

// The box holds: from inside there is only the memory for the picture, the socket and the two pipes. The real helper
// is signed so that it can't make code while it runs, either. That is tried where it is built.
func TestBox(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Start(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	other, err := Start(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := environment(os.Getpid()); err != nil {
		t.Fatal("out here it has to work: ", err)
	}
	file := filepath.Join(t.TempDir(), "private.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = p.Socket.Write([]byte("hello"))
	fmt.Fprintf(p.In, "%s\n%s\n%d\n%d\n", file, l.Addr(), os.Getpid(), other.process.Pid)
	got := map[string]bool{}
	lines := bufio.NewScanner(p.Out)
	for lines.Scan() && lines.Text() != "over" {
		t.Log(lines.Text())
		got[lines.Text()] = true
	}
	for _, want := range []string{"memory <nil>", "socket 5 hello", "the person's file: false", "a new file beside it: false", "the names in its folder: false", "a port of this computer: false",
		"a port of its own: false", "a signal to the app: false", "the helper of another session: false", "another program: false", "a service of macOS: false",
		"the environment of the app: false"} {
		if !got[want] {
			t.Errorf("not %q", want)
		}
	}
	view, done, err := View(p.Memory)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if len(view) != Memory || view[Memory-1] != 7 {
		t.Error("the picture doesn't arrive")
	}

	if n, err := used(p.process.Pid); err != nil || n < 1<<20 || n > 512<<20 {
		t.Errorf("it uses %d bytes, %v", n, err)
	}
	begun := time.Now()
	fmt.Fprintln(p.In, "fill")
	if lines.Scan(); time.Since(begun) > 10*time.Second {
		t.Error("it may have more than 512 MB")
	}
	other.Release()
	if _, err := io.Copy(io.Discard, other.Out); err == nil {
		t.Error("our end is still open")
	}
	for range 50 {
		if syscall.Kill(other.process.Pid, 0) != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the helper doesn't end with its pipes")
}

// If macOS makes no box one day, the helper ends before anything goes to it.
func TestNoBoxNoHelper(t *testing.T) {
	before := sandboxExec
	defer func() { sandboxExec = before }()
	sandboxExec = filepath.Join(t.TempDir(), "sandbox-exec")
	if err := os.WriteFile(sandboxExec, []byte("#!/bin/sh\nshift 4\nexec \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := Start(exe); err == nil {
		p.Close()
		t.Error("it runs without a box")
	}
}

// A program that starts at the same moment, such as the helper of another session, gets nothing of this one.
func TestOwnHandles(t *testing.T) {
	handles := func() string {
		b, err := exec.Command("/bin/ls", "/dev/fd").Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	alone, over := handles(), make(chan struct{})
	var others sync.WaitGroup
	for range 4 {
		others.Go(func() {
			for {
				select {
				case <-over:
					return
				default:
				}
				c, its, err := pair()
				if err != nil {
					t.Error(err)
					return
				}
				c.Close()
				its.Close()
				m, err := memory()
				if err != nil {
					t.Error(err)
					return
				}
				m.Close()
			}
		})
	}
	for range 100 {
		if got := handles(); got != alone {
			t.Errorf("it has %q instead of %q", got, alone)
			break
		}
	}
	close(over)
	others.Wait()
}
