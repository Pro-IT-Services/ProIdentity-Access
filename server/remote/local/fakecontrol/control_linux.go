// Package fakecontrol plays the server program in the tests of relay and tunnel. No program
// has it.
package fakecontrol

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"proidentity/remote/local"
	"proidentity/remote/local/child"
)

// The numbers the accounts have in our image. Any other would do.
const (
	RelayUser  = 64102
	TunnelUser = 64103
)

// Control has relay or tunnel as a process of its own.
type Control struct {
	t    *testing.T
	Run  string
	Cmd  *exec.Cmd
	Conn *local.Conn
	l    *local.Listener
	End  chan error // of the process
}

// Start needs root, because the program gets another user, as on a real server.
func Start(t *testing.T, user int, env ...string) *Control {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	c := &Control{t: t, Run: child.Folder(t), End: make(chan error, 1)}
	folder := local.RelayFolder(c.Run)
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(folder, RelayUser, RelayUser); err != nil {
		t.Fatal(err)
	}
	var err error
	if c.l, err = local.Listen(local.Path(c.Run)); err != nil {
		t.Fatal(err)
	}
	c.Cmd = child.Command(t, append(env, "RUN="+c.Run)...)
	c.Cmd.Stdout, c.Cmd.Stderr = os.Stdout, os.Stderr
	c.Cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(user), Gid: uint32(user)}}
	if err := c.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { c.End <- c.Cmd.Wait() }()
	t.Cleanup(func() { c.Cmd.Process.Kill(); c.l.Close() })
	return c
}

// NoSandbox is for the program itself, before it does anything: afterwards the kernel doesn't take the sandbox any more,
// because one of its threads has another filter already.
func NoSandbox() {
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		allow := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}
		done <- errors.Join(unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
			unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&unix.SockFprog{Len: 1, Filter: &allow})), 0, 0))
		select {}
	}()
	if err := <-done; err != nil {
		panic(err)
	}
}

// Hello takes the next connection of the program.
func (c *Control) Hello() (local.Message, []int) {
	c.t.Helper()
	got := make(chan *local.Conn, 1)
	go func() {
		if conn, err := c.l.Accept(); err == nil {
			got <- conn
		}
	}()
	select {
	case c.Conn = <-got:
	case <-time.After(10 * time.Second):
		c.t.Fatal("the program doesn't come")
	}
	c.Conn.GiveUpAfter(10 * time.Second)
	m, fds, err := c.Conn.Receive()
	if err != nil || m.Do != "hello" {
		c.t.Fatal(m, err)
	}
	return m, fds
}

// Say sends a message and returns the state that the program answers with.
func (c *Control) Say(m local.Message, fds ...int) local.Message {
	c.t.Helper()
	if err := c.Conn.Send(m, fds...); err != nil {
		c.t.Fatal(m.Do, err)
	}
	c.Conn.GiveUpAfter(10 * time.Second)
	s, _, err := c.Conn.Receive()
	if err != nil {
		c.t.Fatal(m.Do, err)
	}
	for { // it may have told us something by itself just before
		c.Conn.GiveUpAfter(200 * time.Millisecond)
		next, _, err := c.Conn.Receive()
		if err != nil {
			return s
		}
		s = next
	}
}

// Locked says whether the kernel refuses this process what it doesn't need.
func (c *Control) Locked() bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", c.Cmd.Process.Pid))
	if err != nil {
		c.t.Fatal(err)
	}
	return strings.Contains(string(b), "Seccomp:\t2\n") && strings.Contains(string(b), "Seccomp_filters:\t"+filters()+"\n")
}

// filters is how many there are with ours. A container has one of its own already.
func filters() string {
	b, _ := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(b)) {
		if n, ok := strings.CutPrefix(line, "Seccomp_filters:\t"); ok {
			var before int
			fmt.Sscan(n, &before)
			return fmt.Sprint(before + 1)
		}
	}
	return ""
}

// Ended waits for the end of the process and returns its exit code.
func (c *Control) Ended() int {
	c.t.Helper()
	select {
	case <-c.End:
		return c.Cmd.ProcessState.ExitCode()
	case <-time.After(10 * time.Second):
		c.t.Fatal("the program doesn't end")
	}
	return -1
}
