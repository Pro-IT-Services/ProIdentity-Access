package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"proidentity/remote/local/child"
)

func TestMain(m *testing.M) {
	if as := os.Getenv("LOCKED_AS"); as == "agent" {
		withoutLocalSockets()
		return
	} else if as == "box" {
		inBox()
		return
	} else if as == "files" {
		onlyFiles()
		return
	} else if as != "" {
		locked(as == "relay")
		return
	}
	os.Exit(m.Run())
}

// What somebody would try who has taken over the program. All of it must be refused.
func attacks(port int) map[string]func() error {
	errno := func(e syscall.Errno) error {
		if e == 0 {
			return nil
		}
		return e
	}
	socket := func(domain, kind, protocol int) func() error {
		return func() error { _, err := unix.Socket(domain, kind, protocol); return err }
	}
	set := func(level, name, value int) func() error {
		return func() error { return unix.SetsockoptInt(port, level, name, value) }
	}
	raw := func(nr, a, b uintptr) func() error {
		return func() error { _, _, e := unix.RawSyscall(nr, a, b, 0); return errno(e) }
	}
	return map[string]func() error{
		"read a file":            func() error { _, err := os.ReadFile("/etc/passwd"); return err },
		"read its start values":  func() error { _, err := os.ReadFile("/proc/self/environ"); return err },
		"write a file":           func() error { return os.WriteFile("/tmp/pi-sandbox-test", nil, 0o600) },
		"delete a file":          func() error { return unix.Unlink("/tmp/pi-sandbox-test") },
		"start a program":        func() error { return exec.Command("/bin/true").Run() },
		"become another program": func() error { return unix.Exec("/nonexistent", nil, nil) },
		"open a TCP connection":  func() error { _, err := net.DialTimeout("tcp", "127.0.0.1:9", time.Second); return err },
		"open a port":            func() error { _, err := net.Listen("tcp", "127.0.0.1:0"); return err },
		"TCP socket":             socket(unix.AF_INET, unix.SOCK_STREAM, 0),
		"UDP socket":             socket(unix.AF_INET6, unix.SOCK_DGRAM, 0),
		"raw network socket":     socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP),
		"the network card":       socket(unix.AF_PACKET, unix.SOCK_RAW, 0),
		"network settings":       socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE),
		"the host computer":      socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0),
		"another process":        func() error { return unix.Kill(os.Getppid(), 0) },
		"end another process":    func() error { return unix.Tgkill(os.Getppid(), os.Getppid(), 0) },
		"memory of the parent": func() error {
			b := make([]byte, 8)
			_, err := unix.ProcessVMReadv(os.Getppid(), []unix.Iovec{{Base: &b[0], Len: 8}}, []unix.RemoteIovec{{Base: 0x400000, Len: 8}}, 0)
			return err
		},
		"new program code": func() error {
			_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_ANON|unix.MAP_PRIVATE)
			return err
		},
		"its own namespaces": raw(unix.SYS_UNSHARE, unix.CLONE_NEWUSER, 0),
		"a new process":      raw(unix.SYS_CLONE, unix.CLONE_SIGHAND, 0), // a wrong value, so that none is really made
		"io_uring": func() error {
			var p [120]byte
			_, _, e := unix.RawSyscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p[0])), 0)
			return errno(e)
		},
		"kernel programs": raw(unix.SYS_BPF, 0, 0),
		"kernel keys":     func() error { _, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false); return err },
		"a filter on its port": func() error {
			f := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K}}
			return unix.SetsockoptSockFprog(port, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &f[0]})
		},
		"its port on one card":       func() error { return unix.BindToDevice(port, "lo") },
		"packets that don't get far": set(unix.IPPROTO_IP, unix.IP_TTL, 1),
		"no room for packets":        set(unix.SOL_SOCKET, unix.SO_RCVBUF, 1),
		// The number of an allowed one on another level.
		"TCP's setting on another level": set(unix.SOL_SOCKET, unix.TCP_KEEPIDLE, 1),
		"a setting of IP":                set(unix.IPPROTO_IP, unix.SO_KEEPALIVE, 1),
	}
}

// locked is the program: it locks itself, attacks, and shows that its own work goes on.
func locked(relay bool) {
	port, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	listener, err2 := net.Listen("tcp", "127.0.0.1:0")
	client, err3 := net.Dial("tcp", listener.Addr().String())
	if err := errors.Join(err, err2, err3); err != nil {
		fmt.Println("ERROR", err)
		return
	}
	defer client.Close()
	number := 0
	raw, _ := port.SyscallConn()
	raw.Control(func(fd uintptr) { number = int(fd) })
	list := attacks(number)
	if os.Getenv("UNLOCKED") == "" {
		if err := Lock(relay); err != nil {
			fmt.Println("ERROR", err)
			return
		}
	}
	fmt.Println("LOCKED")
	os.Stdin.Read(make([]byte, 1)) // the test looks at the process
	for name, f := range list {
		// Only a refusal of the kernel counts. Any other error could be a wrong value here.
		if err := f(); !errors.Is(err, unix.EPERM) {
			fmt.Printf("POSSIBLE %s: %v\n", name, err)
		}
	}
	if os.Getenv("UNLOCKED") != "" {
		return // its port is spoiled now
	}
	// Threads, memory and time, as a busy program needs them.
	done := make(chan int)
	for range 50 {
		go func() { b := make([]byte, 1<<20); runtime.GC(); time.Sleep(time.Millisecond); done <- len(b) }()
	}
	for range 50 {
		<-done
	}
	if _, err := port.WriteTo([]byte("x"), port.LocalAddr()); err != nil {
		fmt.Println("ERROR its own port:", err)
	}
	if n, _, err := port.ReadFrom(make([]byte, 10)); n != 1 {
		fmt.Println("ERROR its own port:", err)
	}
	local, err := net.Dial("unix", os.Getenv("LOCAL"))
	if err == nil {
		local.Write([]byte("hello"))
		b := make([]byte, 5)
		_, err = io.ReadFull(local, b)
	}
	if err != nil {
		fmt.Println("ERROR local socket:", err)
	}
	// Go would try again for ever, so without it.
	raw2, _ := listener.(*net.TCPListener).SyscallConn()
	raw2.Control(func(fd uintptr) {
		_, _, err := unix.Accept4(int(fd), unix.SOCK_CLOEXEC)
		if accepted := err == nil; accepted != relay {
			fmt.Printf("ERROR accepting: %v\n", err)
		}
	})
	fmt.Println("DONE")
}

// withoutLocalSockets is the agent of a device: no local socket on any thread, and everything else as before.
func withoutLocalSockets() {
	fmt.Println("LOCKED")
	if c, err := net.Dial("unix", os.Getenv("LOCAL")); err != nil {
		fmt.Println("ERROR before:", err)
	} else {
		c.Close()
	}
	if err := NoLocalSockets(); err != nil {
		fmt.Println("ERROR", err)
	}
	for range 20 {
		if _, err := net.Dial("unix", os.Getenv("LOCAL")); !errors.Is(err, unix.EPERM) {
			fmt.Println("POSSIBLE:", err)
		}
	}
	var p [120]byte
	if _, _, e := unix.RawSyscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p[0])), 0); e != unix.EPERM {
		fmt.Println("POSSIBLE io_uring:", e)
	}
	if os.Getenv("X32") != "" {
		_, _, e := unix.RawSyscall(0x40000000+unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM, 0)
		fmt.Println("POSSIBLE the second numbering:", e)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		_, err = net.Dial("tcp", l.Addr().String())
	}
	if err = errors.Join(err, exec.Command("/bin/true").Run()); err != nil {
		fmt.Println("ERROR after:", err)
	}
	fmt.Println("DONE")
}

func TestNoLocalSockets(t *testing.T) {
	if said, _ := run(t, "LOCKED_AS=agent"); said != "LOCKED\nDONE\n" {
		t.Error(said)
	}
	if said, _ := run(t, "LOCKED_AS=agent", "X32=1"); said != "LOCKED\n" { // it is ended at once
		t.Error(said)
	}
}

// inBox tries what a file of a stranger could try once it has taken over ClamAV or 7-Zip, and what these two need.
func inBox() {
	if err := Box(); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("LOCKED")
	io.ReadAll(os.Stdin)
	for what, nr := range map[string][4]uintptr{
		"a TCP socket":            {unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM},
		"a local socket":          {unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM},
		"a netlink socket":        {unix.SYS_SOCKET, unix.AF_NETLINK, unix.SOCK_RAW},
		"io_uring":                {unix.SYS_IO_URING_SETUP, 1},
		"another program":         {unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(os.Getppid())},
		"a namespace of its own":  {unix.SYS_UNSHARE, unix.CLONE_NEWUSER},
		"a child with one":        {unix.SYS_CLONE, unix.CLONE_NEWUSER | uintptr(unix.SIGCHLD)},
		"a program in the kernel": {unix.SYS_BPF},
	} {
		if _, _, e := unix.RawSyscall(nr[0], nr[1], nr[2], nr[3]); e != unix.EPERM {
			fmt.Println(what+":", e)
		}
	}
	if _, _, e := unix.RawSyscall(unix.SYS_CLONE3, 0, 0, 0); e != unix.ENOSYS {
		fmt.Println("clone3:", e)
	}
	// Its children have the same lock, and they are what it is for.
	if os.Getenv("CHILD") == "" {
		c := exec.Command("/proc/self/exe")
		c.Env = append(os.Environ(), "CHILD=1")
		if b, err := c.CombinedOutput(); err != nil || string(b) != "LOCKED\nDONE\n" {
			fmt.Printf("a child: %q, %v\n", b, err)
		}
	}
	fmt.Println("DONE")
}

// onlyFiles is a box that may see one folder, and read one more.
func onlyFiles() {
	fmt.Println("LOCKED")
	io.ReadAll(os.Stdin)
	own, read := os.Getenv("OWN"), os.Getenv("READ")
	me, _ := os.ReadFile("/proc/self/exe")
	if err := errors.Join(Box(), Files(own, read, own+"/nothing")); err != nil {
		fmt.Println(err)
		return
	}
	done := make(chan error)
	for range 20 { // on every thread
		go func() {
			runtime.LockOSThread()
			_, err := os.ReadFile("/etc/passwd")
			done <- err
		}()
	}
	for range 20 {
		if err := <-done; !errors.Is(err, os.ErrPermission) {
			fmt.Println("a file of the system:", err)
		}
	}
	if b, err := os.ReadFile(read + "/a"); err != nil || string(b) != "a" {
		fmt.Println("what it may read:", err)
	}
	if err := os.WriteFile(read+"/b", nil, 0o600); err == nil {
		fmt.Println("it writes where it may only read")
	}
	if err := errors.Join(os.Mkdir(own+"/x", 0o700), os.WriteFile(own+"/x/program", me, 0o700), os.Rename(own+"/x/program", own+"/program")); err != nil && !errors.Is(err, unix.EXDEV) {
		fmt.Println("its own folder:", err)
	}
	for _, p := range []string{own + "/program", own + "/x/program"} {
		if err := exec.Command(p).Run(); err == nil || !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
			fmt.Println("a program from its own folder:", err)
		}
	}
	fmt.Println("DONE")
}

func TestFiles(t *testing.T) {
	own, read := child.Folder(t), child.Folder(t)
	if err := errors.Join(os.Chmod(own, 0o777), os.Chmod(read, 0o777), os.WriteFile(read+"/a", []byte("a"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if said, _ := run(t, "LOCKED_AS=files", "OWN="+own, "READ="+read); said != "LOCKED\nDONE\n" {
		t.Error(said)
	}
}

func TestBox(t *testing.T) {
	if said, _ := run(t, "LOCKED_AS=box"); said != "LOCKED\nDONE\n" {
		t.Error(said)
	}
}

func run(t *testing.T, env ...string) (said string, owner int) {
	t.Helper()
	path := child.Folder(t) + "/s"
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	os.Chmod(path, 0o666)
	go func() {
		if c, err := l.Accept(); err == nil {
			io.Copy(c, c)
		}
	}()
	cmd := child.Command(t, append(env, "LOCAL="+path)...)
	if os.Getuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 64103, Gid: 64103}}
	}
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	first := make([]byte, len("LOCKED\n"))
	io.ReadFull(out, first)
	var s unix.Stat_t
	unix.Stat(fmt.Sprintf("/proc/%d/environ", cmd.Process.Pid), &s)
	in.Close()
	rest, _ := io.ReadAll(out)
	cmd.Wait()
	return string(first) + string(rest), int(s.Uid)
}

func TestLocked(t *testing.T) {
	for _, as := range []string{"tunnel", "relay"} {
		said, owner := run(t, "LOCKED_AS="+as)
		if said != "LOCKED\nDONE\n" {
			t.Errorf("%s:\n%s", as, said)
		}
		// The kernel gives such a process to root, so its own user can't look into it either.
		if os.Getuid() == 0 && owner != 0 {
			t.Errorf("%s: the memory can be read by user %d", as, owner)
		}
	}
}

// The attacks themselves are right: without the lock most of them work.
func TestUnlocked(t *testing.T) {
	said, _ := run(t, "LOCKED_AS=relay", "UNLOCKED=1")
	possible := 0
	for line := range strings.Lines(said) {
		if strings.HasPrefix(line, "POSSIBLE") {
			possible++
		}
	}
	if all := len(attacks(0)); possible < all*2/3 {
		t.Errorf("%d of %d attacks:\n%s", possible, all, said)
	}
}

func TestEveryCallIsThereOnce(t *testing.T) {
	list := slices.Clone(allowed)
	slices.Sort(list)
	if len(slices.Compact(list)) != len(allowed) {
		t.Error("a system call stands twice in the list")
	}
}
