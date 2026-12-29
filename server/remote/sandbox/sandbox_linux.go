// Package sandbox lets relay and tunnel give up what they don't need any more, for good and
// for all their threads. It needs no root, works in Docker and in Proxmox containers, and the
// kernel enforces it even if the program is taken over later.
//
// It isn't enough by itself: a socket that the program was given can still send to anybody.
// The firewall holds that back (section 1.5 of the design).
package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What a running Go program with local sockets and handed-over ports needs. Everything else
// is refused, above all opening files, starting programs, new network sockets, and looking
// at other processes.
var allowed = []uint32{
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PREAD64, unix.SYS_CLOSE,
	unix.SYS_SENDTO, unix.SYS_RECVFROM, unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG,
	unix.SYS_CONNECT, unix.SYS_SHUTDOWN, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, unix.SYS_GETSOCKOPT,
	unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_CREATE1, unix.SYS_EVENTFD2, unix.SYS_PIPE2, unix.SYS_FCNTL,
	unix.SYS_FUTEX, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
	unix.SYS_MUNMAP, unix.SYS_MADVISE,
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK, unix.SYS_GETPID, unix.SYS_GETTID,
	unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_GETRANDOM, unix.SYS_GETRUSAGE, unix.SYS_RESTART_SYSCALL,
	unix.SYS_TIMER_CREATE, unix.SYS_TIMER_SETTIME, unix.SYS_TIMER_DELETE, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
}

// The only settings that Go makes on sockets it opens or accepts. The others would change a
// port that Control gets back: a filter, for example, would make it deaf for good.
var settings = [][2]uint32{
	{unix.SOL_SOCKET, unix.SO_BROADCAST},
	{unix.SOL_SOCKET, unix.SO_KEEPALIVE}, {unix.IPPROTO_TCP, unix.TCP_NODELAY},
	{unix.IPPROTO_TCP, unix.TCP_KEEPIDLE}, {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT},
}

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
func jump(code uint16, k uint32, t, f uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, K: k, Jt: t, Jf: f}
}

const (
	load   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	equal  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	anyBit = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	ret    = unix.BPF_RET | unix.BPF_K

	offNr, offArch, offArgs = 0, 4, 16

	allow  = unix.SECCOMP_RET_ALLOW
	refuse = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
)

// arg is the low half of a system call's argument on a little-endian processor.
func arg(n uint32) uint32 { return offArgs + 8*n }

func architecture() (uint32, error) {
	arch := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	if arch == 0 {
		return 0, fmt.Errorf("no rules for %s", runtime.GOARCH)
	}
	return arch, nil
}

func program(pid uint32, accepts bool) ([]unix.SockFilter, error) {
	arch, err := architecture()
	if err != nil {
		return nil, err
	}
	p := []unix.SockFilter{
		stmt(load, offArch),
		jump(equal, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(load, offNr),
	}
	list := allowed
	if accepts {
		list = append(list[:len(list):len(list)], unix.SYS_ACCEPT4)
	}
	for _, nr := range list {
		p = append(p, jump(equal, nr, 0, 1), stmt(ret, allow))
	}
	when := func(nr, argument uint32, test unix.SockFilter) {
		p = append(p, jump(equal, nr, 0, 4), stmt(load, arg(argument)), test, stmt(ret, allow), stmt(ret, refuse))
	}
	when(unix.SYS_SOCKET, 0, jump(equal, unix.AF_UNIX, 0, 1))      // only local sockets
	when(unix.SYS_CLONE, 0, jump(anyBit, unix.CLONE_THREAD, 0, 1)) // threads yes, processes no
	when(unix.SYS_MMAP, 2, jump(anyBit, unix.PROT_EXEC, 1, 0))     // no new program code
	when(unix.SYS_TGKILL, 0, jump(equal, pid, 0, 1))               // Go interrupts its own threads

	p = append(p, jump(equal, unix.SYS_SETSOCKOPT, 0, uint8(5*len(settings)+1)))
	for _, s := range settings {
		p = append(p, stmt(load, arg(1)), jump(equal, s[0], 0, 3), stmt(load, arg(2)), jump(equal, s[1], 0, 1), stmt(ret, allow))
	}
	return append(p, stmt(ret, refuse), stmt(ret, refuse)), nil
}

// Must is Lock, and ends the program if the kernel refuses that: none of ours goes on without it.
func Must(accepts bool) {
	if err := Lock(accepts); err != nil {
		fmt.Println("this program can't lock itself, so it ends:", err)
		os.Exit(1)
	}
}

// Lock can't be undone. Files and sockets that are open already stay usable. accepts is for
// the relay: it takes connections on ports that it was given. A program with C in it would
// need more for its threads. Ours have none.
func Lock(accepts bool) error {
	p, err := program(uint32(unix.Getpid()), accepts)
	if err != nil {
		return err
	}
	return keep(p)
}

// NoLocalSockets is for the agent of a device. Its unit lets the starter talk to systemd, and the agent, which has the
// network, needs no program on this computer that listens there.
func NoLocalSockets() error {
	arch, err := architecture()
	if err != nil {
		return err
	}
	return keep([]unix.SockFilter{
		stmt(load, offArch),
		jump(equal, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(load, offNr),
		// A second numbering of all calls, only on amd64 (x32).
		jump(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, 0x40000000, 0, 1),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		// io_uring opens sockets, too, and no filter sees it.
		jump(equal, unix.SYS_IO_URING_SETUP, 2, 0),
		jump(equal, unix.SYS_IO_URING_ENTER, 1, 0),
		jump(equal, unix.SYS_IO_URING_REGISTER, 0, 1),
		stmt(ret, refuse),
		jump(equal, unix.SYS_SOCKET, 0, 3),
		stmt(load, arg(0)),
		jump(equal, unix.AF_UNIX, 0, 1),
		stmt(ret, refuse),
		stmt(ret, allow),
	})
}

// closed are the calls that nothing in a box needs: whatever leads to a network or another program's memory, and the parts of the kernel
// in which most holes were found.
var closed = []uint32{
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_KCMP, unix.SYS_PIDFD_GETFD,
	unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
	unix.SYS_OPEN_TREE, unix.SYS_MOVE_MOUNT, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR,
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_KEYCTL,
	unix.SYS_SHMGET, unix.SYS_MSGGET, unix.SYS_SEMGET, unix.SYS_MQ_OPEN, // they stay when all programs of a user have ended
	unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE, unix.SYS_KEXEC_LOAD, unix.SYS_NAME_TO_HANDLE_AT, unix.SYS_OPEN_BY_HANDLE_AT,
}

// Box is for the program in which a scanner opens files of strangers (docs/internal/first-terminal.md, "The box"), before it has seen the
// first byte of one. It may still read and write files and start programs, and those inherit all of this: ClamAV and 7-Zip. Which files and how
// much of everything, its own user and its limits decide.
func Box() error {
	arch, err := architecture()
	if err != nil {
		return err
	}
	p := []unix.SockFilter{
		stmt(load, offArch),
		jump(equal, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(load, offNr),
		jump(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, 0x40000000, 0, 1), // as in NoLocalSockets
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
	}
	for _, nr := range closed {
		p = append(p, jump(equal, nr, 0, 1), stmt(ret, refuse))
	}
	return keep(append(p,
		// No filter can look into what clone3 is asked for. So it isn't there, and everybody takes clone.
		jump(equal, unix.SYS_CLONE3, 0, 1),
		stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)),
		jump(equal, unix.SYS_CLONE, 0, 3),
		stmt(load, arg(0)),
		jump(anyBit, unix.CLONE_NEWUSER|unix.CLONE_NEWNS|unix.CLONE_NEWNET|unix.CLONE_NEWPID|unix.CLONE_NEWIPC|unix.CLONE_NEWUTS|unix.CLONE_NEWCGROUP, 0, 1),
		stmt(ret, refuse),
		stmt(ret, allow),
	))
}

// keep gives this program a filter for good.
func keep(p []unix.SockFilter) error {
	// Needed for a filter without root. The second call below copies it to all threads.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	// Nobody may read its memory (and keys) through /proc or a crash file either.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("dumpable: %w", err)
	}
	f := unix.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	r, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&f)))
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d couldn't follow", r)
	}
	return nil
}
