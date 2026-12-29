package rdphelper

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Process is a helper in its box, which Start has just started. These are the ends of whoever started it.
type Process struct {
	In, Out *os.File       // its standard input and output
	Socket  net.Conn       // the other end of its socket
	Memory  windows.Handle // for View

	process, job windows.Handle
}

// Start runs rdphelper.exe (exe is its whole path) so closed that whoever takes it over has nothing but this one
// session: an app container without any right, so no network, no files and no other programs, and the part of
// Windows' kernel for windows, clipboard and pictures of the screen closed from the first moment. The app
// container alone isn't enough for the last ones. It starts no program, makes no code while it runs, gets 512 MB
// and no handle but its own four, and ends when the caller does. Each one has a box of its own, so it can't reach
// that of another session either.
//
// account is the account that it runs with, 0 for that of the caller. who may open the process is a security
// descriptor, "" for the person and SYSTEM.
func Start(exe string, account windows.Token, who string) (p *Process, err error) {
	p = &Process{}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	var in, out *os.File
	if in, p.In, err = os.Pipe(); err != nil {
		return p, err
	}
	defer in.Close()
	if p.Out, out, err = os.Pipe(); err != nil {
		return p, err
	}
	defer out.Close()
	var socket windows.Handle
	if p.Socket, socket, err = pair(); err != nil {
		return p, err
	}
	defer windows.Closesocket(socket)
	if p.Memory, err = windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, Memory, nil); err != nil {
		return p, err
	}
	token, err := boxed(account)
	if err != nil {
		return p, err
	}
	defer token.Close()

	handles := []windows.Handle{windows.Handle(in.Fd()), windows.Handle(out.Fd()), socket, p.Memory}
	for _, h := range handles {
		if err = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return p, err
		}
	}
	defer windows.SetHandleInformation(p.Memory, windows.HANDLE_FLAG_INHERIT, 0)
	attributes, err := windows.NewProcThreadAttributeList(3)
	if err != nil {
		return p, err
	}
	defer attributes.Delete()
	const (
		childProcessPolicy = 0x2000E

		strictHandles   = 1 << 24
		noWin32k        = 1 << 28
		noExtensions    = 1 << 32
		noDynamicCode   = 1 << 36
		noRemoteImages  = 1 << 52
		noLowImages     = 1 << 56
		mitigationsWhat = strictHandles | noWin32k | noExtensions | noDynamicCode | noRemoteImages | noLowImages
	)
	noChild, mitigations := uint32(1), uint64(mitigationsWhat)
	if err = errors.Join(
		attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])),
		attributes.Update(childProcessPolicy, unsafe.Pointer(&noChild), 4),
		attributes.Update(windows.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, unsafe.Pointer(&mitigations), 8)); err != nil {
		return p, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput = handles[0], handles[1] // and nothing for errors: FreeRDP's words could hold anything
	folder, e1 := windows.GetSystemDirectory()
	dir, e2 := windows.UTF16PtrFromString(folder)
	line, e3 := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" %d %d`, exe, socket, p.Memory))
	root, e4 := windows.GetSystemWindowsDirectory()
	quiet, e5 := windows.UTF16FromString("WLOG_LEVEL=OFF")
	environment, e6 := windows.UTF16FromString("SystemRoot=" + root) // without it no socket works
	if err = errors.Join(e1, e2, e3, e4, e5, e6); err != nil {
		return p, err
	}
	environment = append(append(environment, quiet...), 0)
	if who == "" {
		u, err := token.GetTokenUser()
		if err != nil {
			return p, err
		}
		who = "D:P(A;;GA;;;SY)(A;;GA;;;" + u.User.Sid.String() + ")" // and none for boxes, so not from inside one
	}
	d, err := windows.SecurityDescriptorFromString(who)
	if err != nil {
		return p, err
	}
	security := &windows.SecurityAttributes{SecurityDescriptor: d}
	security.Length = uint32(unsafe.Sizeof(*security))
	if p.job, err = box(); err != nil {
		return p, err
	}
	var pi windows.ProcessInformation
	if err = windows.CreateProcessAsUser(token, nil, line, security, security, true,
		windows.DETACHED_PROCESS|windows.CREATE_SUSPENDED|windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &environment[0], dir, &si.StartupInfo, &pi); err != nil {
		return p, fmt.Errorf("starting the RDP helper: %w", err)
	}
	p.process = pi.Process
	defer windows.CloseHandle(pi.Thread)
	if err = windows.AssignProcessToJobObject(p.job, pi.Process); err == nil {
		err = inBox(pi.Process)
	}
	if err == nil {
		_, err = windows.ResumeThread(pi.Thread)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1) // it isn't in the job yet
	}
	return p, err
}

// Close ends the helper, and closes what is still open here.
func (p *Process) Close() {
	for _, h := range []windows.Handle{p.job, p.process, p.Memory} {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
	p.job, p.process, p.Memory = 0, 0, 0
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
func View(memory windows.Handle) (view []byte, done func(), err error) {
	at, err := windows.MapViewOfFile(memory, windows.FILE_MAP_READ, 0, 0, Memory)
	if err != nil {
		return nil, nil, err
	}
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&at)), Memory), func() { _ = windows.UnmapViewOfFile(at) }, nil
}

// alone takes a port for us only. Otherwise another program could share it.
func alone(h windows.Handle) error {
	const exclusive = ^windows.SO_REUSEADDR // SO_EXCLUSIVEADDRUSE
	return windows.SetsockoptInt(h, windows.SOL_SOCKET, exclusive, 1)
}

// pair are two ends of a connection on this computer. h is for the helper. Whoever else connects in this
// moment is sent away.
func pair() (c net.Conn, h windows.Handle, err error) {
	l, err := (&net.ListenConfig{Control: func(_, _ string, r syscall.RawConn) (err error) {
		return errors.Join(r.Control(func(fd uintptr) { err = alone(windows.Handle(fd)) }), err)
	}}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	defer l.Close()
	if h, err = windows.WSASocket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP, nil, 0, windows.WSA_FLAG_OVERLAPPED); err != nil {
		return nil, 0, err
	}
	defer func() {
		if err != nil {
			windows.Closesocket(h)
		}
	}()
	_ = windows.SetsockoptInt(h, windows.IPPROTO_TCP, windows.TCP_NODELAY, 1)
	here := [4]byte{127, 0, 0, 1}
	if err = errors.Join(alone(h), windows.Bind(h, &windows.SockaddrInet4{Addr: here})); err != nil {
		return nil, 0, err
	}
	a, err := windows.Getsockname(h)
	if err != nil {
		return nil, 0, err
	}
	own := fmt.Sprintf("127.0.0.1:%d", a.(*windows.SockaddrInet4).Port)
	if meanwhile != nil {
		meanwhile(l.Addr().String(), own)
	}
	if err = windows.Connect(h, &windows.SockaddrInet4{Port: l.Addr().(*net.TCPAddr).Port, Addr: here}); err != nil {
		return nil, 0, err
	}
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)) // it stands there already, at most behind others
	for {
		if c, err = l.Accept(); err != nil {
			return nil, 0, err
		}
		if c.RemoteAddr().String() == own {
			return c, h, nil
		}
		c.Close()
	}
}

// meanwhile is for tests: somebody else is faster.
var meanwhile func(listens, own string)

// box is the job of one helper.
func box() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	l := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{ProcessMemoryLimit: 512 << 20}
	l.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	l.BasicLimitInformation.ActiveProcessLimit = 1
	nothing := uint32(0xff) // no clipboard, no windows of others, no signing out ...
	_, e1 := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l)))
	_, e2 := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&nothing)), 4)
	if err := errors.Join(e1, e2); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

var (
	pDeriveSID = windows.NewLazySystemDLL("userenv.dll").NewProc("DeriveAppContainerSidFromAppContainerName")
	pRestrict  = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	pCreateBox = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtCreateLowBoxToken")
)

// boxed puts an account into an app container without any right and without any privilege. The documented way
// to do that needs a profile, which would stay in the person's account, and fails without one. Tests give a token
// without a box.
var boxed = func(account windows.Token) (box windows.Token, err error) {
	name, err := windows.UTF16PtrFromString("proidentity.rdphelper." + rand.Text()) // a new box each time
	if err != nil {
		return 0, err
	}
	var sid *windows.SID
	if r, _, _ := pDeriveSID.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid))); r != 0 {
		return 0, fmt.Errorf("the name of the app container: %#x", uint32(r))
	}
	defer windows.FreeSid(sid)
	if account == 0 {
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &account); err != nil {
			return 0, err
		}
		defer account.Close()
	}
	var bare windows.Token
	const disableMaxPrivilege = 1
	if ok, _, e := pRestrict.Call(uintptr(account), disableMaxPrivilege, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&bare))); ok == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	defer bare.Close()
	o := windows.OBJECT_ATTRIBUTES{}
	o.Length = uint32(unsafe.Sizeof(o))
	if r, _, _ := pCreateBox.Call(uintptr(unsafe.Pointer(&box)), uintptr(bare), windows.TOKEN_ALL_ACCESS, uintptr(unsafe.Pointer(&o)), uintptr(unsafe.Pointer(sid)), 0, 0, 0, 0); r != 0 {
		return 0, fmt.Errorf("NtCreateLowBoxToken: %#x", uint32(r))
	}
	return box, nil
}

// inBox asks Windows, before the helper does anything, whether it really is in an app container without any right
// or privilege. NtCreateLowBoxToken isn't documented, so an update could change what it does without an error.
func inBox(process windows.Handle) error {
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	const isAppContainer, capabilities = 29, 30 // TOKEN_INFORMATION_CLASS
	for _, is := range []struct {
		what        string
		class       uint32
		least, most uint32
	}{
		{"app container", isAppContainer, 1, 1},
		{"rights", capabilities, 0, 0},
		{"privileges", windows.TokenPrivileges, 0, 1}, // CreateRestrictedToken leaves the one that everybody has
	} {
		b, n := make([]uint32, 4096), uint32(0) // a list begins with its length
		if err := windows.GetTokenInformation(token, is.class, (*byte)(unsafe.Pointer(&b[0])), 4*uint32(len(b)), &n); err != nil {
			return fmt.Errorf("the box of the RDP helper, %s: %w", is.what, err)
		}
		if b[0] < is.least || b[0] > is.most {
			return fmt.Errorf("the RDP helper isn't in its box: %s %d", is.what, b[0])
		}
	}
	return nil
}
