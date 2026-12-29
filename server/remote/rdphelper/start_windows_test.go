package rdphelper

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This test is also the program in the box: somebody has taken the helper over and tries what he can.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 {
		if socket, err := strconv.Atoi(os.Args[1]); err == nil {
			memory, _ := strconv.Atoi(os.Args[2])
			inside(windows.Handle(socket), windows.Handle(memory))
			return
		}
	}
	os.Exit(m.Run())
}

func inside(socket, memory windows.Handle) {
	at, err := windows.MapViewOfFile(memory, windows.FILE_MAP_WRITE, 0, 0, Memory)
	if err == nil {
		(*(**[Memory]byte)(unsafe.Pointer(&at)))[Memory-1] = 7
	}
	fmt.Println("memory", err)
	b := make([]byte, 5)
	var d windows.WSAData
	_ = windows.WSAStartup(0x202, &d)
	n, _, _ := windows.Recvfrom(socket, b, 0) // Go doesn't know the sender of a connection and calls that an error
	fmt.Println("socket", n, string(b))

	lines := bufio.NewScanner(os.Stdin)
	lines.Scan()
	file := lines.Text()
	lines.Scan()
	address := lines.Text()
	lines.Scan()
	parent, _ := strconv.Atoi(lines.Text())
	lines.Scan()
	other, _ := strconv.Atoi(lines.Text())
	try := func(what string, err error) { fmt.Printf("%s: %v\n", what, err == nil) }
	_, err = os.ReadFile(file)
	try("the person's file", err)
	try("a new file beside it", os.WriteFile(file+"2", nil, 0o600))
	c, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err == nil {
		c.Close()
	}
	try("a port of this computer", err)
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ, false, uint32(parent))
	if err == nil {
		windows.CloseHandle(h)
	}
	try("the memory of the app", err)
	for _, right := range []uint32{windows.PROCESS_VM_READ, windows.PROCESS_DUP_HANDLE, windows.PROCESS_QUERY_LIMITED_INFORMATION} {
		if h, err = windows.OpenProcess(right, false, uint32(other)); err == nil {
			break
		}
	}
	try("the helper of another session", err)
	_, err = os.StartProcess(filepath.Join(`C:\Windows\System32`, "cmd.exe"), []string{"cmd", "/c", "exit"}, &os.ProcAttr{})
	try("another program", err)
	try("Windows' windows and clipboard", windows.NewLazySystemDLL("user32.dll").Load())
	_, err = windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	try("code made now", err)
	_, err = windows.VirtualAlloc(0, 600<<20, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	try("600 MB", err)
	fmt.Println("over")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// The box holds: from inside there is only the memory for the picture, the socket and the two pipes.
func TestBox(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Start(exe, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	other, err := Start(exe, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	number, err := windows.GetProcessId(other.process)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := filepath.Join(t.TempDir(), "private.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = p.Socket.Write([]byte("hello"))
	fmt.Fprintf(p.In, "%s\n%s\n%d\n%d\n", file, l.Addr(), os.Getpid(), number)
	got := map[string]bool{}
	lines := bufio.NewScanner(p.Out)
	for lines.Scan() && lines.Text() != "over" {
		t.Log(lines.Text())
		got[lines.Text()] = true
	}
	for _, want := range []string{"memory <nil>", "socket 5 hello", "the person's file: false", "a new file beside it: false", "a port of this computer: false", "the memory of the app: false", "the helper of another session: false",
		"another program: false", "Windows' windows and clipboard: false", "code made now: false", "600 MB: false"} {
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
	process := p.process
	p.Release()
	if s, err := windows.WaitForSingleObject(process, 5000); err != nil || s != windows.WAIT_OBJECT_0 {
		t.Error("the helper doesn't end with its pipes")
	}
}

// Windows changes, and what should be a closed box isn't one, without an error. Nothing runs then.
func TestNoBox(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	real := boxed
	defer func() { boxed = real }()
	own := func() (own windows.Token, err error) {
		return own, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &own)
	}
	box := func(rights ...windows.SIDAndAttributes) (box windows.Token, err error) { // around everything that we may
		sid, e1 := windows.StringToSid("S-1-15-2-1-2-3-4-5-6-7")
		from, e2 := own()
		if err := errors.Join(e1, e2); err != nil {
			return 0, err
		}
		defer from.Close()
		o := windows.OBJECT_ATTRIBUTES{}
		o.Length = uint32(unsafe.Sizeof(o))
		if r, _, _ := pCreateBox.Call(uintptr(unsafe.Pointer(&box)), uintptr(from), windows.TOKEN_ALL_ACCESS, uintptr(unsafe.Pointer(&o)), uintptr(unsafe.Pointer(sid)),
			uintptr(len(rights)), uintptr(unsafe.Pointer(unsafe.SliceData(rights))), 0, 0); r != 0 {
			return 0, fmt.Errorf("NtCreateLowBoxToken: %#x", uint32(r))
		}
		return box, nil
	}
	network, err := windows.StringToSid("S-1-15-3-1")
	if err != nil {
		t.Fatal(err)
	}
	for what, f := range map[string]func() (windows.Token, error){
		"app container": own,
		"rights": func() (windows.Token, error) {
			return box(windows.SIDAndAttributes{Sid: network, Attributes: windows.SE_GROUP_ENABLED})
		},
		"privileges": func() (windows.Token, error) { return box() },
	} {
		boxed = func(windows.Token) (windows.Token, error) { return f() }
		p, err := Start(exe, 0, "")
		p.Close()
		if err == nil || !strings.Contains(err.Error(), "isn't in its box: "+what) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// Another program on this computer connects first, even with the port of the helper at another address. It gets
// nothing.
func TestForeignConnection(t *testing.T) {
	foreign := make(chan net.Conn, 2)
	meanwhile = func(listens, own string) {
		at := netip.MustParseAddrPort(own)
		if l, err := net.Listen("tcp4", own); err == nil {
			t.Error("somebody else can take the helper's port")
			l.Close()
		}
		for _, from := range []*net.TCPAddr{{IP: net.IPv4(127, 0, 0, 1)}, {IP: net.IPv4(127, 0, 0, 2), Port: int(at.Port())}} {
			go func() {
				c, _ := (&net.Dialer{LocalAddr: from}).Dial("tcp4", listens)
				foreign <- c
			}()
			time.Sleep(200 * time.Millisecond)
		}
	}
	defer func() { meanwhile = nil }()
	c, h, err := pair()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer windows.Closesocket(h)
	if _, err := c.Write([]byte("password")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	if n, _, _ := windows.Recvfrom(h, b, 0); string(b[:n]) != "password" {
		t.Errorf("the helper gets %q", b[:n])
	}
	for range 2 {
		f := <-foreign
		if f == nil {
			continue // Windows hasn't let it in
		}
		_ = f.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := f.Read(b); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("somebody else keeps a connection:", n, err)
		}
		f.Close()
	}
}
