//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func testPipeName(t *testing.T) string {
	return fmt.Sprintf(`\\.\pipe\proidentity-test-%d-%s`, os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"))
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// A pipe made by an ordinary program, as one squatting the service's name would.
func TestDialRefusesAPipeNotOwnedByTheService(t *testing.T) {
	if elevated() {
		t.Skip("an elevated test's pipe is owned by Administrators")
	}
	name := testPipeName(t)
	l, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;WD)", // open to all, as a squatter would make it
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	conn, err := dialPipe(name)
	if err == nil {
		conn.Close()
		t.Fatal("connected to a pipe owned by an ordinary user")
	}
	if !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("wrong error: %v", err)
	}
}

// What the app does against the service, with the access it now asks for.
// Only opens and closes the pipe.
func TestDialReachesTheInstalledService(t *testing.T) {
	if _, err := os.Stat(`\\.\pipe\` + strings.TrimPrefix(pipeName, `\\.\pipe\`)); err != nil {
		t.Skip("service not running here")
	}
	conn, err := Dial()
	if err != nil {
		// An installed service from before this change still works for this
		// access; a refusal would mean the owner check rejects the real service.
		t.Fatalf("dial the installed service: %v", err)
	}
	conn.Close()
}

// makePipeInstance creates an instance of a pipe directly: winio's listener
// creates a further instance for every Accept, which this ACL (rightly) refuses
// a test process that isn't the service.
func makePipeInstance(name, sddl string, first bool) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	mode := uint32(windows.PIPE_ACCESS_DUPLEX)
	if first {
		mode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(namePtr, mode, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa)
}

// With this ACL an interactive user can connect and exchange data, but can't
// create another instance of the pipe to answer in the service's place.
func TestInteractiveUsersCantCreateAnotherInstance(t *testing.T) {
	if elevated() {
		t.Skip("administrators may create instances")
	}
	name := testPipeName(t)
	h, err := makePipeInstance(name, pipeSDDL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := winio.DialPipeAccess(ctx, name, pipeClientAccess)
	if err != nil {
		t.Fatalf("dial with the client access: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	var n uint32
	if err := windows.ReadFile(h, buf, &n, nil); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("server read %q: %v", buf[:n], err)
	}

	second, err := makePipeInstance(name, pipeSDDL, false)
	if err == nil {
		windows.CloseHandle(second)
		t.Fatal("a second instance was created")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("second instance: %v", err)
	}
}

// The same as with net.Pipe in server_test.go, on a real pipe with its buffer and
// a write that's under way: neither another client nor Stop waits for it.
func TestAStalledPipeClientHoldsUpNobody(t *testing.T) {
	name := testPipeName(t)
	// Open to this process: with the service's ACL only the service could
	// accept more than one client.
	l, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;WD)", InputBufferSize: 65536, OutputBufferSize: 65536})
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.listener = l
	go s.acceptLoop(l)

	dial := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := winio.DialPipeAccess(ctx, name, pipeClientAccess)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		r := bufio.NewReader(conn)
		if err := ask(conn, r); err != nil {
			t.Fatal(err)
		}
		return conn, r
	}
	dial() // reads nothing from here on
	payload, _ := json.Marshal(UpdateState{Notes: strings.Repeat("x", 32<<10)})
	within(t, "sending events", func() {
		for i := 0; i < 20; i++ { // ten times the pipe's buffer
			s.Broadcast(Event{Type: EventUpdateState, Payload: payload})
		}
	})
	_, r := dial()
	s.Broadcast(numbered(7))
	within(t, "an event for another client", func() {
		if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"progress":7`) {
			t.Errorf("got %q %v", line, err)
		}
	})
	within(t, "Stop", s.Stop)
}

func TestPipeOwnerTrust(t *testing.T) {
	sid := func(k windows.WELL_KNOWN_SID_TYPE) *windows.SID {
		s, err := windows.CreateWellKnownSid(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if !trustedPipeOwner(sid(windows.WinLocalSystemSid)) || !trustedPipeOwner(sid(windows.WinBuiltinAdministratorsSid)) {
		t.Fatal("the service's owners are refused")
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if !elevated() && trustedPipeOwner(u.User.Sid) {
		t.Fatal("an ordinary user is trusted")
	}
	if trustedPipeOwner(sid(windows.WinBuiltinUsersSid)) || trustedPipeOwner(sid(windows.WinWorldSid)) || trustedPipeOwner(nil) {
		t.Fatal("a broad group is trusted")
	}
}
