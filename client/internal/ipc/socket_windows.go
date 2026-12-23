//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipeClientAccess is read and write without FILE_CREATE_PIPE_INSTANCE, which
// is what would let a user run a second instance of the pipe and answer in the
// service's place. FILE_GENERIC_WRITE includes that right, so the plain
// GENERIC_WRITE winio.DialPipe asks for would be refused by the pipe's ACL.
const pipeClientAccess = 0x0012019b

// pipeSDDL grants SY = Local System and BA = Built-in Administrators everything;
// IU = Interactive Users (the logged-in user, the daemon running as SYSTEM) may
// connect. server.go derives the caller SID and isolates all operations by owner.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)"

// SocketPath returns the IPC address for this platform.
func SocketPath() string { return pipeName }

// Dial connects to the daemon named pipe.
func Dial() (net.Conn, error) {
	return dialPipe(pipeName)
}

func dialPipe(name string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := winio.DialPipeAccess(ctx, name, pipeClientAccess)
	if err != nil {
		return nil, err
	}
	if err := checkPipeServer(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// checkPipeServer refuses a pipe the service didn't make. Any program can
// create this name while the service is stopped (during an upgrade, say), and
// the app would then send it credentials and profiles. A pipe's owner is whoever
// created it, and a process without admin rights can't set it to anyone else.
// (The server's process token isn't an option: this app can't open a SYSTEM
// process's token.)
func checkPipeServer(conn net.Conn) error {
	f, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("pipe handle not available")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read pipe owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read pipe owner: %w", err)
	}
	if !trustedPipeOwner(owner) {
		return errors.New("the service pipe is not owned by the ProIdentity service; refusing to use it")
	}
	return nil
}

func trustedPipeOwner(owner *windows.SID) bool {
	return owner != nil && (owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// Listen creates the daemon named pipe listener.
func Listen() (net.Listener, error) {
	return listenWindowsPipe()
}

func listenWindowsPipe() (net.Listener, error) {
	return listenPipe(pipeName)
}

func listenPipe(name string) (net.Listener, error) {
	cfg := &winio.PipeConfig{
		SecurityDescriptor: pipeSDDL,
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	return winio.ListenPipe(name, cfg)
}
