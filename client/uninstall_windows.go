//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"

	"wg-client/internal/daemon/platform"
)

// The installer never deletes anything a person saved: it can't ask when it is started
// from Windows Settings, and it also runs for every update. So uninstalling from the app
// asks, deletes that itself and leaves the rest to the installer:
//
//  1. The app starts its program once more with administrator rights, to wait. If the
//     person refuses that, nothing has happened yet.
//  2. The app deletes the person's data and quits. It has to do that itself: the
//     administrator can be somebody else, with folders of their own.
//  3. The last thing the app does is to give the waiting program the go-ahead. Once the
//     app is gone, so that no file is in use, that one has the service start the
//     installer (platform.PrepareUninstall), and ends.
//
// Any program of the person can start the waiting program too, or try to answer it. It
// only listens to the app itself, and ends as soon as the app does without a go-ahead.

// waitArg makes the program wait for the go-ahead. The ID of the uninstall follows.
const waitArg = "--uninstall-after"

// goAheadPipe is where the waiting program finds the app that started it.
const goAheadPipe = `\\.\pipe\ProIdentityAccess-uninstall-`

// goAheadAccess lets the waiting program read, also if the administrator is somebody else.
const goAheadAccess = "D:P(A;;GA;;;OW)(A;;GR;;;BA)"

// Variables for tests, which must not uninstall anything.
var (
	installedProduct = platform.InstalledProduct
	prepareUninstall = platform.PrepareUninstall
	startWaiting     = startWaitingProgram
	runElevated      = runAsAdministrator
	startLimit       = 30 * time.Second // for the waiting program to start
	quitLimit        = time.Minute      // for the app to end after its go-ahead
)

// UninstallApp removes the app from this computer, and what it keeps for this user. The
// app quits on success. keepData keeps imported tunnels.
func (a *App) UninstallApp(keepData bool) error {
	if installedProduct() == "" {
		return errors.New(tr("err.uninstallInWindows"))
	}
	if a.updating() {
		return errors.New(tr("err.uninstallUpdating"))
	}
	waiting, err := startWaiting()
	if errors.Is(err, windows.ERROR_CANCELLED) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return errors.New(tr("err.uninstallCancelled"))
	}
	if err != nil {
		return fmt.Errorf("%s %w", tr("err.uninstallFailed"), err)
	}
	if a.updating() { // it can have begun while the person was asked
		waiting.Close()
		return errors.New(tr("err.uninstallUpdating"))
	}
	if !keepData {
		a.deleteSavedTunnels()
	}
	a.removeDataAndQuit(keepData, func() {
		// Not closed: that tells the waiting program that the app is gone.
		if _, err := waiting.Write([]byte{1}); err != nil {
			log.Printf("uninstall: give the go-ahead: %v", err)
		}
	})
	return nil
}

// updating reports whether the service is installing an update, or about to. The new
// version has to find everything as it was.
func (a *App) updating() bool {
	st, err := a.client.UpdateStatus()
	return err == nil && (st.State == "downloading" || st.State == "installing")
}

// deleteSavedTunnels deletes the tunnels this user imported, which the service keeps. One
// that it can't delete is of no use to anybody: the key to its file goes as well.
func (a *App) deleteSavedTunnels() {
	if err := a.ensureConnected(); err != nil {
		log.Printf("uninstall: delete the imported tunnels: %v", err)
		return
	}
	tunnels, err := a.client.ListTunnels()
	if err != nil {
		log.Printf("uninstall: list the imported tunnels: %v", err)
	}
	for _, t := range tunnels {
		if t.Ephemeral {
			continue // ends with the app
		}
		if err := a.client.DeleteTunnel(t.ID); err != nil {
			log.Printf("uninstall: delete an imported tunnel: %v", err)
		}
	}
}

// startWaitingProgram starts the waiting program and returns the connection to it. One
// byte is the go-ahead; without it, closing the connection ends the program.
func startWaitingProgram() (io.WriteCloser, error) {
	id := uuid.NewString()
	pipe, err := winio.ListenPipe(goAheadPipe+id, &winio.PipeConfig{SecurityDescriptor: goAheadAccess})
	if err != nil {
		return nil, err
	}
	defer pipe.Close()
	if err := runElevated(waitArg + " " + id); err != nil {
		return nil, err
	}
	defer time.AfterFunc(startLimit, func() { pipe.Close() }).Stop()
	waiting, err := pipe.Accept()
	if err != nil {
		return nil, errors.New("the uninstaller doesn't answer")
	}
	return waiting, nil
}

func runAsAdministrator(args string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	params, _ := windows.UTF16PtrFromString(args)
	dir, _ := windows.UTF16PtrFromString(system) // not the app's folder, which is to go
	file, err := windows.UTF16PtrFromString(self)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, params, dir, windows.SW_HIDE)
}

// ranForUninstaller is the waiting program.
func ranForUninstaller(args []string) bool {
	if len(args) != 2 || args[0] != waitArg {
		return false
	}
	// First, so that the app deletes nothing if this isn't possible.
	uninstall, err := prepareUninstall()
	if err == nil && mayUninstall(args[1]) {
		err = uninstall()
	}
	if err != nil {
		log.Printf("uninstall: %v", err)
	}
	return true
}

// mayUninstall waits until the app that started this uninstall is gone, and reports
// whether it gave the go-ahead before.
func mayUninstall(arg string) bool {
	id, err := uuid.Parse(arg) // anything else could lead to another place than the pipe
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	app, err := winio.DialPipeAccess(ctx, goAheadPipe+id.String(), windows.GENERIC_READ)
	if err != nil {
		return false
	}
	defer app.Close()
	var server uint32
	handle := windows.Handle(app.(interface{ Fd() uintptr }).Fd())
	if windows.GetNamedPipeServerProcessId(handle, &server) != nil || !sameProgram(server) {
		return false
	}

	var answer [1]byte
	if _, err := io.ReadFull(app, answer[:]); err != nil {
		return false // it changed its mind, or something else ended it
	}
	if app.SetReadDeadline(time.Now().Add(quitLimit)) != nil {
		return false
	}
	_, err = app.Read(answer[:])
	return errors.Is(err, io.EOF) // Windows closed its end, with everything else of the app
}

// sameProgram reports whether a process runs the same program file as this one. Only an
// administrator can change what is in the app's folder.
func sameProgram(pid uint32) bool {
	program := programOf(pid)
	return program != "" && program == programOf(windows.GetCurrentProcessId())
}

// programOf returns the program file of a process. Unlike opening the process, asking for
// that also works if it belongs to somebody else.
func programOf(pid uint32) string {
	var path [1024]uint16
	process := struct {
		id   uintptr
		path windows.NTUnicodeString
	}{uintptr(pid), windows.NTUnicodeString{MaximumLength: uint16(unsafe.Sizeof(path)), Buffer: &path[0]}}
	if windows.NtQuerySystemInformation(windows.SystemProcessIdInformation, unsafe.Pointer(&process), uint32(unsafe.Sizeof(process)), nil) != nil {
		return ""
	}
	return process.path.String()
}
