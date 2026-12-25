//go:build windows

package platform

import (
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// When the app is uninstalled from its settings, this service starts the installer, not
// the administrator who agreed to it. For a person the installer first goes by what is
// registered in their own part of the registry, where each of their programs can write
// without administrator rights. An entry for our product there would have the installer
// run a package of that program instead, with administrator rights. For the service's
// account there is no such place.

// uninstallArg is what the service is started with to uninstall the app. Windows lets
// nobody but administrators start a service.
const uninstallArg = "uninstall"

// upgradeCode is what all versions have in common for the installer (Product.wxs).
const upgradeCode = "{7E3F5D2A-8B4C-4F6E-9D1A-2C3E4F5A6B7C}"

// PrepareUninstall returns what makes the service uninstall the app. It fails right away
// if that isn't possible: the app deletes the person's data next.
func PrepareUninstall() (uninstall func() error, err error) {
	if InstalledProduct() == "" {
		return nil, errors.New("the app didn't come with the installer")
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	s, err := m.OpenService(ServiceName)
	if err != nil {
		_ = m.Disconnect()
		return nil, err
	}
	if err := makeRun(s, runLimit); err != nil {
		return nil, err
	}
	return func() error {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
		for end := time.Now().Add(stopTimeout + 10*time.Second); ; time.Sleep(100 * time.Millisecond) {
			if status, err := s.Query(); err != nil {
				return err
			} else if status.State == svc.Stopped {
				return s.Start(uninstallArg)
			}
			if time.Now().After(end) {
				return errors.New("the service doesn't stop")
			}
		}
	}, nil
}

// runLimit is how long the service may take to run. The app waits longer than that.
const runLimit = 20 * time.Second

type windowsService interface {
	Config() (mgr.Config, error)
	Query() (svc.Status, error)
	Start(args ...string) error
}

// makeRun makes sure that the service can run. One that is switched off, or whose program
// is gone or ends at once, couldn't uninstall the app.
func makeRun(s windowsService, limit time.Duration) error {
	if config, err := s.Config(); err != nil {
		return err
	} else if config.StartType == mgr.StartDisabled {
		return errors.New("the service is switched off")
	}
	started := false
	for end := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		status, err := s.Query()
		switch {
		case err != nil:
			return err
		case status.State == svc.Running:
			return nil
		case status.State == svc.Stopped && started:
			return fmt.Errorf("the service ended at once, code %d", status.Win32ExitCode)
		case status.State == svc.Stopped:
			if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return err
			}
			started = true
		}
		if time.Now().After(end) {
			return errors.New("the service doesn't start")
		}
	}
}

// toUninstall reports whether the service was started to uninstall the app. The first
// argument is always its name.
func toUninstall(args []string) bool {
	return len(args) > 1 && slices.Contains(args[1:], uninstallArg)
}

// uninstall runs the installer, which stops this service on the way. If that fails, the
// service just goes on.
func uninstall() {
	product := InstalledProduct()
	if product == "" {
		log.Print("uninstall: the app didn't come with the installer")
		return
	}
	cmd, err := StartInstaller("/x", product, "/qn", "/norestart")
	if err == nil {
		err = cmd.Wait()
	}
	log.Printf("uninstall: the installer ended: %v", err)
}

// StartInstaller starts Windows Installer so that it goes on when it stops this service.
func StartInstaller(args ...string) (*exec.Cmd, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	start := func(flags uint32) (*exec.Cmd, error) {
		cmd := exec.Command(filepath.Join(system, "msiexec.exe"), args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		return cmd, cmd.Start()
	}
	const detached = windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP
	cmd, err := start(detached | windows.CREATE_BREAKAWAY_FROM_JOB)
	if err != nil {
		// Not in a job that allows breakaway; start without it.
		cmd, err = start(detached)
	}
	return cmd, err
}

// InstalledProduct returns the installer's code of the installed version, or "" if the
// app didn't come with the installer.
func InstalledProduct() string {
	code, _ := windows.UTF16PtrFromString(upgradeCode)
	var product [39]uint16
	enum := windows.NewLazySystemDLL("msi.dll").NewProc("MsiEnumRelatedProductsW")
	if r, _, _ := enum.Call(uintptr(unsafe.Pointer(code)), 0, 0, uintptr(unsafe.Pointer(&product[0]))); r != 0 {
		return ""
	}
	return windows.UTF16ToString(product[:])
}
