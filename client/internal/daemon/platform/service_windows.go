//go:build windows

package platform

import (
	"fmt"
	"log"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "ProIdentity"

// stopTimeout bounds a stop. The MSI waits 30 seconds for one before it reports
// that the service couldn't be stopped. (A variable for tests.)
var stopTimeout = 20 * time.Second

// DaemonMain is the entry point called from cmd/daemon/main.go.
// It runs as a Windows Service when started by the SCM, or in the
// foreground (console mode) when run directly.
func DaemonMain(run func() error, stop func()) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("check service mode: %w", err)
	}

	if isService {
		return svc.Run(ServiceName, &handler{run: run, stop: stop, running: restartOnError, uninstall: uninstall})
	}

	// Console mode — run directly
	log.Println("Running in console mode (not as Windows Service)")
	return run()
}

// handler implements svc.Handler.
type handler struct {
	run       func() error
	stop      func()
	running   func() // once the service has reported that it runs
	uninstall func() // the app, if the service was started for that
}

// restartOnError has Windows restart the service also when it stops with an
// error, such as its pipe name being taken. By default the recovery actions the
// installer sets are only for a crash.
func restartOnError() {
	for try := 1; ; try++ {
		err := setRestartOnError()
		if err == nil {
			return
		}
		if try == 5 {
			log.Printf("warn: service recovery settings: %v", err)
			return
		}
		time.Sleep(5 * time.Second) // Windows is busy with other services
	}
}

func setRestartOnError() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown

	s <- svc.Status{State: svc.StartPending}

	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run()
	}()

	s <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	if h.running != nil {
		go h.running()
	}
	if toUninstall(args) {
		go h.uninstall()
	}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				log.Printf("daemon error: %v", err)
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending, WaitHint: uint32((stopTimeout + 5*time.Second).Milliseconds())}
				// On its own, so that nothing it waits for keeps the service
				// from stopping, which would fail an update or uninstall.
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					h.stop()
				}()
				select {
				case <-stopped:
				case <-time.After(stopTimeout):
					log.Printf("warn: not everything stopped within %s", stopTimeout)
				}
				return false, 0 // no error, so Windows doesn't start it again
			}
		}
	}
}

// Install registers the daemon as a Windows Service.
func Install(exePath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", ServiceName)
	}

	s, err = m.CreateService(ServiceName, exePath, mgr.Config{
		DisplayName: "ProIdentity Access Daemon",
		Description: "Runs privileged VPN tunnel operations for ProIdentity Access.",
		StartType:   mgr.StartAutomatic,
	}, "daemon")
	if err != nil {
		return err
	}
	defer s.Close()

	err = eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err != nil {
		log.Printf("warn: install event log: %v", err)
	}
	return nil
}

// Uninstall removes the Windows Service registration.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s not found: %w", ServiceName, err)
	}
	defer s.Close()

	return s.Delete()
}
