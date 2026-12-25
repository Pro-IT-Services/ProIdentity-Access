//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// fakeService is in the first of its states, and goes through the others after a start.
type fakeService struct {
	startType uint32
	states    []svc.State
	startErr  error
	starts    int
}

func (f *fakeService) Config() (mgr.Config, error) { return mgr.Config{StartType: f.startType}, nil }

func (f *fakeService) Query() (svc.Status, error) {
	state := f.states[0]
	if f.starts > 0 && len(f.states) > 1 {
		f.states = f.states[1:]
	}
	return svc.Status{State: state}, nil
}

func (f *fakeService) Start(...string) error {
	f.starts++
	if f.startErr == nil {
		f.states = f.states[1:]
	}
	return f.startErr
}

// The app deletes the person's data only if the service can uninstall it.
func TestServiceThatCannotRunUninstallsNothing(t *testing.T) {
	const auto = mgr.StartAutomatic
	gone := os.ErrNotExist // its program, for example after a virus scanner
	for name, c := range map[string]struct {
		service fakeService
		starts  int
		ok      bool
	}{
		"runs":                   {fakeService{startType: auto, states: []svc.State{svc.Running}}, 0, true},
		"starting":               {fakeService{startType: auto, states: []svc.State{svc.Stopped, svc.StartPending, svc.Running}}, 1, true},
		"switched off":           {fakeService{startType: mgr.StartDisabled, states: []svc.State{svc.Stopped}}, 0, false},
		"switched off, still up": {fakeService{startType: mgr.StartDisabled, states: []svc.State{svc.Running}}, 0, false},
		"its program is gone":    {fakeService{startType: auto, states: []svc.State{svc.Stopped}, startErr: gone}, 1, false},
		"ends at once":           {fakeService{startType: auto, states: []svc.State{svc.Stopped, svc.StartPending, svc.Stopped}}, 1, false},
		"never gets that far":    {fakeService{startType: auto, states: []svc.State{svc.Stopped, svc.StartPending}}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := makeRun(&c.service, 300*time.Millisecond)
			if (err == nil) != c.ok || c.service.starts != c.starts {
				t.Errorf("%v after %d starts, want ok: %v after %d", err, c.service.starts, c.ok, c.starts)
			}
		})
	}
}

// Only a start for that uninstalls the app, and the service runs meanwhile: the installer
// stops it, or fails and leaves it.
func TestServiceUninstallsWhenStartedForIt(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{ServiceName, uninstallArg}, true},
		{[]string{ServiceName}, false},
		{[]string{ServiceName, "daemon"}, false},
		{[]string{uninstallArg}, false}, // the name of a service, whatever it is
		{nil, false},
	} {
		started := make(chan struct{}, 1)
		h := &handler{run: func() error { select {} }, stop: func() {}, uninstall: func() { started <- struct{}{} }}
		requests, states := make(chan svc.ChangeRequest), make(chan svc.Status, 8)
		ended := make(chan struct{})
		go func() { h.Execute(c.args, requests, states); close(ended) }()
		uninstalls := false
		select {
		case <-started:
			uninstalls = true
		case <-time.After(200 * time.Millisecond):
		}
		if uninstalls != c.want {
			t.Errorf("%q: uninstalls the app: %v", c.args, uninstalls)
		}
		select {
		case <-ended:
			t.Errorf("%q: the service has stopped", c.args)
		case requests <- svc.ChangeRequest{Cmd: svc.Stop}:
			<-ended
		}
	}
}

func TestUpgradeCodeIsTheInstallers(t *testing.T) {
	wxs, err := os.ReadFile(filepath.Join("..", "..", "..", "installer", "Product.wxs"))
	if err != nil || !strings.Contains(string(wxs), `UpgradeCode="`+strings.Trim(upgradeCode, "{}")+`"`) {
		t.Errorf("Product.wxs has another one (%v)", err)
	}
	if product := InstalledProduct(); product != "" && len(product) != len(upgradeCode) {
		t.Errorf("the installed version is %q", product)
	}
}
