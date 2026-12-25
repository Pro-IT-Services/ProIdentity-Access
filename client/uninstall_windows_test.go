//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"wg-client/internal/ipc"
	"wg-client/internal/managed"
)

// No test may uninstall the app of whoever runs it.
func init() {
	installedProduct = func() string { return "" }
	startWaiting = func() (io.WriteCloser, error) { panic("would uninstall the app") }
	prepareUninstall = func() (func() error, error) { panic("would uninstall the app") }
}

// waitingProgram stands in for the program that waits for the app.
type waitingProgram struct {
	goAhead func()
	closed  bool
}

func (w *waitingProgram) Write(b []byte) (int, error) { w.goAhead(); return len(b), nil }

func (w *waitingProgram) Close() error { w.closed = true; return nil }

// What a person saved is deleted only when nothing can stop the uninstall any more, and
// never while an update is installed: the new version needs it.
func TestUninstallAppInWindows(t *testing.T) {
	const everything = "sign-in, passwords, profiles, tunnels"
	for name, c := range map[string]struct {
		product, update  string
		asked            error  // what comes of asking for administrator rights
		updateMeanwhile  string // state of an update by then
		keepData         bool
		wantErr, wantLef string
		wantAsked        bool
	}{
		"keeps the tunnels":     {product: "{1}", keepData: true, wantLef: "profiles, tunnels", wantAsked: true},
		"everything":            {product: "{1}", wantAsked: true},
		"after an update":       {product: "{1}", update: "up_to_date", wantAsked: true},
		"not installed":         {wantErr: "err.uninstallInWindows", wantLef: everything},
		"update is downloading": {product: "{1}", update: "downloading", wantErr: "err.uninstallUpdating", wantLef: everything},
		"update is installing":  {product: "{1}", update: "installing", wantErr: "err.uninstallUpdating", wantLef: everything},
		"update began":          {product: "{1}", updateMeanwhile: "installing", wantErr: "err.uninstallUpdating", wantLef: everything, wantAsked: true},
		"refused":               {product: "{1}", asked: windows.ERROR_CANCELLED, wantErr: "err.uninstallCancelled", wantLef: everything, wantAsked: true},
		"not allowed":           {product: "{1}", asked: windows.ERROR_ACCESS_DENIED, wantErr: "err.uninstallCancelled", wantLef: everything, wantAsked: true},
		"failed":                {product: "{1}", asked: windows.ERROR_FILE_NOT_FOUND, wantErr: "err.uninstallFailed", wantLef: everything, wantAsked: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, svc, own := installedApp(t)
			svc.update = c.update
			asked := false
			product, waiting := installedProduct, startWaiting
			defer func() { installedProduct, startWaiting = product, waiting }()
			installedProduct = func() string { return c.product }
			uninstalls := 0
			waits := &waitingProgram{goAhead: func() {
				uninstalls++
				if got := left(svc, own); got != c.wantLef {
					t.Errorf("left at the go-ahead: %q, want %q", got, c.wantLef)
				}
			}}
			startWaiting = func() (io.WriteCloser, error) {
				asked = true
				if left(svc, own) != everything {
					t.Error("deleted before the person agreed")
				}
				if c.updateMeanwhile != "" {
					svc.update = c.updateMeanwhile
				}
				return waits, c.asked
			}

			err := a.UninstallApp(c.keepData)
			if (err == nil) != (c.wantErr == "") || err != nil && !strings.HasPrefix(err.Error(), tr(c.wantErr)) {
				t.Errorf("error %v, want %q", err, c.wantErr)
			}
			if asked != c.wantAsked {
				t.Errorf("asked for administrator rights: %v", asked)
			}
			if got := left(svc, own); got != c.wantLef {
				t.Errorf("left: %q, want %q", got, c.wantLef)
			}
			if (a.atExit == nil) != (c.wantErr != "") {
				t.Fatal("at the end of the app nothing is deleted, or it is although nothing was uninstalled")
			}
			if uninstalls != 0 {
				t.Error("the go-ahead came before the app ends")
			}
			if refused := c.wantErr != "" && c.wantAsked && c.asked == nil; waits.closed != refused {
				t.Errorf("the waiting program was told to end: %v, want %v", waits.closed, refused)
			}
			if a.atExit != nil {
				// A request that was still running saves something.
				if err := a.mSettings.Save(); err != nil {
					t.Fatal(err)
				}
				a.atExit()
				if got := left(svc, own); got != c.wantLef {
					t.Errorf("left at the end: %q, want %q", got, c.wantLef)
				}
				if uninstalls != 1 || waits.closed {
					t.Errorf("the go-ahead came %d times, or the app isn't waited for", uninstalls)
				}
			}
		})
	}
}

// installedApp is passwordApp with an imported tunnel.
func installedApp(t *testing.T) (*App, *profileService, string) {
	t.Helper()
	a, _, own := passwordApp(t)
	svc := &profileService{tunnels: map[string]ipc.TunnelInfo{}, text: map[string]string{}}
	a.client.Close()
	a.client = ipc.NewClient()
	a.client.Dial = svc.dial
	if err := a.ensureConnected(); err != nil {
		t.Fatal(err)
	}
	svc.add("home", ipc.StatusConnected, testProfile)
	return a, svc, own
}

// left tells what is still there of what installedApp has.
func left(svc *profileService, own string) string {
	var found []string
	if _, err := os.Stat(filepath.Join(managed.DataDir(), "managed.json")); err == nil {
		found = append(found, "sign-in")
	}
	if hasSecret(ovpnPwKey("o1")) || hasSecret(ovpnPwKey("gone")) || hasSecret(ovpnPwKey(own)) {
		found = append(found, "passwords")
	}
	if len(loadLocalOVPNIndex()) == 1 && hasSecret(ovpnCfgKey(own)) && hasSecret("daemon-config-key") {
		found = append(found, "profiles")
	}
	if svc.has("home") {
		found = append(found, "tunnels")
	}
	return strings.Join(found, ", ")
}

// The waiting program has administrator rights, so it must not uninstall anything unless
// the app itself says so. The app is this test program in another process.
func TestWaitingProgram(t *testing.T) {
	defer func(limit time.Duration) { quitLimit = limit }(quitLimit)
	quitLimit = time.Second
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.exe")
	if err := os.WriteFile(other, program, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, app string
		does      string // what the app does, see TestAppInAnotherProcess
		goesOn    bool   // the app still runs when the waiting program has ended
		notAble   bool   // it has no administrator rights, or there is no service
		arg       func(string) string
		want      bool
	}{
		{name: "the app goes ahead and quits", does: "go", want: true},
		{name: "an update began and the app refuses", does: "close wait", goesOn: true},
		{name: "the app quit for the update", does: "quit"},
		{name: "the app had quit before the person agreed", does: "gone"},
		{name: "the app goes on in spite of the go-ahead", does: "go wait", goesOn: true},
		{name: "another program", app: other, does: "go"},
		{name: "it can't uninstall", does: "go", notAble: true},
		{name: "not an ID", does: "go", arg: func(id string) string { return `x\..\` + filepath.Base(goAheadPipe) + id }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.app == "" {
				c.app = self
			}
			app := exec.Command(c.app, "-test.run=^TestAppInAnotherProcess$")
			app.Env = append(os.Environ(), "PI_TEST_UNINSTALL="+c.does)
			stdin, _ := app.StdinPipe()
			stdout, _ := app.StdoutPipe()
			if err := app.Start(); err != nil {
				t.Fatal(err)
			}
			said := bufio.NewReader(stdout)
			line, err := said.ReadString('\n')
			flag, id, ok := strings.Cut(strings.TrimSpace(line), " ")
			if !ok {
				t.Fatalf("the app said %q (%v)", line, err)
			}
			ended := make(chan struct{})
			go func() { _, _ = io.Copy(io.Discard, said); close(ended) }()
			if c.does == "gone" {
				<-ended
			}
			if c.arg != nil {
				id = c.arg(id)
			}

			uninstalled := false
			prepareUninstall = func() (func() error, error) {
				if c.notAble {
					return nil, windows.ERROR_ACCESS_DENIED
				}
				return func() error { uninstalled = true; return nil }, nil
			}
			if !ranForUninstaller([]string{flag, id}) {
				t.Error("opened the app")
			}
			if uninstalled != c.want {
				t.Errorf("uninstalled: %v, want %v", uninstalled, c.want)
			}
			if c.goesOn {
				select {
				case <-ended:
					t.Error("the app has ended")
				default:
				}
			}
			stdin.Close()
			<-ended
			_ = app.Wait()
			// Without an answer the app deletes nothing.
			if code := app.ProcessState.ExitCode(); code != 0 && (code != noAnswer || !c.notAble && c.arg == nil && c.app == self) {
				t.Errorf("the app ended with %d", code)
			} else if code == 0 && c.notAble {
				t.Error("the app takes it for the go-ahead of the waiting program")
			}
		})
	}
}

// noAnswer is how the app of TestWaitingProgram ends if nobody answers it.
const noAnswer = 3

// TestAppInAnotherProcess isn't a test but the app of TestWaitingProgram.
func TestAppInAnotherProcess(t *testing.T) {
	does, ok := os.LookupEnv("PI_TEST_UNINSTALL")
	if !ok {
		t.Skip("only for TestWaitingProgram")
	}
	startLimit = 3 * time.Second
	runElevated = func(args string) error {
		_, err := fmt.Println(args)
		if does == "gone" {
			os.Exit(0)
		}
		return err
	}
	waiting, err := startWaitingProgram()
	if err != nil {
		os.Exit(noAnswer)
	}
	for _, step := range strings.Fields(does) {
		switch step {
		case "go":
			_, _ = waiting.Write([]byte{1})
		case "close":
			waiting.Close()
		case "wait":
			_, _ = io.Copy(io.Discard, os.Stdin)
		}
	}
	runtime.KeepAlive(waiting)
	os.Exit(0) // without closing anything, as the app ends
}

func TestStartsThatAreNoUninstall(t *testing.T) {
	for _, args := range [][]string{nil, {waitArg}, {"--remove-user-data"}, {goAheadPipe, waitArg}} {
		if ranForUninstaller(args) {
			t.Errorf("%q: the app doesn't open", args)
		}
	}
}
