//go:build darwin

package daemon

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wg-client/internal/daemon/platform"
)

func TestInstallerJobPlistIsValid(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "install & <log>.log")
	data := launchdPlist(updaterLabel, []string{"/usr/sbin/installer", "-pkg", "/tmp/a&b.pkg", "-target", "/"}, logPath)
	path := filepath.Join(t.TempDir(), "job.plist")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/plutil", "-lint", path).CombinedOutput()
	if err != nil {
		t.Fatalf("plutil rejected the job plist: %s", out)
	}
	args, err := exec.Command("/usr/bin/plutil", "-extract", "ProgramArguments.2", "raw", path).Output()
	if err != nil || strings.TrimSpace(string(args)) != "/tmp/a&b.pkg" {
		t.Fatalf("package argument not preserved: %q (%v)", args, err)
	}
}

// launchd doesn't read a plist the way plutil does: at "&#xA;" its text ends.
func TestInstallerScriptReachesLaunchdWhole(t *testing.T) {
	args := installCommand("/usr/sbin/installer", "/bin/launchctl", "/tmp/a.pkg", "/tmp/failed")
	data := launchdPlist(updaterLabel, args, "/tmp/install.log")
	if bad := regexp.MustCompile(`&#x[0-9A-Fa-f]*[A-Fa-f][0-9A-Fa-f]*;`).Find(data); bad != nil {
		t.Errorf("launchd would stop reading at %s", bad)
	}
	path := filepath.Join(t.TempDir(), "job.plist")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	for i, want := range args {
		got, err := exec.Command("/usr/bin/plutil", "-extract", "ProgramArguments."+strconv.Itoa(i), "raw", "-n", path).Output()
		if err != nil || string(got) != want {
			t.Errorf("argument %d: %q (%v), want %q", i, got, err, want)
		}
	}
}

// If the installer fails after the package's script stopped this service, nothing
// started it again until the Mac was restarted.
func TestServiceIsLoadedAgainAfterAFailedInstall(t *testing.T) {
	for _, c := range []struct {
		name            string
		status          int
		stopped         bool // by the package
		loaded, failure bool // expected
	}{
		{"it fails before the service is stopped", 1, false, false, true},
		{"it fails after that", 1, true, true, true},
		{"it succeeds", 0, false, false, false},
		{"it succeeds without starting the service", 0, true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string { return filepath.Join(dir, name) }
			script := func(name, text string) string {
				if err := os.WriteFile(path(name), []byte("#!/bin/sh\n"+text), 0o700); err != nil {
					t.Fatal(err)
				}
				return path(name)
			}
			stop := ""
			if c.stopped {
				stop = "rm '" + path("running") + "'\n"
			}
			installer := script("installer", stop+"echo \"$@\" > '"+path("installed")+"'\nexit "+strconv.Itoa(c.status)+"\n")
			// Loads the service only at the second attempt, as when the old one is still ending.
			ctl := script("launchctl", `cd '`+dir+`'
echo "$@" >> calls
case "$1" in
print) [ -f running ] && printf 'system = {\n\tstate = running\n}\n' || printf '\tjob state = running\n' ;;
bootstrap) [ -f tried ] && : > running; : > tried ;;
esac
`)
			if err := os.WriteFile(path("running"), nil, 0o600); err != nil {
				t.Fatal(err)
			}

			args := installCommand(installer, ctl, "/tmp/a b.pkg", path("failed"))
			out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
			status := 0
			if exit, ok := err.(*exec.ExitError); ok {
				status = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if status != c.status {
				t.Errorf("status %d, want %d: %s", status, c.status, out)
			}
			if got, _ := os.ReadFile(path("installed")); string(got) != "-pkg /tmp/a b.pkg -target /\n" {
				t.Errorf("the installer was started with %q", got)
			}
			if _, err := os.Stat(path("running")); err != nil {
				t.Error("the service doesn't run")
			}
			calls, _ := os.ReadFile(path("calls"))
			if loaded := strings.Contains(string(calls), "bootstrap system "+daemonPlist); loaded != c.loaded {
				t.Errorf("loaded again: %v, want %v\n%s", loaded, c.loaded, calls)
			}
			if _, err := os.Stat(path("failed")); (err == nil) != c.failure {
				t.Errorf("reported as failed: %v, want %v", err == nil, c.failure)
			}
		})
	}
}

func TestAppIsLoadedAgainIfItsAgentIsGone(t *testing.T) {
	saved := launchctl
	defer func() { launchctl = saved }()
	var calls []string
	launchctl = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "kickstart" && strings.HasPrefix(args[1], "gui/501/") {
			return errors.New("could not find service")
		}
		return nil
	}
	relaunchApp([]string{"501", "502"})
	want := []string{"kickstart gui/501/" + uiAgentLabel, "bootstrap gui/501 " + uiAgentPlist, "kickstart gui/502/" + uiAgentLabel}
	if !slices.Equal(calls, want) {
		t.Errorf("got  %q\nwant %q", calls, want)
	}
}

// The service and the package's scripts have to mean the same files.
func TestLabelsMatchThePackage(t *testing.T) {
	for _, name := range []string{"preinstall", "postinstall"} {
		text, err := os.ReadFile(filepath.Join("..", "..", "installer", "darwin", "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{daemonPlist, uiAgentPlist} {
			if !strings.Contains(string(text), "="+path) {
				t.Errorf("%s doesn't use %s", name, path)
			}
		}
	}
	if daemonLabel != platform.ServiceName {
		t.Errorf("the service is called %s", platform.ServiceName)
	}
}

// TestFailedUpdateOnThisMac runs packages that install nothing and fail, the way
// an update runs, and checks that the installed service survives it. It stops the
// service for a moment, which ends VPN connections, and needs root and pkgbuild:
//
//	sudo PI_UPDATE_ROOT=1 ./daemon.test -test.run '^TestFailedUpdateOnThisMac$' -test.v
func TestFailedUpdateOnThisMac(t *testing.T) {
	if os.Getenv("PI_UPDATE_ROOT") == "" || os.Geteuid() != 0 {
		t.Skip("set PI_UPDATE_ROOT=1 and run as root to stop and start the installed service")
	}
	pid := func() string {
		out, _ := exec.Command("/bin/launchctl", "print", "system/"+daemonLabel).Output()
		if found := regexp.MustCompile(`(?m)^\s*pid = (\d+)`).FindSubmatch(out); found != nil {
			return string(found[1])
		}
		return ""
	}
	if pid() == "" {
		t.Fatal("the service isn't installed or doesn't run")
	}
	t.Cleanup(func() { // never leave the user without it
		if pid() == "" {
			t.Logf("loading the service again: %v", launchctl("bootstrap", "system", daemonPlist))
		}
	})
	for _, stops := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "updates")
		if err := prepareUpdateDir(dir); err != nil {
			t.Fatal(err)
		}
		scripts, stage := t.TempDir(), filepath.Join(dir, stagePrefix+"1")
		if err := os.Mkdir(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		preinstall := "#!/bin/sh\n"
		if stops {
			preinstall += "launchctl bootout system " + daemonPlist + "\n"
		}
		if err := os.WriteFile(filepath.Join(scripts, "preinstall"), []byte(preinstall+"exit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		pkg := filepath.Join(stage, "test.pkg")
		if out, err := exec.Command("/usr/bin/pkgbuild", "--nopayload", "--scripts", scripts, "--identifier", "com.proitservices.proidentity.test",
			"--version", "1", pkg).CombinedOutput(); err != nil {
			t.Fatalf("pkgbuild: %v: %s", err, out)
		}

		before, failed := pid(), make(chan error, 1)
		if err := runInstaller(&heldPackage{path: pkg}, "0.0.1", dir, nil, func(err error) { failed <- err }); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-failed:
			t.Logf("reported: %v", err)
		case <-time.After(3 * time.Minute):
			t.Error("nobody noticed that the installer failed")
		}
		after := ""
		for i := 0; i < 60 && (after == "" || (stops && after == before)); i++ {
			time.Sleep(time.Second)
			after = pid()
		}
		if after == "" || (after == before) == stops {
			t.Errorf("stopped by the package: %v; the service had pid %s, now %q", stops, before, after)
		}
		out, _ := os.ReadFile(filepath.Join(dir, "install-0.0.1.log"))
		t.Logf("stopped by the package: %v; pid %s, then %s; log:\n%s", stops, before, after, out)
		_ = exec.Command("/bin/launchctl", "bootout", "system/"+updaterLabel).Run()
		if t.Failed() {
			return
		}
	}
}
