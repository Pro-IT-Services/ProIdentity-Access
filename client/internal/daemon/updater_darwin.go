//go:build darwin

package daemon

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wg-client/internal/ipc"
)

const updatesSupported = true

const (
	updaterLabel = "com.proitservices.proidentity.access.updater"
	uiAgentLabel = "com.proitservices.proidentity.access.ui"
	uiAgentPlist = "/Library/LaunchAgents/com.proitservices.proidentity.access-ui.plist"
	daemonLabel  = "com.proitservices.proidentity.access.daemon"
	daemonPlist  = "/Library/LaunchDaemons/" + daemonLabel + ".plist"

	// installerTimeout is far longer than an update takes.
	installerTimeout = 15 * time.Minute
)

// installScript runs the installer and then makes sure this service runs. The
// package stops it first and only starts it at the very end, so after a failure
// in between nothing would start it again. If it wasn't stopped at all, the file
// tells it about the failure (watchInstaller); otherwise it sees at its start that
// it still has the old version (ResumeAfterUpdate). The arguments: installer,
// launchctl, the package, this service's plist and label, the file.
const installScript = `"$1" -pkg "$3" -target /
status=$?
if [ $status -ne 0 ]; then
  echo "The installer failed with status $status."
  : > "$6"
fi
tries=0
until "$2" print "system/$5" 2>/dev/null | /usr/bin/grep -Eq '^[[:space:]]*state = running'; do
  [ $tries -lt 20 ] || break
  tries=$((tries + 1))
  "$2" bootstrap system "$4"
  /bin/sleep 2
done
exit $status
`

func installCommand(installer, launchctl, pkg, failed string) []string {
	return []string{"/bin/sh", "-c", installScript, "update", installer, launchctl, pkg, daemonPlist, daemonLabel, failed}
}

// prepareUpdateDir creates dir owned by root with mode 0700, so no user can
// swap the verified package before installer(8) runs.
func prepareUpdateDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// osVersion returns the version of macOS as min-os has it: "15.7.3".
func osVersion() (string, error) {
	out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
	return strings.TrimSpace(string(out)), err
}

func onServer() bool { return false }

// holdPackage has nothing to add on macOS: the package is in a folder only root
// can open, and it has no signature of Apple's to check.
func holdPackage(path, _ string) (*heldPackage, error) { return &heldPackage{path: path}, nil }

// runInstaller runs installer(8) as its own launchd job: the package's
// preinstall script stops this daemon, which would take a child process down
// with it. postinstall restarts the daemon and the app; installScript does if the
// installer fails.
func runInstaller(pkg *heldPackage, version, dir string, principals []ipc.Principal, onFail func(error)) error {
	writeRelaunchMarker(dir, version, principals)

	logPath := filepath.Join(dir, "install-"+version+".log")
	plistPath := filepath.Join(dir, updaterLabel+".plist")
	failed := filepath.Join(filepath.Dir(pkg.path), "failed") // in the folder of this package
	plist := launchdPlist(updaterLabel, installCommand("/usr/sbin/installer", "/bin/launchctl", pkg.path, failed), logPath)
	if err := os.WriteFile(plistPath, plist, 0o644); err != nil {
		return err
	}
	if err := os.Chown(plistPath, 0, 0); err != nil {
		return err
	}

	// A job left from an earlier update would block bootstrap.
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+updaterLabel).Run()
	if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		os.Remove(filepath.Join(dir, relaunchMarker))
		return fmt.Errorf("start installer: %v: %s", err, bytes.TrimSpace(out))
	}
	log.Printf("update: installer job started, log %s", logPath)
	go watchInstaller(failed, 2*time.Second, installerTimeout, onFail)
	return nil
}

func launchdPlist(label string, args []string, logPath string) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		// launchd's reader stops at a character reference with a letter in it, so it
		// would get only the first line of the script.
		return strings.NewReplacer("&#xA;", "&#10;", "&#xD;", "&#13;").Replace(b.String())
	}
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + esc(label) + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, a := range args {
		b.WriteString("    <string>" + esc(a) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>RunAtLoad</key><true/>
  <key>AbandonProcessGroup</key><true/>
  <key>StandardOutPath</key><string>` + esc(logPath) + `</string>
  <key>StandardErrorPath</key><string>` + esc(logPath) + `</string>
</dict>
</plist>
`)
	return b.Bytes()
}

// activeUserIDs returns the uid of the user at the console (the one who can
// see a prompt), if any.
func activeUserIDs() []string {
	var st syscall.Stat_t
	if err := syscall.Stat("/dev/console", &st); err != nil || st.Uid == 0 {
		return nil
	}
	return []string{strconv.FormatUint(uint64(st.Uid), 10)}
}

// relaunchApp starts the app's launch agent for users who had it open. After
// a successful update postinstall already did this; kickstart without -k
// leaves a running app alone. The package unloads the agent first, so after a
// failed update it may have to be loaded again, which also opens the app.
func relaunchApp(userIDs []string) {
	for _, uid := range userIDs {
		if launchctl("kickstart", "gui/"+uid+"/"+uiAgentLabel) == nil {
			continue
		}
		if err := launchctl("bootstrap", "gui/"+uid, uiAgentPlist); err != nil {
			log.Printf("update: relaunch for uid %s: %v", uid, err)
		}
	}
}

// launchctl is replaced in tests.
var launchctl = func(args ...string) error {
	return exec.Command("/bin/launchctl", args...).Run()
}
