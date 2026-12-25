//go:build darwin

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"syscall"
)

// UninstallApp removes the app from this Mac: the service and the apps with the
// administrator's password, then what the app keeps for this user. The app quits
// on success, and its login item goes last. keepData keeps imported tunnels.
func (a *App) UninstallApp(keepData bool) error {
	cmd := exec.Command("/usr/bin/osascript", "-e", uninstallAppleScript(keepData))
	cmd.SysProcAttr = ownProcessGroup()
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("uninstall: %v: %s", err, out)
		return uninstallError(string(out))
	}

	a.removeDataAndQuit(keepData, stopLoginItem)
	return nil
}

// ownProcessGroup keeps a command running when the app ends: if macOS started the
// app at sign-in, it ends everything in the app's process group with it.
func ownProcessGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// stopLoginItem removes the app's login item from the running session; its file is
// gone already. That ends the app if macOS started it, so it isn't waited for.
func stopLoginItem() {
	cmd := exec.Command("/bin/launchctl", "bootout", fmt.Sprintf("gui/%d/com.proitservices.proidentity.access.ui", os.Getuid()))
	cmd.SysProcAttr = ownProcessGroup()
	if err := cmd.Start(); err != nil {
		log.Printf("uninstall: stop the login item: %v", err)
	}
}

// ranForUninstaller does the user's part for the uninstallers outside the app: as
// the user, they run "ProIdentity Access --remove-user-data [--keep-tunnels]"
// before they delete it.
func ranForUninstaller(args []string) bool {
	if len(args) == 0 || args[0] != "--remove-user-data" {
		return false
	}
	if err := removeUserData(slices.Contains(args, "--keep-tunnels")); err != nil {
		log.Print(err)
	}
	return true
}
