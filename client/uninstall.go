package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"wg-client/internal/secretstore"
)

// What uninstalling on macOS consists of, apart from the calls to macOS itself
// (uninstall_darwin.go). It has no build tag so that it's tested everywhere.

// uninstallScript is what root runs. The app's login item isn't stopped here: if
// macOS started the app at sign-in, that would end the app, and this script with
// it, in the middle. The app does it itself as its last step (stopLoginItem).
const uninstallScript = `PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
for plist in /Library/LaunchDaemons/com.proitservices.proidentity.access.daemon.plist /Library/LaunchDaemons/com.proidentity.app.plist; do
    launchctl bootout system "$plist" 2>/dev/null || launchctl unload "$plist" 2>/dev/null
    rm -f "$plist"
done
launchctl bootout "gui/$(stat -f %u /dev/console)" /Library/LaunchAgents/com.proidentity.app-ui.plist 2>/dev/null
rm -f /Library/LaunchAgents/com.proidentity.app-ui.plist
rm -f /Library/LaunchAgents/com.proitservices.proidentity.access-ui.plist
rm -rf /Library/ProIdentity
rm -rf "/Applications/ProIdentity Access.app"
rm -rf /Applications/ProIdentity.app
rm -rf "/Applications/ProIdentity Access Uninstaller.app"
rm -rf "/Applications/ProIdentity Uninstaller.app"
rm -rf "/Applications/ProIdentity Access"*.localized
rm -rf /Library/Logs/ProIdentity
`

const (
	uninstallDataScript = `rm -rf "/Library/Application Support/ProIdentity"
`
	// The exit status of the last line tells whether it worked.
	uninstallCheckScript = `[ ! -e "/Applications/ProIdentity Access.app" ] && [ ! -e /Library/ProIdentity ]
`
)

// uninstallAppleScript asks for the administrator's password and runs the script
// as root. The script is part of the text: in a file of the user's, another program
// of the same user could change it while the password dialog is open.
func uninstallAppleScript(keepData bool) string {
	script := uninstallScript
	if !keepData {
		script += uninstallDataScript
	}
	return "do shell script " + appleScriptString(script+uninstallCheckScript) + " with administrator privileges"
}

// appleScriptString quotes text for AppleScript.
func appleScriptString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// uninstallError is the message for output of osascript when it failed.
func uninstallError(output string) error {
	if strings.Contains(output, "(-128)") { // the password dialog was closed
		return errors.New(tr("err.uninstallCancelled"))
	}
	return errors.New(tr("err.uninstallFailed") + " " + strings.TrimSpace(output))
}

// removeUserData deletes what the app keeps for this user of the computer: its
// secrets and its folder. With keepTunnels, what imported tunnels need stays: the
// key of the service's tunnel files and the OpenVPN profiles, but no passwords.
//
// listed are the names of the secrets found in the system's store. Passwords saved
// for assigned profiles can't be found in another way.
func removeUserData(keepTunnels bool, listed []string) error {
	names := append([]string{
		secretstore.ManagedToken, secretstore.ManagedClientPrivKey, secretstore.ManagedServerPublicKey, secretstore.DaemonConfigKey,
	}, listed...)
	for _, p := range loadLocalOVPNIndex() {
		names = append(names, ovpnCfgKey(p.ID), ovpnPwKey(p.ID), ovpnUserKey(p.ID), ovpnKeyPassKey(p.ID))
	}
	slices.Sort(names)
	var failed []error
	for _, name := range slices.Compact(names) {
		if keepTunnels && (name == secretstore.DaemonConfigKey || strings.HasPrefix(name, ovpnCfgKey(""))) {
			continue
		}
		failed = append(failed, secretstore.Delete(name))
	}

	dir, err := os.UserConfigDir()
	if err != nil {
		return errors.Join(append(failed, err)...)
	}
	dir = filepath.Join(dir, "ProIdentity")
	if !keepTunnels {
		return errors.Join(append(failed, os.RemoveAll(dir))...)
	}
	files, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		failed = append(failed, err)
	}
	for _, f := range files {
		switch f.Name() {
		case "openvpn_local.json", "key.bin", "secrets": // key.bin: the key, from an old version; secrets: on Windows
		default:
			failed = append(failed, os.RemoveAll(filepath.Join(dir, f.Name())))
		}
	}
	return errors.Join(failed...)
}
