//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAppleScriptStringArrivesUnchanged(t *testing.T) {
	const text = `a "quoted" \back\\slash\" $HOME 'single' & more` + "\nsecond line"
	out, err := exec.Command("/usr/bin/osascript", "-e", "return "+appleScriptString(text)).Output()
	if err != nil || string(out) != text+"\n" {
		t.Fatalf("got %q, %v", out, err)
	}
	// The uninstall script itself, up to the shell that runs it.
	script := uninstallScript + uninstallDataScript + uninstallCheckScript
	out, err = exec.Command("/usr/bin/osascript", "-e", "return "+appleScriptString(script)).Output()
	if err != nil || string(out) != script+"\n" {
		t.Fatalf("got %q, %v", out, err)
	}
}

// macOS ends an app's process group together with the app.
func TestUninstallHasItsOwnProcessGroup(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "20")
	cmd.SysProcAttr = ownProcessGroup()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	if group, err := syscall.Getpgid(cmd.Process.Pid); err != nil || group == syscall.Getpgrp() {
		t.Fatalf("group %d, the app's is %d, %v", group, syscall.Getpgrp(), err)
	}
}

// The uninstaller app is a shell script with its questions in AppleScript. It runs
// here with a stand-in for osascript, which only checks what it is given: nothing is
// shown and nothing is removed.
func TestUninstallerAppIsValidAppleScript(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	standIn := `#!/bin/sh
/usr/bin/osacompile -o "` + dir + `/checked.scpt" -e "$2" 2>>"` + log + `" || echo "in: $2" >>"` + log + `"
echo x >>"` + dir + `/count"
echo "button returned:Remove Data"
`
	if err := os.WriteFile(filepath.Join(dir, "osascript"), []byte(standIn), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/bash", "installer/darwin/uninstaller_app/Contents/Resources/uninstall.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if bad, _ := os.ReadFile(log); len(bad) > 0 {
		t.Errorf("not valid: %s", bad)
	}
	// Two questions, the uninstall itself and the message at the end.
	if count, _ := os.ReadFile(filepath.Join(dir, "count")); strings.Count(string(count), "x") != 4 {
		t.Errorf("ran %d AppleScripts, want 4", strings.Count(string(count), "x"))
	}
}

func TestKeychainAccounts(t *testing.T) {
	if got := keychainAccounts("ProIdentity test, no such service"); got != nil {
		t.Fatalf("items of a service that doesn't exist: %q", got)
	}
}
