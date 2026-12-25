package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"wg-client/internal/secretstore"
)

func TestUninstallScript(t *testing.T) {
	const data = `rm -rf "/Library/Application Support/ProIdentity"`
	for _, keepData := range []bool{true, false} {
		text := uninstallAppleScript(keepData)
		script, ok := strings.CutPrefix(text, `do shell script "`)
		script, ok2 := strings.CutSuffix(script, `" with administrator privileges`)
		if !ok || !ok2 {
			t.Fatalf("not the script itself, quoted: %s", text)
		}
		script = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(script)

		// Stopping the login item would end the app, and the script with it.
		for _, line := range strings.Split(script, "\n") {
			if strings.Contains(line, "access-ui") && !strings.HasPrefix(line, "rm -f ") {
				t.Errorf("stops the app that waits for it: %s", line)
			}
		}
		if got := strings.Contains(script, data); got == keepData {
			t.Errorf("keepData %v: removes the tunnels: %v", keepData, got)
		}
		if sh, err := exec.LookPath("sh"); err == nil {
			if out, err := exec.Command(sh, "-n", "-c", script).CombinedOutput(); err != nil {
				t.Errorf("sh: %v: %s", err, out)
			}
		}
	}
}

// macOS doesn't open an app whose Info.plist names a program that isn't there.
// build.sh compiles it, and it starts the script.
func TestUninstallerAppNamesItsProgram(t *testing.T) {
	contents := filepath.Join("installer", "darwin", "uninstaller_app", "Contents")
	plist, err := os.ReadFile(filepath.Join(contents, "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	program := regexp.MustCompile(`<key>CFBundleExecutable</key>\s*<string>([^<]+)</string>`).FindSubmatch(plist)
	if program == nil {
		t.Fatal("no CFBundleExecutable")
	}
	build, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(build), `-o "$UNINSTALLER/Contents/MacOS/`+string(program[1])+`"`) {
		t.Errorf("build.sh doesn't make %s", program[1])
	}
	source, err := os.ReadFile(filepath.Join("installer", "darwin", "uninstaller.c"))
	if err != nil {
		t.Fatal(err)
	}
	const script = "Resources/uninstall.sh"
	if _, err := os.Stat(filepath.Join(contents, script)); err != nil || !strings.Contains(string(source), "/../"+script) {
		t.Errorf("the program doesn't start %s (%v)", script, err)
	}
}

func TestUninstallError(t *testing.T) {
	if got := uninstallError("0:95: execution error: User canceled. (-128)\n").Error(); got != tr("err.uninstallCancelled") {
		t.Errorf("password dialog closed: %q", got)
	}
	if got := uninstallError("some reason\n").Error(); got != tr("err.uninstallFailed")+" some reason" {
		t.Errorf("failed: %q", got)
	}
}

func TestRemoveUserData(t *testing.T) {
	const imported, assigned = "11111111-aaaa", "22222222-bbbb"
	needed := []string{secretstore.DaemonConfigKey, ovpnCfgKey(imported), ovpnCfgKey(imported) + ".0a1b.0"}
	others := []string{
		secretstore.ManagedToken, secretstore.ManagedClientPrivKey, secretstore.ManagedServerPublicKey,
		ovpnPwKey(imported), ovpnUserKey(imported), ovpnKeyPassKey(imported),
		ovpnPwKey(assigned), ovpnUserKey(assigned), ovpnKeyPassKey(assigned),
	}
	for _, keepTunnels := range []bool{true, false} {
		useTempUserConfig(t)
		dir := filepath.Dir(legacyDaemonKeyPath(t))
		if err := os.MkdirAll(filepath.Join(dir, "dashboards"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"managed.json", "key.bin", filepath.Join("dashboards", "a.json")} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := saveLocalOVPNIndex([]localOVPNProfile{{ID: imported, Name: "Home"}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range append(needed, others...) {
			if err := secretstore.Put(name, []byte("x")); err != nil {
				t.Fatal(err)
			}
		}

		if err := removeUserData(keepTunnels); err != nil {
			t.Fatal(err)
		}

		for _, name := range others {
			if _, err := secretstore.Get(name); !errors.Is(err, secretstore.ErrNotFound) {
				t.Errorf("keepTunnels %v: %s is still there (%v)", keepTunnels, name, err)
			}
		}
		for _, name := range needed {
			if _, err := secretstore.Get(name); (err == nil) != keepTunnels {
				t.Errorf("keepTunnels %v: %s: %v", keepTunnels, name, err)
			}
		}
		for name, want := range map[string]bool{"managed.json": false, "dashboards": false, "openvpn_local.json": keepTunnels, "key.bin": keepTunnels, "": keepTunnels} {
			if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
				t.Errorf("keepTunnels %v: ProIdentity/%s: %v", keepTunnels, name, err)
			}
		}
		if err := removeUserData(keepTunnels); err != nil {
			t.Errorf("keepTunnels %v: a second time: %v", keepTunnels, err)
		}
	}
}

// The Windows installer also removes the old version in every update, and can't ask. So
// it has nothing that deletes what a person saved. Uninstalling from the app does that.
func TestInstallerDeletesNoData(t *testing.T) {
	wxs, err := os.ReadFile(filepath.Join("installer", "Product.wxs"))
	if err != nil {
		t.Fatal(err)
	}
	if found := regexp.MustCompile(`RemoveFolderEx|<CustomAction|AppData`).Find(wxs); found != nil {
		t.Errorf("Product.wxs has %s", found)
	}
}
