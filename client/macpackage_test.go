package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// macOS asks the user before an app may reach the local network, and shows this text.
func TestLocalNetworkReasonInEveryLanguage(t *testing.T) {
	dir := filepath.Join("installer", "darwin")
	plist, err := os.ReadFile(filepath.Join(dir, "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	english := regexp.MustCompile(`<key>NSLocalNetworkUsageDescription</key>\s*<string>([^<]+)</string>`).FindSubmatch(plist)
	if english == nil {
		t.Fatal("Info.plist gives no reason")
	}
	seen := map[string]string{}
	for _, lang := range []string{langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES} {
		data, err := os.ReadFile(filepath.Join(dir, "localized", lang+".lproj", "InfoPlist.strings"))
		if err != nil {
			t.Error(err)
			continue
		}
		text := regexp.MustCompile(`^NSLocalNetworkUsageDescription = "([^"\\]+)";\s*$`).FindSubmatch(data)
		if text == nil {
			t.Errorf("%s: %s", lang, data)
			continue
		}
		if other, ok := seen[string(text[1])]; ok {
			t.Errorf("%s has the text of %s", lang, other)
		}
		seen[string(text[1])] = lang
		if lang == langEN && !bytes.Equal(text[1], english[1]) {
			t.Errorf("Info.plist says something else: %s", english[1])
		}
	}
	build, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(build, []byte("installer/darwin/localized/")) {
		t.Error("build.sh doesn't put the texts into the app")
	}
}

// While an app the user opened by hand still runs, the new one closes right away.
// So the package has to end it, but not the uninstaller or anything else.
func TestPackageEndsTheRunningApp(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("installer", "darwin", "scripts", "preinstall"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\s*APP_RUNS='([^']+)'$`).FindSubmatch(script)
	if found == nil || !bytes.Contains(script, []byte(`pkill -u "$USER_UID" -f "$APP_RUNS"`)) {
		t.Fatal("the script doesn't end the app")
	}
	runs := regexp.MustCompile(string(found[1]))
	for command, want := range map[string]bool{
		"/Applications/ProIdentity Access.app/Contents/MacOS/ProIdentity Access":                                true,
		"/Applications/ProIdentity Access-1.localized/ProIdentity Access.app/Contents/MacOS/ProIdentity Access": true,
		"/Applications/ProIdentity.app/Contents/MacOS/ProIdentity":                                              true,
		"/Applications/ProIdentity Access Uninstaller.app/Contents/MacOS/ProIdentity Uninstaller":               false,
		"/bin/bash /Applications/ProIdentity Access Uninstaller.app/Contents/Resources/uninstall.sh":            false,
		"/Library/ProIdentity/proidentity-daemon":                                                               false,
		"/usr/bin/open -a /Applications/ProIdentity Access.app":                                                 false,
	} {
		if runs.MatchString(command) != want {
			t.Errorf("%s: ended = %v", command, !want)
		}
	}
}
