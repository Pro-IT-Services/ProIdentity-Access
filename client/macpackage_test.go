package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lowestMacOS returns the number in requirements.plist, the first of all places.
func lowestMacOS(t *testing.T) string {
	t.Helper()
	found := regexp.MustCompile(`<key>os</key>\s*<array>\s*<string>([0-9.]+)</string>\s*</array>`).FindStringSubmatch(macFile(t, "installer/darwin/requirements.plist"))
	if found == nil {
		t.Fatal("requirements.plist doesn't name exactly one lowest macOS")
	}
	return found[1]
}

func macFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.FromSlash(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The package, the app and every program in it must need the same macOS, or a Mac gets
// something that doesn't start.
func TestLowestMacOSIsTheSameEverywhere(t *testing.T) {
	want := lowestMacOS(t)
	for name, pattern := range map[string]string{
		"installer/darwin/scripts/preinstall":                  `(?m)^MIN_MACOS=(\S+)$`,
		"installer/darwin/Info.plist":                          `<key>LSMinimumSystemVersion</key>\s*<string>([^<]+)</string>`,
		"installer/darwin/uninstaller_app/Contents/Info.plist": `<key>LSMinimumSystemVersion</key>\s*<string>([^<]+)</string>`,
		"tools/build-openvpn-macos.sh":                         `(?m)^MIN_MACOS=(\S+)$`,
	} {
		found := regexp.MustCompile(pattern).FindAllStringSubmatch(macFile(t, name), -1)
		if len(found) != 1 || found[0][1] != want {
			t.Errorf("%s has %q, requirements.plist %s", name, found, want)
		}
	}
	build := macFile(t, "build.sh")
	if n := regexp.MustCompile(`version-min[= ]*"?[0-9]`).FindString(build); n != "" {
		t.Errorf("build.sh has a number of its own: %s", n)
	}
	if !strings.Contains(build, "productbuild --package") || !strings.Contains(build, "check_package.sh") {
		t.Error("build.sh doesn't put the requirements into the package, or doesn't look whether they are there")
	}
}

// preinstall refuses an old macOS before it stops the service or the app: what is
// installed has to go on running.
func TestPreinstallChecksTheSystemFirst(t *testing.T) {
	script := macFile(t, "installer/darwin/scripts/preinstall")
	check := strings.Index(script, "MACOS=$(/usr/bin/sw_vers -productVersion)")
	stop := regexp.MustCompile(`(?m)^\s*(launchctl|pkill|rm) `).FindStringIndex(script)
	refuse := strings.Index(script, "    exit 1\nfi\n")
	if check < 0 || stop == nil || refuse < check || stop[0] < refuse {
		t.Fatalf("check at %d, refusal at %d, first stop at %v", check, refuse, stop)
	}
}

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
