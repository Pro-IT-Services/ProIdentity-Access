package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The start of the real script, up to the first thing it stops, with every version of
// macOS that matters.
func TestPreinstallRefusesAnOldMacOS(t *testing.T) {
	script := macFile(t, "installer/darwin/scripts/preinstall")
	start, _, found := strings.Cut(script, "# Unload existing daemon")
	if !found {
		t.Fatal("the script looks different")
	}
	low := lowestMacOS(t)
	for system, ok := range map[string]bool{low: true, low + ".1": true, "26.1": true, "27.0.1": true, "100.0": true, "11.7.10": false, "10.15.7": false, "9.9": false} {
		out, err := exec.Command("/bin/bash", "-c", strings.Replace(start, "$(/usr/bin/sw_vers -productVersion)", system, 1)+"\necho goes on").CombinedOutput()
		if goesOn := strings.Contains(string(out), "goes on\n"); goesOn != ok || (err == nil) != ok {
			t.Errorf("macOS %s: goes on = %v (%v): %s", system, goesOn, err, out)
		}
		if !ok && !strings.Contains(string(out), "needs macOS "+low+" or newer. This Mac has macOS "+system+".") {
			t.Errorf("macOS %s: %s", system, out)
		}
	}
}

// Small packages with the real script and the real requirements. Nothing is installed.
func TestCheckPackageLooksIntoAPackage(t *testing.T) {
	low, arch := lowestMacOS(t), map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH]
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
	}
	scripts, other := filepath.Join("installer", "darwin", "scripts"), path("scripts")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "preinstall"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, from := range map[string]string{"component.pkg": scripts, "other.pkg": other} {
		run("pkgbuild", "--nopayload", "--scripts", from, "--identifier", "com.proitservices.proidentity.test", "--version", "1", path(name))
	}
	product := func(name, component string, edits ...string) string {
		t.Helper()
		plist := path(name + ".plist")
		run("cp", filepath.Join("installer", "darwin", "requirements.plist"), plist)
		for _, e := range edits {
			run("/usr/libexec/PlistBuddy", "-c", e, plist)
		}
		run("productbuild", "--package", path(component), "--product", plist, path(name))
		return path(name)
	}
	ours := []string{"Add :arch array", "Add :arch:0 string " + arch}
	check := func(pkg string) (string, error) {
		out, err := exec.Command("/bin/bash", filepath.Join("installer", "darwin", "check_package.sh"), pkg, low, arch).CombinedOutput()
		return string(out), err
	}
	if out, err := check(product("good.pkg", "component.pkg", ours...)); err != nil {
		t.Errorf("a good package: %v: %s", err, out)
	}
	for name, pkg := range map[string]string{
		"without requirements": path("component.pkg"),
		"another macOS":        product("macos.pkg", "component.pkg", append(ours, "Set :os:0 11.0")...),
		"every processor":      product("processors.pkg", "component.pkg"),
		"two processors":       product("two.pkg", "component.pkg", append(ours, "Add :arch:1 string "+map[string]string{"arm64": "x86_64", "x86_64": "arm64"}[arch])...),
		"another script":       product("script.pkg", "other.pkg", ours...),
	} {
		if out, err := check(pkg); err == nil {
			t.Errorf("%s: accepted: %s", name, out)
		} else {
			t.Logf("%s: %s", name, strings.TrimSpace(out))
		}
	}
}

// With a finished package: PI_PKG=<path> go test -run FinishedPackage .
func TestFinishedPackage(t *testing.T) {
	pkg := os.Getenv("PI_PKG")
	if pkg == "" {
		t.Skip("set PI_PKG to a package made by build.sh")
	}
	arch := map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH]
	if out, err := exec.Command("/bin/bash", filepath.Join("installer", "darwin", "check_package.sh"), pkg, lowestMacOS(t), arch).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
