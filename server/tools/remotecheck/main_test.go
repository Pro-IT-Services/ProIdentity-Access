package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// build makes a small program of its own that has what a real one has: the module for remote management, and the tags.
func build(t *testing.T, tags, more string) string {
	t.Helper()
	folder := t.TempDir()
	here, err := filepath.Abs(filepath.Join(root, "remote"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(folder, "go.mod"), "module small\n\ngo 1.27.0\n\nrequire proidentity/remote v0.0.0\n\nreplace proidentity/remote => "+filepath.ToSlash(here)+"\n")
	write(t, filepath.Join(folder, "main.go"), "package main\n\nfunc main() { println(\"small\") }\n")
	write(t, filepath.Join(folder, "remote_on.go"), "//go:build remote\n\npackage main\n\nimport \"proidentity/remote/clock\"\n\nvar _ = clock.Now()\n")
	if more != "" {
		write(t, filepath.Join(folder, "more.go"), more)
	}
	path := filepath.Join(folder, "small.bin")
	if err := run(folder, "linux", "build", "-mod=mod", "-trimpath", "-tags="+tags, "-o", path, "."); err != nil {
		t.Fatal(err)
	}
	return path
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A release has remote management, and none of the tags that weaken something.
func TestPrograms(t *testing.T) {
	if err := program(build(t, "remote", "")); err != nil {
		t.Error(err)
	}
	if err := program(build(t, "", "")); err == nil {
		t.Error("a program without remote management passes")
	}
	for tag := range forbidden {
		if err := program(build(t, "remote,"+tag, "")); err == nil || !strings.Contains(err.Error(), "tag "+tag) {
			t.Errorf("a build with the tag %s passes: %v", tag, err)
		}
	}
	if err := program(build(t, "remote", "package main\n\nimport _ \"proidentity/remote/securitykey/softkey\"\n")); err == nil || !strings.Contains(err.Error(), "only for tests") {
		t.Errorf("a program with a key made of software in it passes: %v", err)
	}
	if err := program(filepath.Join(root, "go.mod")); err == nil {
		t.Error("a file that isn't a program passes")
	}
	testKeys = true
	defer func() { testKeys = false }()
	if err := program(build(t, "relsigtest,remote", "")); err != nil {
		t.Error("a release of the tests:", err)
	}
	if err := program(build(t, "relsigtest,remote,lab", "")); err == nil {
		t.Error("a release of the tests with lab passes")
	}
}

// The packages that must not be inside are there: a wrong name would look for nothing.
func TestNotInside(t *testing.T) {
	for _, p := range notInside {
		folder := filepath.Join(root, strings.TrimPrefix(p, "proidentity/"))
		if _, err := os.Stat(folder); err != nil {
			t.Errorf("%s isn't there: %v", p, err)
		}
	}
}

func TestPages(t *testing.T) {
	dist := t.TempDir()
	if err := pages(dist); err == nil {
		t.Error("an empty folder passes")
	}
	write(t, filepath.Join(dist, "index.html"), "panel")
	if err := pages(dist); err == nil {
		t.Error("pages without remote management pass")
	}
	write(t, filepath.Join(dist, "assets/b.js"), `x="proidentity-remote-pages"`)
	if err := pages(dist); err != nil {
		t.Error(err)
	}
	if err := pages(filepath.Join(dist, "missing")); err == nil {
		t.Error("a folder that isn't there passes")
	}
}
