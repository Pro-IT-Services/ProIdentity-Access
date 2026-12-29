// Command remotecheck makes sure that every release has remote management, and nothing of what is only for tests and trials. release.ps1
// runs it, the numbers are the ones of its checks:
//
//	remotecheck [-test-keys] programs FILE...    K16: the finished programs
//	remotecheck pages FOLDER...                  K17: the built pages of panel and app
//	remotecheck export FOLDER                    K18: the public source builds, with remote management, on every system
//
// FOLDER of export has server and client. With -test-keys the test keys of releases may be in the programs, for a release of the tests.
// K19 is in tools/testrelease/last-release.
package main

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"strings"
)

const (
	module = "proidentity/remote"
	mark   = "proidentity-remote-pages" // stands in every page of remote management
)

var testKeys bool

// forbidden are the tags that no released program may be built with. Whatever weakens something needs one of them.
var forbidden = map[string]string{
	"lab":         "it has the words for test machines, without the conditions of the real way",
	"softkey":     "it takes security keys made of software",
	"standin":     "it takes a stand-in for ProIdentity",
	"trial":       "it can be told to trust another server, and one key for several people",
	"relsigdev":   "it takes permits signed with a test key for permits",
	"relsigtest":  "it takes releases and permits signed with the public test keys",
	"integration": "it is a test",
	"dbtest":      "it is a test",
}

// notInside are packages that only tests and trials use. They would be there without a tag if somebody imported them by mistake.
var notInside = []string{
	module + "/securitykey/softkey", module + "/serverid/permittest", module + "/scan/fakeeset", module + "/scan/fakescanner", module + "/agent/rdp/fakewindows",
	"proidentity/internal/remote/phones/standin", "proidentity/internal/testrelease",
}

func main() {
	err := errors.New("usage: remotecheck [-test-keys] programs|pages|export PATH...")
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "-test-keys" {
		testKeys, args = true, args[1:]
	}
	if len(args) > 1 {
		if check := map[string]func(string) error{"programs": program, "pages": pages, "export": export}[args[0]]; check != nil {
			err = nil
			for _, path := range args[1:] {
				err = errors.Join(err, check(path))
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func program(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	info, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%s doesn't say how it was built: %w", path, err)
	}
	ours := false // the agent is this module itself, the others need the tag for it
	if info.Main.Path == module {
		ours = true
	}
	for _, s := range info.Settings {
		if s.Key != "-tags" {
			continue
		}
		for _, tag := range strings.FieldsFunc(s.Value, func(r rune) bool { return r == ',' || r == ' ' }) {
			if tag == "remote" {
				ours = true
			}
			if why := forbidden[tag]; why != "" && !(testKeys && tag == "relsigtest") {
				return fmt.Errorf("K16: %s was built with the tag %s: %s", path, tag, why)
			}
		}
	}
	if !ours || !bytes.Contains(b, []byte(module+"/")) {
		return fmt.Errorf("K16: %s has no remote management in it", path)
	}
	for _, p := range notInside {
		if bytes.Contains(b, []byte(p)) {
			return fmt.Errorf("K16: %s has %s in it, which is only for tests", path, p)
		}
	}
	fmt.Printf("  %s: remote management, and nothing of tests\n", path)
	return nil
}

func pages(folder string) error {
	found := false
	err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		found = found || bytes.Contains(b, []byte(mark))
		return err
	})
	if err == nil && !found {
		err = fmt.Errorf("K17: %s has no page of remote management", folder)
	}
	return err
}

// needed are files that aren't in the source, but without them it doesn't compile. Here any
// contents will do.
var needed = []string{"server/internal/api/ui/dist/index.html", "client/frontend/dist/index.html", "client/internal/daemon/wintun_amd64.dll"}

// placeholders makes the ones that are missing. The function it returns deletes them again.
func placeholders(folder string) (remove func(), err error) {
	var made []string
	remove = func() {
		for _, file := range made {
			// Then the folders that have become empty, git doesn't know such ones.
			for p := file; p != folder && os.Remove(p) == nil; {
				p = filepath.Dir(p)
			}
		}
	}
	for _, n := range needed {
		file := filepath.Join(folder, filepath.FromSlash(n))
		if _, err := os.Stat(file); err == nil {
			continue
		}
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte("x"), 0o644)); err != nil {
			return remove, err
		}
		made = append(made, file)
	}
	return remove, nil
}

// parts are what is built out of the public source. For a Mac the app needs a Mac. Without the tests: some of them have an agent run,
// whose source isn't public.
var parts = []struct{ folder, system, tags string }{
	{"server", "linux", "remote"},
	{"server/remote", "linux", ""},
	{"server/remote", "windows", ""},
	{"client", "windows", "remote,desktop,production"},
}

func export(folder string) error {
	remove, err := placeholders(folder)
	defer remove()
	if err != nil {
		return err
	}
	for _, p := range parts {
		if err := run(filepath.Join(folder, filepath.FromSlash(p.folder)), p.system, "build", "-tags="+p.tags, "./..."); err != nil {
			return fmt.Errorf("K18: the public source of %s for %s: %w", p.folder, p.system, err)
		}
	}
	return nil
}

func run(dir, system string, args ...string) error {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+system, "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}
