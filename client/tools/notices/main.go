// notices writes the second half of installer/THIRD-PARTY-NOTICES.txt: the packages
// that are built into our programs, with their licences. The first half, about the
// programs beside them, is written by hand. It also writes THIRD-PARTY-NOTICES.txt of the
// server, with its panel, and the one of the agent in server/remote/notices. Run it in
// the client's folder after a package was updated, with the server beside it and
// node_modules of both pages in place:
//
//	go run ./tools/notices
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	noticesFile = "installer/THIRD-PARTY-NOTICES.txt"
	marker      = "\nPackages built into ProIdentity Access\n"
	serverFile  = "../server/THIRD-PARTY-NOTICES.txt"
	agentFile   = "../server/remote/notices/THIRD-PARTY-NOTICES.txt"
)

// part is a program of ours, or several, and the systems it is built for.
type part struct {
	root, tags string
	packages   []string
	systems    []string
}

var (
	app    = part{".", "desktop,production,remote", []string{".", "./cmd/daemon"}, []string{"windows/amd64", "darwin/arm64"}}
	server = part{"../server", "remote", []string{"./cmd/server"}, []string{"linux/amd64"}}
	agent  = part{"../server/remote", "", []string{"./cmd/agent"}, []string{"windows/amd64", "linux/amd64", "linux/arm64", "darwin/arm64"}}
)

// item is one package with its licence.
type item struct {
	name, version, source, licence string
}

func (i item) title() string { return i.name + " " + i.version }

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	fonts, e1 := fontItems()
	desktop, e2 := helperItems()
	items, e3 := itemsOf(app, "frontend")
	if err := errors.Join(e1, e2, e3); err != nil {
		return err
	}
	items = slices.Concat(items, fonts, desktop)
	ofAgent, e1 := itemsOf(agent, "")
	ofServer, e2 := itemsOf(server, "../server/webui")
	panelFonts, e3 := panelFontItems()
	if err := errors.Join(e1, e2, e3); err != nil {
		return err
	}
	ofAgent = append(ofAgent, desktop...)
	for _, x := range []struct {
		file, name string
		items      []item
	}{
		{agentFile, "ProIdentity Agent", ofAgent},
		{serverFile, "ProIdentity Access Server, its panel, and the agents that it brings along", add(append(ofServer, panelFonts...), ofAgent)},
	} {
		head := x.name + " - third-party software"
		if err := os.WriteFile(x.file, []byte(head+"\n"+text(x.items)), 0o644); err != nil {
			return err
		}
	}

	old, err := os.ReadFile(noticesFile)
	if err != nil {
		return err
	}
	byHand, _, found := strings.Cut(strings.ReplaceAll(string(old), "\r\n", "\n"), marker)
	if !found {
		return fmt.Errorf("%s has no line %q", noticesFile, strings.TrimSpace(marker))
	}
	return os.WriteFile(noticesFile, []byte(byHand+marker+text(items)), 0o644)
}

// text lists all packages, then every licence once, with the packages it is for.
func text(items []item) string {
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)) })
	var b strings.Builder
	b.WriteString("======================================\n\nWritten by client/tools/notices. Everything here is used unchanged, but for FreeRDP: what we have changed in it\n" +
		"stands in our public source, in client/internal/remote/rdphelper.\n\n")
	texts := []string{}
	of := map[string][]item{}
	for _, i := range items {
		fmt.Fprintf(&b, "%s - %s\n", i.title(), i.source)
		if of[i.licence] == nil {
			texts = append(texts, i.licence)
		}
		of[i.licence] = append(of[i.licence], i)
	}
	for _, licence := range texts {
		b.WriteString("\n\n")
		var names []string
		for _, i := range of[licence] {
			names = append(names, i.title())
		}
		b.WriteString(strings.Join(names, "\n") + "\n" + strings.Repeat("-", 70) + "\n" + licence + "\n")
	}
	return b.String()
}

// add gives those of a, and those of b that aren't among them.
func add(a, b []item) []item {
	for _, i := range b {
		if !slices.ContainsFunc(a, func(o item) bool { return o.name == i.name }) {
			a = append(a, i)
		}
	}
	return a
}

// itemsOf gives everything in a part: its Go modules, Go itself, and the packages of its pages, which lie in the folder pages.
func itemsOf(p part, pages string) (items []item, err error) {
	for _, system := range p.systems {
		found, err := goPackages(p, system)
		if err != nil {
			return nil, err
		}
		items = add(items, found)
	}
	golang, err := goItself(p.root)
	if err != nil {
		return nil, err
	}
	items = append(items, golang)
	if pages == "" {
		return items, nil
	}
	found, err := pagePackages(pages)
	if err != nil {
		return nil, err
	}
	for _, i := range found {
		if i.licence, err = licenceIn(filepath.Join(pages, "node_modules", filepath.FromSlash(i.name))); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, nil
}

// goPackages returns the Go modules in the programs of a part for one system.
func goPackages(p part, system string) ([]item, error) {
	goos, goarch, _ := strings.Cut(system, "/")
	cmd := exec.Command("go", append([]string{"list", "-e", "-deps", "-tags", p.tags, "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}"}, p.packages...)...)
	cmd.Dir = p.root
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=1")
	var problems bytes.Buffer
	cmd.Stderr = &problems
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list for %s: %v: %s", system, err, problems.String())
	}
	var items []item
	seen := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n")), "\n") {
		f := strings.SplitN(line, " ", 3)
		if len(f) != 3 || seen[f[0]] || strings.HasPrefix(f[0], "proidentity/") { // that is ours
			continue
		}
		seen[f[0]] = true
		licence, err := licenceIn(f[2])
		if err != nil {
			return nil, err
		}
		items = append(items, item{f[0], f[1], "https://pkg.go.dev/" + f[0] + "@" + f[1], licence})
	}
	return items, nil
}

// goItself is Go's standard library, which is in every program.
func goItself(root string) (item, error) {
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return item{}, err
	}
	version := regexp.MustCompile(`(?m)^toolchain go(\S+)`).FindStringSubmatch(string(mod))
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil || version == nil {
		return item{}, fmt.Errorf("the version of Go is unknown: %v", err)
	}
	licence, err := licenceIn(strings.TrimSpace(string(out)))
	return item{"Go", version[1], "https://go.dev", licence}, err
}

// notInThePage are packages in the lock file that never get into the page: types for the
// compiler, and what react names for another build tool.
var notInThePage = []string{"@types/prop-types", "@types/react", "csstype", "js-tokens", "loose-envify"}

// pagePackages returns the JavaScript packages in the page, without their licences.
func pagePackages(pages string) ([]item, error) {
	data, err := os.ReadFile(filepath.Join(pages, "package-lock.json"))
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version       string
			Dev, Optional bool
		}
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var items []item
	for path, p := range lock.Packages {
		name := strings.TrimPrefix(path, "node_modules/")
		// The styles contain Tailwind's own base styles.
		if name == "" || slices.Contains(notInThePage, name) || strings.HasPrefix(name, "@types/") || strings.Contains(name, "node_modules/") || p.Optional || p.Dev && name != "tailwindcss" {
			continue
		}
		items = append(items, item{name: name, version: p.Version, source: "https://www.npmjs.com/package/" + name + "/v/" + p.Version})
	}
	return items, nil
}

// fontItems are the fonts; the versions are those in the comment of index.css.
func fontItems() ([]item, error) {
	css, err := os.ReadFile("frontend/src/index.css")
	if err != nil {
		return nil, err
	}
	var items []item
	for _, m := range fontVersions(string(css)) {
		data, err := os.ReadFile("frontend/src/assets/fonts/" + strings.ReplaceAll(m[1], " ", "") + "-LICENSE.txt")
		if err != nil {
			return nil, err
		}
		items = append(items, item{m[1] + " (font)", m[2], "https://github.com/" + m[3] + "/releases/tag/v" + m[2], tidy(data)})
	}
	return items, nil
}

// helperItems are the libraries in the part of the app and the agent that shows a Remote Desktop.
func helperItems() (items []item, err error) {
	script, err := os.ReadFile(helperFolder + "/common.sh")
	if err != nil {
		return nil, err
	}
	for _, x := range [][2]string{
		{"FreeRDP", "https://github.com/FreeRDP/FreeRDP/releases/tag/"}, {"OpenSSL", "https://github.com/openssl/openssl/releases/tag/openssl-"}, {"zlib", "https://github.com/madler/zlib/releases/tag/v"},
		{"mingw-w64", "https://sourceforge.net/projects/mingw-w64/files/mingw-w64/mingw-w64-release/?v"},
	} {
		version := helperVersion(string(script), x[0])
		licence, e := os.ReadFile(helperFolder + "/licences/" + x[0] + ".txt")
		if err = errors.Join(err, e); version == "" {
			err = errors.Join(err, fmt.Errorf("common.sh names no %s", x[0]))
		}
		items = append(items, item{x[0], version, x[1] + version, tidy(licence)})
	}
	return items, err
}

const helperFolder = "internal/remote/rdphelper"

func helperVersion(script, name string) string {
	m := regexp.MustCompile(`(?m)^(?:.* )?` + strings.ToUpper(name) + `=([0-9.]+)`).FindStringSubmatch(script)
	if m == nil {
		return ""
	}
	return m[1]
}

// panelFontItems are the fonts of the panel. Their texts lie in the panel, too.
func panelFontItems() (items []item, err error) {
	for _, x := range [][2]string{{"Fira Sans", "FiraSans"}, {"Fira Code", "FiraCode"}} {
		data, e := os.ReadFile("../server/webui/public/licenses/" + x[1] + ".txt")
		err = errors.Join(err, e)
		items = append(items, item{x[0] + " (font)", "as in the panel", "https://github.com/google/fonts/tree/main/ofl/" + strings.ToLower(x[1]), tidy(data)})
	}
	return items, err
}

func fontVersions(css string) [][]string {
	return regexp.MustCompile(`(Inter|JetBrains\s+Mono) ([0-9.]+) \(([\w/]+)\)`).FindAllStringSubmatch(css, -1)
}

func licenceIn(folder string) (string, error) {
	for _, name := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "LICENSE-MIT.txt", "license", "COPYING"} {
		data, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			continue
		}
		licence := tidy(data)
		for _, more := range []string{"docs/LICENSE.MPL-2.0", "docs/LICENSE.BSD-2-Clause", "docs/LICENSE.BSD-3-Clause", "vendor/pako/LICENSE"} { // noVNC names them
			if data, err := os.ReadFile(filepath.Join(folder, more)); err == nil {
				licence += "\n\n" + more + ":\n\n" + tidy(data)
			}
		}
		return licence, nil
	}
	var p struct{ License, Author string } // some packages have only this line
	data, _ := os.ReadFile(filepath.Join(folder, "package.json"))
	if _ = json.Unmarshal(data, &p); p.License != "" {
		return strings.TrimSuffix("Licence as its package.json says: "+p.License+", "+p.Author, ", "), nil
	}
	return "", fmt.Errorf("no licence in %s", folder)
}

func tidy(licence []byte) string {
	return strings.TrimSpace(strings.ReplaceAll(string(licence), "\r\n", "\n"))
}
