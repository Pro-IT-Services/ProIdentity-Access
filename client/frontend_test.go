package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// frontendSources returns the app's own TypeScript, by path below frontend/src.
func frontendSources(t *testing.T) map[string]string {
	t.Helper()
	sources := map[string]string{}
	root := filepath.Join("frontend", "src")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(filepath.Ext(path), ".ts") || strings.HasSuffix(path, ".test.ts") {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(root, path)
		sources[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil || len(sources) < 20 {
		t.Fatalf("read frontend/src: %d files, %v", len(sources), err)
	}
	return sources
}

// Wails passes a failed call as an Error, and as text that has "Error: " in front
// of the message. lib/errorText.ts gets the message out of either.
func TestFrontendGetsTheTextOfAnErrorInOnePlace(t *testing.T) {
	byHand := regexp.MustCompile("String\\(\\(?(e|err|error|pushErr)\\b|\\b(e|err|error|pushErr)\\??\\.(toString\\(|message\\b)|\\$\\{(e|err|error|pushErr)\\}")
	for name, src := range frontendSources(t) {
		// ErrorBoundary shows errors of the page itself, not failed calls.
		if name == "lib/errorText.ts" || name == "components/ErrorBoundary.tsx" {
			continue
		}
		for i, line := range strings.Split(src, "\n") {
			if m := byHand.FindString(line); m != "" {
				t.Errorf("%s:%d: %s: use errorText", name, i+1, m)
			}
		}
	}
}

// Only lib/pushApproval.ts decides how an approval request ended. Asked by hand,
// every failed call used to end as "Expired", also when no request had been sent.
func TestFrontendAsksForApprovalsInOnePlace(t *testing.T) {
	byHand := regexp.MustCompile(`await managed(Create|Poll)PushAuth\(|set\w*Push\w*\([^)]*'expired'`)
	for name, src := range frontendSources(t) {
		for i, line := range strings.Split(src, "\n") {
			if m := byHand.FindString(line); m != "" {
				t.Errorf("%s:%d: %s: use askPhone or waitForAnswer", name, i+1, m)
			}
		}
	}
}

// Wails has no alert, confirm or prompt on macOS: they show nothing, and confirm
// answers "no". window.open does nothing there either.
func TestFrontendUsesNoBrowserDialogs(t *testing.T) {
	browser := regexp.MustCompile(`(^|[^.\w]|window\.)(alert|confirm|prompt)\(|window\.open\(`)
	for name, src := range frontendSources(t) {
		for i, line := range strings.Split(src, "\n") {
			if m := browser.FindString(line); m != "" {
				t.Errorf("%s:%d: %s: use DashboardDialog", name, i+1, m)
			}
		}
	}
}

// On macOS the page covers the title bar, so the page has to say what moves the
// window. Wails reads only this property. What covers the whole window also covers
// the top bar and needs a strip of its own.
func TestFrontendLetsTheWindowBeMovedOnAMac(t *testing.T) {
	css, err := os.ReadFile(filepath.Join("frontend", "src", "index.css"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{`\.drag\s*\{[^}]*--wails-draggable: var\(--window-drag`, `\.no-drag\s*\{[^}]*--wails-draggable: no-drag`} {
		if !regexp.MustCompile(rule).Match(css) {
			t.Errorf("index.css has no %s", rule)
		}
	}
	for name, src := range frontendSources(t) {
		if covers, strips := strings.Count(src, "fixed inset-0"), strings.Count(src, "<WindowDragStrip />"); covers != strips {
			t.Errorf("%s: %d views cover the window, %d have a WindowDragStrip", name, covers, strips)
		}
	}
}

// The app brings its fonts along: unchanged files of the projects, and nothing else
// is loaded from outside. tests/dist.mjs looks into the finished page.
func TestFontsAreTheFilesOfTheirProjects(t *testing.T) {
	dir := filepath.Join("frontend", "src", "assets", "fonts")
	css, err := os.ReadFile(filepath.Join("frontend", "src", "index.css"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		// Inter-4.1.zip, web/InterVariable.woff2, from github.com/rsms/inter
		"InterVariable.woff2": "693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3",
		// JetBrainsMono-2.225.zip, fonts/variable/JetBrainsMono[wght].ttf, from github.com/JetBrains/JetBrainsMono
		"JetBrainsMono.ttf": "a780217b49af28a262185369267188d22088b0a29a1c1dc212eee3811e1a55f2",
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if sum := sha256.Sum256(data); err != nil || hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s isn't the file of the project (%v)", name, err)
		}
		if !strings.Contains(string(css), "url('./assets/fonts/"+name+"')") {
			t.Errorf("index.css doesn't use %s", name)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 4 { // and a licence for each
		t.Errorf("%d files in %s: %v", len(files), dir, err)
	}
}

// The page is built after these tests, so the build scripts have to look into it.
func TestBuildsLookIntoTheFinishedPage(t *testing.T) {
	for _, name := range []string{"build.ps1", "build.sh"} {
		script, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		build, look := strings.LastIndex(string(script), "npm run build"), strings.Index(string(script), "node tests/dist.mjs dist")
		if build < 0 || look < build {
			t.Errorf("%s doesn't run tests/dist.mjs after building the page", name)
		}
	}
	html, err := os.ReadFile(filepath.Join("frontend", "index.html"))
	if err != nil || regexp.MustCompile(`https?://`).Match(html) {
		t.Errorf("frontend/index.html loads something from outside (%v)", err)
	}
}

// Every server has all installers, so the app never needs GitHub, also not on the way
// over 0.7.40. PCs that reach only their own server can always update.
func TestTheAppNeverAsksGitHub(t *testing.T) {
	seen := 0
	for _, dir := range []string{".", "internal", "cmd", "relsig"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && dir == "." && path != "." {
				return filepath.SkipDir
			}
			if d.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			seen++
			for i, line := range strings.Split(string(data), "\n") {
				if imported := regexp.MustCompile(`^\s*(import\s+)?([\w.]+\s+)?"[^"]+"\s*$`).MatchString(line); !imported && strings.Contains(strings.ToLower(line), "github") {
					t.Errorf("%s:%d: %s", path, i+1, strings.TrimSpace(line))
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 50 {
		t.Errorf("only %d files", seen)
	}
}
