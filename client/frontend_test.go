package main

import (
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
