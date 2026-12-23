package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wg-client/internal/dashboard"
	"wg-client/internal/managed"
)

func TestDashboardOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tool.cmd"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "doc.pdf")
	var opened []string
	openWithOS = func(target string) error { opened = append(opened, target); return nil }
	t.Cleanup(func() { openWithOS = dashboard.OpenWithOS })

	a := &App{
		mSettings: &managed.Settings{ServerURL: "https://vpn.example.test", Token: "t", Username: "alice"},
		dashStore: dashboard.NewStore(t.TempDir()),
		mDashboards: &managed.Dashboards{Dashboards: []managed.Dashboard{{Items: []managed.DashboardItem{
			{ID: "mail", Kind: "link", URL: `mailto:a@b.c?subject=x" /a "f`},
			{ID: "share", Kind: "launch", URL: `\\files.example.test\public`},
			{ID: "doc", Kind: "launch", URL: doc},
			{ID: "tool", Kind: "launch", URL: filepath.Join(dir, "tool")},
		}}}},
	}

	if _, err := a.DashboardOpen("mail", false); err != nil || len(opened) != 1 || opened[0] != `mailto:a@b.c?subject=x%22%20/a%20%22f` {
		t.Fatalf("link opened as %q, %v", opened, err)
	}

	opened = nil
	r, err := a.DashboardOpen("share", false)
	if err != nil || !r.NeedsConfirm || r.Host != "files.example.test" || len(opened) != 0 {
		t.Fatalf("share: %+v, %v, opened %q", r, err, opened)
	}
	if r, err := a.DashboardOpen("doc", false); err != nil || !r.NeedsConfirm || r.Host != "" {
		t.Fatalf("local file: %+v, %v", r, err)
	}
	if r, err := a.DashboardOpen("doc", true); err != nil || !r.Opened || len(opened) != 1 || opened[0] != doc {
		t.Fatalf("confirmed file: %+v, %v, opened %q", r, err, opened)
	}

	opened = nil
	if _, err := a.DashboardOpen("tool", true); !errors.Is(err, dashboard.ErrNotFolder) || len(opened) != 0 {
		t.Fatalf("a path that would run tool.cmd: %v, opened %q", err, opened)
	}
}
