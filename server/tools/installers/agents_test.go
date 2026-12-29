//go:build remote

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proidentity/remote/update/updatetest"
)

// The build stops if one of the files for the computers is missing, wrong or not ours.
func TestAgents(t *testing.T) {
	keys := updatetest.Keys(t)
	put := func(name, text string) func(string) {
		return func(folder string) { os.WriteFile(filepath.Join(folder, name), []byte(text), 0o644) }
	}
	remove := func(name string) func(string) {
		return func(folder string) { os.Remove(filepath.Join(folder, name)) }
	}
	for name, c := range map[string]struct {
		change func(folder string)
		want   string // "": it goes on
	}{
		"all there":                               {func(string) {}, ""},
		"another program":                         {put("agent-0.9.3-linux-amd64", "agent 0.9.3 for linux-amd65"), "checksum"},
		"one that nobody has signed":              {put("more.exe", ""), "doesn't name it"},
		"nothing signed":                          {remove("release.sig"), "release.sig"},
		"one is missing, and nowhere to be found": {remove("agent-0.9.3-unix-setup"), "can't be loaded"},
	} {
		folder := updatetest.Folder(t, "0.9.3", "0.0.0", nil)
		c.change(folder)
		x := &tool{base: "http://127.0.0.1:1", from: "0.0.1", out: io.Discard}
		_, err := x.agents(folder, keys)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	x, other := &tool{base: "http://127.0.0.1:1", from: "0.0.1", out: io.Discard}, *keys
	other.Release, other.Offline = keys.Offline, keys.Release
	if _, err := x.agents(updatetest.Folder(t, "0.9.3", "0.0.0", nil), &other); err == nil {
		t.Error("keys that nobody knows here are taken")
	}
}
