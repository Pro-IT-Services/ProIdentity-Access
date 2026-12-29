package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"wg-client/internal/testrelease"
)

const testKeysFile = "../../relsig/testdata/keys.json"

// build builds the real service, as build.ps1 and build.sh do.
func build(t *testing.T, tags string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "service")
	out, err := exec.Command("go", "build", "-p", "2", "-trimpath", "-tags="+tags, "-ldflags=-s -w", "-o", path, "wg-client/cmd/daemon").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return path
}

// keysFile writes a release-keys.json with these two pairs as the real ones.
func keysFile(t *testing.T, release, offline testrelease.Key) string {
	t.Helper()
	data, _ := json.Marshal(map[string]any{
		"number":  0,
		"release": map[string]any{"code": release.Code, "id": release.ID, "ed25519": release.Ed25519, "mldsa65": release.MLDSA65},
		"offline": map[string]any{"code": offline.Code, "id": offline.ID, "ed25519": offline.Ed25519, "mldsa65": offline.MLDSA65},
	})
	path := filepath.Join(t.TempDir(), "release-keys.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func refused(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want %q", name, err, want)
	}
}

func TestRealPrograms(t *testing.T) {
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	withTestKeys := build(t, "relsigtest")
	without := build(t, "")

	// For this test the two test keys are the real ones, and two others the test keys.
	real := keysFile(t, keys["release"], keys["offline"])
	others := filepath.Join(t.TempDir(), "keys.json")
	data, _ := json.Marshal(map[string]testrelease.Key{"next-release": keys["next-release"], "next-offline": keys["next-offline"]})
	if err := os.WriteFile(others, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(real, others, "", []string{withTestKeys}); err != nil {
		t.Errorf("a program with the release keys: %v", err)
	}
	refused(t, "a program with a test key", run(real, testKeysFile, "", []string{withTestKeys}), "contains a test key")
	if err := run(real, others, without, []string{withTestKeys}); err != nil {
		t.Errorf("an app without keys: %v", err)
	}
	app := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(app, []byte("x"+base64.StdEncoding.EncodeToString(keys["next-offline"].Ed25519)), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(t, "an app with a test key", run(real, others, app, []string{withTestKeys}), "app contains a test key (test key next-offline, Ed25519)")
	refused(t, "a program without keys", run(real, others, "", []string{without}), "lacks the release key, Ed25519")
	refused(t, "one of two without", run(real, others, "", []string{withTestKeys, without}), "lacks")
	refused(t, "another release key", run(keysFile(t, keys["next-release"], keys["offline"]), keysFileAsTestKeys(t, keys["next-offline"]), "", []string{withTestKeys}), "lacks the release key, Ed25519")
	refused(t, "another offline key", run(keysFile(t, keys["release"], keys["next-offline"]), keysFileAsTestKeys(t, keys["next-release"]), "", []string{withTestKeys}), "lacks the offline key, Ed25519")
	half := keys["offline"]
	half.MLDSA65 = keys["next-offline"].MLDSA65
	refused(t, "one half of another key", run(keysFile(t, keys["release"], half), keysFileAsTestKeys(t, keys["next-release"]), "", []string{withTestKeys}), "lacks the offline key, ML-DSA")
	refused(t, "no program", run(real, others, "", nil), "name the finished service")
	refused(t, "a file that isn't there", run(real, others, "", []string{without + "x"}), "service")
	refused(t, "no test keys to look for", run(real, others+"x", "", []string{withTestKeys}), "test keys can't be read")
}

func keysFileAsTestKeys(t *testing.T, k testrelease.Key) string {
	t.Helper()
	data, _ := json.Marshal(map[string]testrelease.Key{"other": k})
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Before the keys are made nothing can be a release, whatever is in the file.
func TestNoKeysNoRelease(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "release-keys.json")
	if err := os.WriteFile(empty, []byte(`{"number": 0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(t, "no keys made", run(empty, testKeysFile, "", []string{empty}), "no release keys yet")
}

// Bytes and text both count, wherever they stand.
func TestKeysAreFoundInBothForms(t *testing.T) {
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	k := halves("k", keys["release"].Public())
	for name, content := range map[string]string{
		"bytes": "abc" + string(k[1].value) + "xyz",
		"text":  "abc" + base64.StdEncoding.EncodeToString(k[1].value) + "xyz",
	} {
		path := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := check(path, k[1:], nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if check(path, nil, k[1:]) == nil {
			t.Errorf("%s: not found as a test key", name)
		}
	}
}
