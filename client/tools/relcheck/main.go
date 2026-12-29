// relcheck looks into finished programs. A release stops unless each of them has the
// release keys built in and none has a test key. It searches the files, because the
// source doesn't show what was built. Start it in the client's folder:
//
//	go run ./tools/relcheck [-keys release-keys.json] [-app FILE] SERVICE...
//
// The keys are those in relsig/keys.go, or with -keys those of the release repository.
// The app itself (-app) checks no releases, so it only must not have a test key.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"wg-client/relsig"
)

// key is one half of a pair.
type key struct {
	name  string
	value []byte
}

// pair is a pair as release-keys.json and relsig/testdata/keys.json have it.
type pair struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

func main() {
	keysFile := flag.String("keys", "", "release-keys.json of the release repository")
	app := flag.String("app", "", "a program that needs no keys")
	testKeys := flag.String("test-keys", "relsig/testdata/keys.json", "the public test keys")
	flag.Parse()
	if err := run(*keysFile, *testKeys, *app, flag.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "  ERROR: %v\n", err)
		os.Exit(1)
	}
}

func run(keysFile, testKeysFile, app string, services []string) error {
	if len(services) == 0 {
		return errors.New("name the finished service")
	}
	builtin := relsig.Builtin()
	release, offline := builtin.Release, builtin.Offline
	if keysFile != "" {
		var err error
		if release, offline, err = readKeys(keysFile); err != nil {
			return err
		}
	}
	if release.ID() == "" || offline.ID() == "" {
		return errors.New("there are no release keys yet, so this can't be a release. For a test build use the test keys (-TestKeys, --test-keys)")
	}
	forbidden, err := readTestKeys(testKeysFile)
	if err != nil {
		return err
	}
	wanted := append(halves("release key", release), halves("offline key", offline)...)
	for _, path := range services {
		if err := check(path, wanted, forbidden); err != nil {
			return err
		}
		fmt.Printf("  %s: release key %s, offline key %s\n", path, relsig.ShortCode(release.ID()), relsig.ShortCode(offline.ID()))
	}
	if app != "" {
		return check(app, nil, forbidden)
	}
	return nil
}

func halves(name string, p relsig.Public) []key {
	return []key{{name + ", Ed25519", p.Ed25519}, {name + ", ML-DSA", p.MLDSA65}}
}

func readKeys(path string) (release, offline relsig.Public, err error) {
	var file struct{ Release, Offline pair }
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &file)
	}
	if err != nil {
		err = fmt.Errorf("the release keys can't be read: %w", err)
	}
	return relsig.Public(file.Release), relsig.Public(file.Offline), err
}

func readTestKeys(path string) (all []key, err error) {
	var pairs map[string]pair
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &pairs)
	}
	for name, p := range pairs {
		all = append(all, halves("test key "+name, relsig.Public(p))...)
	}
	if err != nil || len(all) == 0 {
		return nil, fmt.Errorf("the test keys can't be read from %s, start this in the client's folder: %v", path, err)
	}
	return all, nil
}

// check searches a finished program for keys, as text and as bytes.
func check(path string, wanted, forbidden []key) error {
	program, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	has := func(k key) bool {
		return len(k.value) > 0 &&
			(bytes.Contains(program, k.value) || bytes.Contains(program, []byte(base64.StdEncoding.EncodeToString(k.value))))
	}
	for _, k := range forbidden {
		if has(k) {
			return fmt.Errorf("%s contains a test key (%s). Not a release", path, k.name)
		}
	}
	for _, k := range wanted {
		if !has(k) {
			return fmt.Errorf("%s lacks the %s. Not a release", path, k.name)
		}
	}
	return nil
}
