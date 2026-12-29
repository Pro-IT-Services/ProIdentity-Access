package secretstore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// fakeKeychain does what /usr/bin/security does with the commands used here.
type fakeKeychain struct {
	t        *testing.T
	items    map[string]string
	cmdLines []string // every command line, which other users could read
	broken   bool     // stores nothing and doesn't say so
	locked   bool
}

type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprint("exit status ", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

const (
	errNoItem = exitStatus(44)
	errLocked = exitStatus(36)
)

func (f *fakeKeychain) run(stdin string, args ...string) ([]byte, error) {
	f.cmdLines = append(f.cmdLines, strings.Join(args, " "))
	switch args[0] {
	case "-i":
		for _, line := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
			if len(line) > 4095 {
				line = line[:4095]
			}
			rest, ok := strings.CutPrefix(line, `add-generic-password -U -s "`+KeychainService+`" -a `)
			if !ok {
				f.t.Fatalf("unexpected command: %.80s", line)
			}
			account, secret, _ := strings.Cut(rest, " -w ")
			if !f.broken {
				f.items[account] = strings.Trim(secret, `"`)
			}
		}
		return nil, nil
	case "find-generic-password", "delete-generic-password":
		account := args[2]
		if f.locked {
			return nil, errLocked
		}
		secret, ok := f.items[account]
		if !ok {
			return nil, errNoItem
		}
		if args[0] == "delete-generic-password" {
			delete(f.items, account)
		}
		return []byte(secret + "\n"), nil
	}
	f.t.Fatalf("unexpected command line: %v", args)
	return nil, nil
}

func newFakeKeychain(t *testing.T) (*fakeKeychain, keychain) {
	f := &fakeKeychain{t: t, items: map[string]string{}}
	return f, keychain{run: f.run}
}

func TestKeychainSecretsStayOffTheCommandLine(t *testing.T) {
	f, k := newFakeKeychain(t)
	profile := bytes.Repeat([]byte("remote vpn.example.com 1194\n"), 800) // 22 KB, like a real one
	for name, value := range map[string][]byte{
		"managed-token": []byte("a token"), "empty": {}, "ovpn-cfg-1": profile,
	} {
		if err := k.put(name, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := k.get(name)
		if err != nil || !bytes.Equal(got, value) {
			t.Fatalf("%s: read back %d bytes, want %d (%v)", name, len(got), len(value), err)
		}
	}
	for _, line := range f.cmdLines {
		for _, secret := range [][]byte{[]byte("a token"), profile[:30]} {
			if strings.Contains(line, base64.StdEncoding.EncodeToString(secret)) {
				t.Fatalf("secret on the command line: %.120s", line)
			}
		}
	}
}

// Short secrets look as they always did, so earlier and later versions of the
// app can read each other's.
func TestKeychainItemsStayCompatible(t *testing.T) {
	f, k := newFakeKeychain(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("a token"))
	f.items["managed-token"] = encoded
	if got, err := k.get("managed-token"); err != nil || string(got) != "a token" {
		t.Fatalf("item of an earlier version: %q %v", got, err)
	}
	if err := k.put("managed-token", []byte("a token")); err != nil {
		t.Fatal(err)
	}
	if f.items["managed-token"] != encoded || len(f.items) != 1 {
		t.Fatalf("stored differently now: %v", f.items)
	}
	// An earlier version kept a whole profile in one item.
	profile := strings.Repeat("x", 9000)
	f.items["ovpn-cfg-1"] = base64.StdEncoding.EncodeToString([]byte(profile))
	if got, err := k.get("ovpn-cfg-1"); err != nil || string(got) != profile {
		t.Fatalf("long item of an earlier version: %d bytes, %v", len(got), err)
	}
}

func TestKeychainLeavesNothingBehind(t *testing.T) {
	f, k := newFakeKeychain(t)
	for _, size := range []int{9000, 20000, 10, 9000} {
		if err := k.put("ovpn-cfg-1", make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		want := 1
		if n := base64.StdEncoding.EncodedLen(size); n > keychainPart {
			want += (n + keychainPart - 1) / keychainPart
		}
		if len(f.items) != want {
			t.Fatalf("%d bytes: %d items, want %d", size, len(f.items), want)
		}
	}
	k.delete("ovpn-cfg-1")
	if len(f.items) != 0 {
		t.Fatalf("left after deleting: %d items", len(f.items))
	}
	if _, err := k.get("ovpn-cfg-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted secret: %v", err)
	}
}

// The own key of the app on a computer isn't there, or the keychain is only locked: that isn't the same, or somebody would lose the only key.
func TestLockedKeychain(t *testing.T) {
	f, k := newFakeKeychain(t)
	name := LocalPrefix + "1"
	if _, err := k.get(name); !errors.Is(err, ErrNotFound) {
		t.Error("nothing was stored:", err)
	}
	if err := k.put(name, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	f.locked = true
	if _, err := k.get(name); err == nil || errors.Is(err, ErrNotFound) {
		t.Error("a locked keychain counts as an empty one:", err)
	}
}

func TestKeychainReportsASecretThatWasNotStored(t *testing.T) {
	f, k := newFakeKeychain(t)
	f.broken = true
	if err := k.put("managed-token", []byte("a token")); err == nil {
		t.Fatal("no error")
	}
}
