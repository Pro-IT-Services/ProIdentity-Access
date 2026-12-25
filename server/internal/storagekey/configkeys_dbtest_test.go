//go:build dbtest

package storagekey

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"
)

// olderVersion gives a person a key for stored profiles the way 0.7.37 does it: it
// makes one and overwrites what is there, unless that has 32 bytes.
func olderVersion(t *testing.T, d *sqlx.DB, user, another string) (key string) {
	t.Helper()
	if v := stored(t, d, oldConfigKey, user); len(v) == 32 {
		return v
	}
	d.MustExec("UPDATE users SET config_key=? WHERE id=?", []byte(another), user)
	return another
}

func storeProfile(t *testing.T, d *sqlx.DB, id, user, key, text, device string) {
	t.Helper()
	content, err := sealProfile(key, []byte(text), device)
	if err != nil {
		t.Fatal(err)
	}
	d.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, ?, ?)", id, user, id, content)
}

// opens reads a stored profile with a key, as an app on this device does.
func opens(t *testing.T, d *sqlx.DB, id, key, device string) string {
	t.Helper()
	var content []byte
	if err := d.Get(&content, "SELECT encrypted_content FROM user_configs WHERE id=?", id); err != nil {
		return "it is gone"
	}
	text, bound, ok := openProfile(key, content, []string{"another-device", device})
	if !ok || bound != device {
		return "it doesn't open"
	}
	return string(text)
}

const secondKey = "second-key-made-by-older-version"

// An older version that runs without "decrypt" neither destroys the key of stored
// profiles, nor is anything lost that the apps store with the key it makes.
func TestAnOlderVersionLosesNoStoredProfile(t *testing.T) {
	d, all := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	first := stored(t, d, oldConfigKey, "user-0")
	storeProfile(t, d, "before", "user-0", first, "stored before", "")
	d.MustExec("UPDATE installations SET user_id='user-0' WHERE id='device-0'")
	d.MustExec("INSERT INTO users (id, username, email, password_hash) VALUES ('new', 'new', 'new', 'hash')")
	d.MustExec("UPDATE users SET updated_at='2026-01-02 03:04:05'")
	mustStart(t, d, path).Close()
	if v := stored(t, d, oldConfigKey, "user-0"); v != "" {
		t.Fatalf("the older version finds something: %q", v)
	}

	// The older version runs.
	for _, user := range []string{"user-0", "new"} {
		if key := olderVersion(t, d, user, secondKey); key != secondKey {
			t.Fatal("the test doesn't do what the older version does")
		}
	}
	storeProfile(t, d, "meanwhile", "user-0", secondKey, "stored meanwhile", "")
	storeProfile(t, d, "android", "user-0", secondKey, "stored by an old Android app", "device-0")
	storeProfile(t, d, "shared phone", "user-0", secondKey, "stored on a shared phone", "device-1")
	d.MustExec("UPDATE installations SET user_id='user-1' WHERE id='device-1'") // who signed in there after that
	storeProfile(t, d, "new person", "new", secondKey, "stored by someone new", "")
	storeProfile(t, d, "foreign", "user-0", strings.Repeat("?", 32), "of an unknown key", "")
	d.MustExec("UPDATE users SET updated_at='2026-01-02 03:04:05'")
	before := everything(t, d)

	// The newer one takes nothing over by itself, and going back again is refused.
	said := captureLog(t)
	mustStart(t, d, path).Close()
	if !strings.Contains(said(), "users.config_key of new, users.config_key of user-0") {
		t.Errorf("the log doesn't name the keys: %s", said())
	}
	if err := Decrypt(ctx, d, path, io.Discard); err == nil || !strings.Contains(err.Error(), "encrypt") {
		t.Errorf("decrypt: %v", err)
	}
	if everything(t, d) != before {
		t.Fatal("something was changed without being told to")
	}

	if err := Encrypt(ctx, d, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	all = append(all, secret{ConfigKey, "new", secondKey})
	allEncrypted(t, d, path, all)
	profiles := func() {
		t.Helper()
		for _, p := range []struct{ id, key, device, text string }{
			{"before", first, "", "stored before"}, {"meanwhile", first, "", "stored meanwhile"},
			{"android", first, "device-0", "stored by an old Android app"}, {"shared phone", first, "device-1", "stored on a shared phone"},
			{"new person", secondKey, "", "stored by someone new"}, {"foreign", strings.Repeat("?", 32), "", "of an unknown key"},
		} {
			if got := opens(t, d, p.id, p.key, p.device); got != p.text {
				t.Errorf("profile %q: %s", p.id, got)
			}
		}
	}
	profiles()
	if !strings.Contains(said(), "3 of 5 profiles") || !strings.Contains(said(), "WARNING: 1 stored profiles of user user-0 open with neither key") {
		t.Errorf("the log doesn't say what happened: %s", said())
	}
	if strings.Contains(said(), secondKey) || strings.Contains(said(), base64.StdEncoding.EncodeToString([]byte(secondKey))) {
		t.Error("a key is in the log")
	}
	var n int
	if err := d.Get(&n, "SELECT COUNT(*) FROM users WHERE updated_at='2026-01-02 03:04:05'"); err != nil || n != perColumn+1 {
		t.Errorf("%d people kept the time of their last change, %v", n, err)
	}

	// Going back the right way, the older version finds the one key for all of them.
	if err := Decrypt(ctx, d, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	if key := olderVersion(t, d, "user-0", "x"); key != first {
		t.Error("the older version doesn't get the first key back")
	}
	profiles()
}

// An older version ran after "decrypt" was interrupted. Going on with it, and also
// starting the newer version, leaves one key that opens everything.
func TestASecondKeyAfterAnInterruptedDecrypt(t *testing.T) {
	for _, next := range []string{"decrypt", "start"} {
		t.Run(next, func(t *testing.T) {
			d, all := oldDatabase(t)
			path := filepath.Join(t.TempDir(), "storage.key")
			first := stored(t, d, oldConfigKey, "user-4")
			storeProfile(t, d, "before", "user-4", first, "stored before", "")
			mustStart(t, d, path).Close()
			repair := failAt(d, ConfigKey, "user-4")
			if err := Decrypt(ctx, d, path, io.Discard); err == nil {
				t.Fatal("the test doesn't interrupt")
			}
			repair()
			olderVersion(t, d, "user-4", secondKey)
			storeProfile(t, d, "meanwhile", "user-4", secondKey, "stored meanwhile", "")

			if next == "start" {
				mustStart(t, d, path)
				allEncrypted(t, d, path, all)
			} else if err := Decrypt(ctx, d, path, io.Discard); err != nil {
				t.Fatal(err)
			} else if stored(t, d, oldConfigKey, "user-4") != first {
				t.Error("the first key isn't back")
			}
			for _, id := range []string{"before", "meanwhile"} {
				if got := opens(t, d, id, first, ""); got != "stored "+id {
					t.Errorf("%s: %s", id, got)
				}
			}
		})
	}
}

// A first key that nobody can open any more, or that never was one, must not take
// the place of a second one that works.
func TestADamagedFirstKeyGivesWay(t *testing.T) {
	for _, damage := range []string{"changed", "too short"} {
		for _, next := range []string{"encrypt", "decrypt"} {
			t.Run(damage+", "+next, func(t *testing.T) {
				d, _ := oldDatabase(t)
				path := filepath.Join(t.TempDir(), "storage.key")
				k := mustStart(t, d, path)
				value := flip(stored(t, d, ConfigKey, "user-0"))
				if damage == "too short" {
					value = seal(t, k, ConfigKey, "user-0", "short")
				}
				k.Close()
				put(t, d, ConfigKey, "user-0", value)
				if next == "decrypt" { // interrupted before, so that readable values are fine
					if err := writeFile(path, keyFile{key: *k, state: stateReadable}); err != nil {
						t.Fatal(err)
					}
				}
				olderVersion(t, d, "user-0", secondKey)
				storeProfile(t, d, "meanwhile", "user-0", secondKey, "stored meanwhile", "")

				if next == "encrypt" {
					if err := Encrypt(ctx, d, path, io.Discard); err != nil {
						t.Fatal(err)
					}
					if got, err := k.Open(ConfigKey, "user-0", stored(t, d, ConfigKey, "user-0")); err != nil || string(got) != secondKey {
						t.Errorf("the second key isn't used: %v", err)
					}
				} else {
					// Only one that doesn't open is reported.
					if err := Decrypt(ctx, d, path, io.Discard); (err != nil) != (damage == "changed") {
						t.Errorf("decrypt: %v", err)
					}
					if got := stored(t, d, oldConfigKey, "user-0"); got != secondKey {
						t.Error("the second key is gone")
					}
				}
				if got := opens(t, d, "meanwhile", secondKey, ""); got != "stored meanwhile" {
					t.Error(got)
				}
			})
		}
	}
}

// With the storage key lost, what an older version stored meanwhile can still be
// opened, so it stays.
func TestLostKeyKeepsWhatAnOlderVersionStored(t *testing.T) {
	d, _ := oldDatabase(t)
	path := filepath.Join(t.TempDir(), "storage.key")
	first := stored(t, d, oldConfigKey, "user-0")
	d.MustExec("INSERT INTO users (id, username, email, password_hash) VALUES ('new', 'new', 'new', 'hash')")
	storeProfile(t, d, "before", "user-0", first, "stored before", "")
	storeProfile(t, d, "other", "user-1", stored(t, d, oldConfigKey, "user-1"), "stored before", "")
	mustStart(t, d, path).Close()
	for _, user := range []string{"user-0", "new"} {
		olderVersion(t, d, user, secondKey)
		storeProfile(t, d, "of "+user, user, secondKey, "stored meanwhile", "")
	}
	storeProfile(t, d, "shared phone", "user-0", secondKey, "stored on a shared phone", "device-1")
	d.MustExec("UPDATE installations SET user_id='user-1' WHERE id='device-1'") // who signed in there after that
	os.Remove(path)
	pair := func() (string, string, error) { return "PRIVATE", "public", nil }
	if err := Lost(ctx, d, path, nil, pair, io.Discard); err != nil {
		t.Fatal(err)
	}
	k := mustStart(t, d, path)
	for _, user := range []string{"user-0", "new"} {
		if key, err := k.Open(ConfigKey, user, stored(t, d, ConfigKey, user)); err != nil || string(key) != secondKey {
			t.Errorf("key of %s: %v", user, err)
		}
		if got := opens(t, d, "of "+user, secondKey, ""); got != "stored meanwhile" {
			t.Errorf("profile of %s: %s", user, got)
		}
	}
	if got := opens(t, d, "shared phone", secondKey, "device-1"); got != "stored on a shared phone" {
		t.Errorf("profile on a shared phone: %s", got)
	}
	for _, id := range []string{"before", "other"} {
		if got := opens(t, d, id, first, ""); got != "it is gone" {
			t.Errorf("a profile that nobody can open any more is left: %s", id)
		}
	}
}
