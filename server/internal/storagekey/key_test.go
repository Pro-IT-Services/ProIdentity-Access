package storagekey

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seal(t *testing.T, k *Key, c Column, row, value string) string {
	t.Helper()
	out, err := k.Seal(c, row, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSealedValueOpensOnlyInItsPlaceAndWithItsKey(t *testing.T) {
	k, other := newKey(), newKey()
	stored := seal(t, &k, TOTPSecret, "row-1", "JBSWY3DPEHPK3PXP")
	if got, err := k.Open(TOTPSecret, "row-1", stored); err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("own place: %q %v", got, err)
	}
	if strings.Contains(stored, "JBSWY3DPEHPK3PXP") || stored == seal(t, &k, TOTPSecret, "row-1", "JBSWY3DPEHPK3PXP") {
		t.Error("the value is visible, or two encryptions of it are the same")
	}

	elsewhere := map[string]func() ([]byte, error){
		"another row":     func() ([]byte, error) { return k.Open(TOTPSecret, "row-2", stored) },
		"another key":     func() ([]byte, error) { return other.Open(TOTPSecret, "row-1", stored) },
		"changed":         func() ([]byte, error) { return k.Open(TOTPSecret, "row-1", flip(stored)) },
		"cut off":         func() ([]byte, error) { return k.Open(TOTPSecret, "row-1", stored[:minSealed+4]) },
		"another purpose": func() ([]byte, error) { c := TOTPSecret; c.purpose = "device"; return k.Open(c, "row-1", stored) },
	}
	for _, c := range columns {
		if c != TOTPSecret {
			elsewhere[c.table+"."+c.name] = func() ([]byte, error) { return k.Open(c, "row-1", stored) }
		}
	}
	for name, open := range elsewhere {
		if _, err := open(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v, want ErrDamaged", name, err)
		}
	}
}

// flip changes one bit of the encrypted part.
func flip(stored string) string {
	raw, _ := base64.StdEncoding.DecodeString(stored[len(mark):])
	raw[len(raw)/2] ^= 1
	return mark + base64.StdEncoding.EncodeToString(raw)
}

// Every part of a place counts by itself, also where they run into each other,
// and every purpose has a key of its own.
func TestPlacesAndPurposesAreSeparate(t *testing.T) {
	a := place(Column{purpose: "x", table: "ab", name: "c"}, "d")
	for _, b := range [][]byte{
		place(Column{purpose: "x", table: "a", name: "bc"}, "d"),
		place(Column{purpose: "x", table: "ab", name: ""}, "cd"),
		place(Column{purpose: "xa", table: "b", name: "c"}, "d"),
	} {
		if string(a) == string(b) {
			t.Errorf("two places are the same: %q", b)
		}
	}
	// The same place under two purposes: only the subkey differs.
	k := newKey()
	one, _ := k.aead(TOTPSecret)
	two, _ := k.aead(DeviceKey)
	if _, err := two.Open(nil, nil, one.Seal(nil, nil, []byte("value"), nil), nil); err == nil {
		t.Error("two purposes share a key")
	}
}

func TestReadableValuesAreRefused(t *testing.T) {
	k := newKey()
	raw := make([]byte, keySize) // a key of personal profiles can be any 32 bytes
	copy(raw, mark)
	for _, readable := range []string{"", "JBSWY3DPEHPK3PXP", "pi_live_key", "enc:v2:AAAA", string(raw)} {
		if _, err := k.Open(ConfigKey, "row", readable); !errors.Is(err, ErrReadable) {
			t.Errorf("%q: %v, want ErrReadable", readable, err)
		}
	}
	if !sealed(seal(t, &k, ConfigKey, "row", "")) {
		t.Error("the shortest encrypted value isn't recognised")
	}
}

func TestWithoutAKeyNothingWorks(t *testing.T) {
	var k *Key
	if _, err := k.Seal(TOTPSecret, "row", []byte("x")); err == nil {
		t.Error("sealed without a key")
	}
	if _, err := k.Open(TOTPSecret, "row", "x"); err == nil {
		t.Error("opened without a key")
	}
	k.Close()
}

// Neither the key nor a value may get into a log by accident.
func TestKeyAndValuesAreNeverPrinted(t *testing.T) {
	k := newKey()
	secrets := []string{base64.StdEncoding.EncodeToString(k.secret()), fmt.Sprintf("%x", k.secret()), fmt.Sprintf("%v", k.secret()), "top-secret-value"}
	var said []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		said = append(said, fmt.Sprintf(verb, k), fmt.Sprintf(verb, &k), fmt.Sprintf(verb, keyFile{key: k}))
	}
	asJSON, _ := json.Marshal(struct{ K *Key }{&k})
	said = append(said, string(asJSON))
	_, err := k.Open(TOTPSecret, "row", "top-secret-value")
	said = append(said, err.Error())
	_, err = k.Open(TOTPSecret, "other-row", seal(t, &k, TOTPSecret, "row", "top-secret-value"))
	said = append(said, err.Error())
	_, err = parseFile([]byte(fileFormat + " wrong " + secrets[0]))
	said = append(said, err.Error())
	for _, s := range said {
		for _, secret := range secrets {
			if strings.Contains(s, secret) || strings.Contains(s, strings.Trim(secret, "[]")) {
				t.Errorf("a secret is in %q", s)
			}
		}
	}
}

func TestKeyFileIsStoredWholeAndReadBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "storage.key")
	if f, err := readFile(path); f != nil || err != nil {
		t.Fatalf("no file: %v %v", f, err)
	}
	// What an interrupted start left behind doesn't matter.
	if err := os.WriteFile(path+".new", []byte("half a k"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := keyFile{key: newKey(), state: stateReadable}
	for _, s := range []state{stateReadable, stateEncrypted} {
		want.state = s
		if err := writeFile(path, want); err != nil {
			t.Fatal(err)
		}
		got, err := readFile(path)
		if err != nil || got.state != s || !got.key.equal(want.key) {
			t.Fatalf("%s: read back %v %v", s, got, err)
		}
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	// Windows line endings and a missing last one are no damage.
	text, _ := os.ReadFile(path)
	if f, err := parseFile([]byte(strings.TrimSpace(strings.ReplaceAll(string(text), "\n", "\r\n")))); err != nil || !f.key.equal(want.key) {
		t.Errorf("Windows line endings: %v", err)
	}
}

// A disk that stores something else than it was given must not cost the key.
func TestWhatIsReadBackIsCompared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "storage.key")
	f := keyFile{key: newKey(), state: stateReadable}
	wrong := keyFile{key: newKey(), state: stateReadable}
	defer func() { writeText = (*os.File).Write }()
	writeText = func(out *os.File, text []byte) (int, error) {
		_, err := out.Write(wrong.text())
		return len(text), err
	}
	if err := writeFile(path, f); err == nil {
		t.Error("a wrong key was stored without a word")
	}
	if left, _ := filepath.Glob(path + "*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	// Nor may it replace a good one.
	writeText = (*os.File).Write
	if err := writeFile(path, f); err != nil {
		t.Fatal(err)
	}
	writeText = func(out *os.File, text []byte) (int, error) { return out.Write(text[:len(text)-9]) }
	f.state = stateEncrypted
	if err := writeFile(path, f); err == nil {
		t.Error("a damaged key was stored without a word")
	}
	if got, err := readFile(path); err != nil || got.state != stateReadable || !got.key.equal(f.key) {
		t.Errorf("the good file is gone: %v", err)
	}
}

// A file that can't be used is an error and never "no key yet".
func TestDamagedKeyFileIsNotAMissingOne(t *testing.T) {
	good := string(keyFile{key: newKey(), state: stateEncrypted}.text())
	line := good[strings.Index(good, fileFormat):]
	for name, text := range map[string]string{
		"empty":         "",
		"comments only": fileComment,
		"cut off":       good[:len(good)-6],
		"two keys":      good + line,
		"no state":      strings.Replace(good, " "+string(stateEncrypted), "", 1),
		"unknown state": strings.Replace(good, string(stateEncrypted), "database-unknown", 1),
		"other format":  strings.Replace(good, fileFormat, "proidentity-storage-key-2", 1),
		"zeros":         strings.Repeat("\x00", 200),
	} {
		path := filepath.Join(t.TempDir(), "storage.key")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if f, err := readFile(path); err == nil || f != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := readFile(t.TempDir()); err == nil { // a folder in its place
		t.Error("an unreadable file counts as missing")
	}
}

func TestDecide(t *testing.T) {
	values := []string{"x"}
	for _, c := range []struct {
		name   string
		f      found
		accept bool
		want   step
		err    error
	}{
		{name: "first start", f: found{contents: contents{readable: values}}, want: stepMakeKey},
		{name: "new install", f: found{}, want: stepMakeKey},
		{name: "file missing", f: found{check: fitNo}, err: errMissing},
		{name: "file missing, check deleted", f: found{contents: contents{damaged: values}}, err: errMissing},
		{name: "file missing, some still readable", f: found{contents: contents{damaged: values, readable: values}}, err: errMissing},
		{name: "file missing, command", f: found{check: fitNo}, accept: true, err: errMissing},

		{name: "normal", f: found{file: stateEncrypted, check: fitYes, contents: contents{opened: 5}}, want: stepUse},
		{name: "readable value put in", f: found{file: stateEncrypted, check: fitYes, contents: contents{opened: 5, readable: values}}, want: stepUse},
		{name: "the only value damaged", f: found{file: stateEncrypted, check: fitYes, contents: contents{damaged: values}}, want: stepUse},
		{name: "one value damaged", f: found{file: stateEncrypted, check: fitYes, contents: contents{opened: 5, damaged: values}}, want: stepUse},
		{name: "readable accepted", f: found{file: stateEncrypted, check: fitYes, contents: contents{readable: values}}, accept: true, want: stepEncrypt},

		{name: "wrong key", f: found{file: stateEncrypted, check: fitNo}, err: errWrong},
		{name: "wrong key, not finished", f: found{file: stateReadable, check: fitNo}, err: errWrong},
		{name: "wrong key, command", f: found{file: stateEncrypted, check: fitNo}, accept: true, err: errWrong},
		{name: "wrong key, check deleted", f: found{file: stateReadable, contents: contents{damaged: values, readable: values}}, err: errWrong},

		{name: "interrupted before the check", f: found{file: stateReadable, contents: contents{readable: values}}, want: stepEncrypt},
		{name: "interrupted halfway", f: found{file: stateReadable, check: fitYes, contents: contents{opened: 1, readable: values}}, want: stepEncrypt},
		{name: "interrupted before the file was marked", f: found{file: stateReadable, check: fitYes, contents: contents{opened: 1}}, want: stepEncrypt},

		{name: "backup from before", f: found{file: stateEncrypted, contents: contents{readable: values}}, err: errOldState},
		{name: "backup from before, command", f: found{file: stateEncrypted, contents: contents{readable: values}}, accept: true, want: stepEncrypt},
		{name: "check deleted, readable value put in", f: found{file: stateEncrypted, contents: contents{opened: 5, readable: values}}, want: stepCheck},
		{name: "check changed", f: found{file: stateEncrypted, check: fitNo, contents: contents{opened: 5}}, want: stepCheck},
		{name: "check changed, command", f: found{file: stateReadable, check: fitNo, contents: contents{opened: 5}}, want: stepEncrypt},
		{name: "new empty database", f: found{file: stateEncrypted}, want: stepCheck},
		{name: "check deleted", f: found{file: stateEncrypted, contents: contents{opened: 5}}, want: stepCheck},
	} {
		got, err := decide(c.f, c.accept)
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: %v %v, want %v %v", c.name, got, err, c.want, c.err)
		}
	}
}

// What a person reads has to say what to do.
func TestRefusalsSayWhatToDo(t *testing.T) {
	for err, want := range map[error][]string{
		errMissing:  {"/etc/x/storage.key", "Put your copy", "PROIDENTITY_STORAGE_KEY_FILE", "storage-key lost"},
		errWrong:    {"/etc/x/storage.key", "same server", "storage-key lost"},
		errOldState: {"/etc/x/storage.key", "backup from before", "storage-key encrypt"},
	} {
		got := explain(err, "/etc/x/storage.key")
		if !errors.Is(got, err) {
			t.Errorf("%v is lost", err)
		}
		for _, w := range want {
			if !strings.Contains(got.Error(), w) {
				t.Errorf("%q isn't in: %v", w, got)
			}
		}
	}
	var places []string
	for i := range 25 {
		places = append(places, fmt.Sprint("place-", i))
	}
	if s := some(places); !strings.HasSuffix(s, " and 5 more") || strings.Contains(s, "place-20") {
		t.Errorf("list = %s", s)
	}
}

// Restore asks this before it changes anything.
func TestFits(t *testing.T) {
	ours, other := keyFile{state: stateEncrypted, key: newKey()}, keyFile{state: stateEncrypted, key: newKey()}
	stored, err := ours.key.Seal(checkColumn, checkRow, []byte(checkText))
	if err != nil {
		t.Fatal(err)
	}
	if err := Fits(bytes.NewReader(ours.text()), stored); err != nil {
		t.Errorf("the right key: %v", err)
	}
	for name, err := range map[string]error{
		"another key": Fits(bytes.NewReader(other.text()), stored), "no key": Fits(strings.NewReader("x"), stored), "another value": Fits(bytes.NewReader(ours.text()), "enc:v1:x"),
	} {
		if err == nil {
			t.Errorf("%s fits", name)
		}
	}
}
