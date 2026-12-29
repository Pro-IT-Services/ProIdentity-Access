package relsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testKey struct {
	Ed25519Seed []byte `json:"ed25519_seed"`
	MLDSA65Seed []byte `json:"mldsa65_seed"`
	Ed25519     []byte `json:"ed25519"`
	MLDSA65     []byte `json:"mldsa65"`
	ID          string `json:"id"`
	Code        string `json:"code"`
}

func (k testKey) public() Public { return Public{k.Ed25519, k.MLDSA65} }

func (k testKey) ed25519(text []byte) []byte {
	return ed25519.Sign(ed25519.NewKeyFromSeed(k.Ed25519Seed), text)
}

// sign returns a signature file. With Go before 1.27 its ML-DSA half is empty bytes.
func (k testKey) sign(text []byte) string {
	return "key " + k.public().ID() + "\n" + Line("ed25519", k.ed25519(text)) + Line("mldsa65", signMLDSA65(k.MLDSA65Seed, text))
}

// signList returns the lines of a list of keys that names next.
func (k testKey) signList(text []byte, next testKey) string {
	return Line("keys-text", text) + Line("keys-ed25519", k.ed25519(text)) + Line("keys-mldsa65", signMLDSA65(k.MLDSA65Seed, text)) +
		Line("pub-ed25519", next.Ed25519) + Line("pub-mldsa65", next.MLDSA65)
}

func file(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testKeys(t *testing.T) (release, offline, nextRelease, nextOffline testKey) {
	t.Helper()
	var m map[string]testKey
	if err := json.Unmarshal(file(t, "keys.json"), &m); err != nil {
		t.Fatal(err)
	}
	return m["release"], m["offline"], m["next-release"], m["next-offline"]
}

// program returns what a program with the first two test keys knows.
func program(t *testing.T) *Keys {
	release, offline, _, _ := testKeys(t)
	return &Keys{Release: release.public(), Offline: offline.public()}
}

func appRelease() *Release {
	return &Release{
		Label: AppRelease, System: "windows-amd64", Version: "0.7.40",
		Date: time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC), MinOS: "10.0.10240",
		File: "ProIdentity-Access-0.7.40.msi", Size: 11456512, SHA256: strings.Repeat("0123456789abcdef", 4),
		Notes: "Schnellere Verbindung, rýchlejšie pripojenie",
	}
}

func serverRelease() *Release {
	return &Release{
		Label: ServerRelease, System: "linux-amd64", Version: "0.7.40",
		Date: time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC),
		File: "ProIdentity-Access-Server-0.7.40-linux-amd64.tar.gz", Size: 55574528, SHA256: strings.Repeat("fedcba9876543210", 4),
	}
}

var listDate = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)

func refused(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", name)
	} else if !strings.Contains(err.Error(), want) {
		t.Errorf("%s: refused with %q, want %q", name, err, want)
	}
}

func TestTextIsExactlyAsDescribed(t *testing.T) {
	want := "proidentity-app-release-v1\n" +
		"system:13:windows-amd64\n" +
		"version:6:0.7.40\n" +
		"date:20:2027-01-15T10:00:00Z\n" +
		"min-os:10:10.0.10240\n" +
		"file:29:ProIdentity-Access-0.7.40.msi\n" +
		"size:8:11456512\n" +
		"sha256:64:" + strings.Repeat("0123456789abcdef", 4) + "\n" +
		"mandatory:5:false\n" +
		"notes:0:\n"
	r := appRelease()
	r.Notes = ""
	text, err := r.Text()
	if err != nil || string(text) != want {
		t.Fatalf("app: %v\n%s", err, text)
	}
	back, err := ParseRelease(AppRelease, text)
	if err != nil || *back != *r {
		t.Fatalf("read back: %v %+v", err, back)
	}

	// The length counts bytes, not letters.
	text, _ = appRelease().Text()
	if !strings.HasSuffix(string(text), "\nnotes:46:Schnellere Verbindung, rýchlejšie pripojenie\n") {
		t.Fatalf("notes: %s", text)
	}

	text, err = serverRelease().Text()
	if err != nil || !strings.HasPrefix(string(text), "proidentity-server-release-v1\nsystem:11:linux-amd64\nversion:6:0.7.40\ndate:20:2027-01-15T10:00:00Z\nfile:51:") {
		t.Fatalf("server: %v\n%s", err, text)
	}
	if n := strings.Count(string(text), "\n"); n != 7 {
		t.Fatalf("server text has %d lines, want the label and 6 fields", n)
	}
}

func TestSignedReleaseIsAccepted(t *testing.T) {
	for _, c := range []struct{ label, system, text, sigs string }{
		{AppRelease, "windows-amd64", "app.txt", "app.sig"},
		{ServerRelease, "linux-amd64", "server.txt", "server.sig"},
	} {
		r, err := program(t).Check(c.label, c.system, file(t, c.text), string(file(t, c.sigs)))
		if err != nil {
			t.Fatalf("%s: %v", c.text, err)
		}
		if r.Version != "0.7.40" || r.Label != c.label || r.Size == 0 {
			t.Fatalf("%s: %+v", c.text, r)
		}
	}
}

// Every byte of the text is covered by the signature.
func TestChangedTextIsRefused(t *testing.T) {
	k, text, sigs := program(t), file(t, "app.txt"), string(file(t, "app.sig"))
	for i := range text {
		changed := bytes.Clone(text)
		changed[i] ^= 1
		if _, err := k.Check(AppRelease, "windows-amd64", changed, sigs); err == nil {
			t.Fatalf("byte %d changed: accepted", i)
		}
	}
}

// These texts are signed with the right key: only their form is wrong.
func TestTextInAnotherFormIsRefused(t *testing.T) {
	release, _, _, _ := testKeys(t)
	k := program(t)
	good, err := appRelease().Text()
	if err != nil {
		t.Fatal(err)
	}
	check := func(name, text, want string) {
		t.Helper()
		_, err := k.Check(AppRelease, "windows-amd64", []byte(text), release.sign([]byte(text)))
		refused(t, name, err, want)
	}
	if _, err := k.Check(AppRelease, "windows-amd64", good, release.sign(good)); err != nil {
		t.Fatalf("the unchanged text: %v", err)
	}

	lines := strings.SplitAfter(strings.TrimSuffix(string(good), "\n"), "\n")
	lines[len(lines)-1] += "\n"
	join := func(l ...[]string) string {
		var s string
		for _, part := range l {
			s += strings.Join(part, "")
		}
		return s
	}
	for i := 1; i < len(lines); i++ {
		name := strings.SplitN(lines[i], ":", 2)[0]
		check(name+" missing", join(lines[:i], lines[i+1:]), "number of lines")
		check(name+" twice", join(lines[:i+1], lines[i:]), "number of lines")
		if i > 1 {
			swapped := append([]string{}, lines...)
			swapped[i-1], swapped[i] = swapped[i], swapped[i-1]
			check(name+" in another place", join(swapped), "no correct field")
			// The right number of lines, but one of them twice.
			swapped = append([]string{}, lines...)
			swapped[i] = swapped[i-1]
			check(name+" replaced", join(swapped), "no correct field")
		}
	}

	replace := func(old, new string) string {
		t.Helper()
		if strings.Count(string(good), old) != 1 {
			t.Fatalf("%q isn't there exactly once", old)
		}
		return strings.Replace(string(good), old, new, 1)
	}
	set := func(name, value string) string {
		t.Helper()
		for i, l := range lines {
			if strings.HasPrefix(l, name+":") {
				return join(lines[:i], []string{line(name, value) + "\n"}, lines[i+1:])
			}
		}
		t.Fatalf("no field %q", name)
		return ""
	}

	check("length too high", replace("version:6:", "version:7:"), "no correct field")
	check("length too low", replace("version:6:", "version:5:"), "no correct field")
	check("length with a zero in front", replace("version:6:", "version:06:"), "no correct field")
	check("length in letters", replace("rýchlejšie", "rychlejsie"), "no correct field")
	check("other name", replace("min-os:", "min_os:"), "no correct field")
	check("CRLF", strings.ReplaceAll(string(good), "\n", "\r\n"), "isn't a proidentity-app-release-v1")
	check("one CR", replace("0.7.40\n", "0.7.40\r\n"), "no correct field")
	check("CR counted in the length", set("version", "0.7.40\r"), "control character")
	check("extra line", string(good)+"more:1:x\n", "number of lines")
	check("empty line at the end", string(good)+"\n", "number of lines")
	check("something after the last line", string(good)+" ", "number of lines")
	check("no newline at the end", strings.TrimSuffix(string(good), "\n"), "number of lines")
	check("empty", "", "isn't a proidentity-app-release-v1")
	check("label of the server", replace("-app-", "-server-"), "isn't a proidentity-app-release-v1")
	check("label with something in front", " "+string(good), "isn't a proidentity-app-release-v1")
	for _, c := range []string{"a\tb", "a\x00b", "a\x7fb", "a\u0085b"} {
		check("control character", set("notes", c), "control character")
	}
	check("not UTF-8", set("notes", "a\xffb"), "isn't UTF-8")

	check("no system", set("system", ""), "names no system")
	for _, v := range []string{"", "0.7", "0.7.40.1", "0.07.40", "v0.7.40", "0.7.40-rc1", "0.7.1234567890", "0.7.40 "} {
		check("version "+v, set("version", v), "malformed version")
	}
	for _, d := range []string{"", "2027-01-15", "2027-01-15T10:00:00+01:00", "2027-01-15T9:00:00Z", "2027-01-15T10:00:00.5Z", "2027-02-30T10:00:00Z"} {
		check("date "+d, set("date", d), "malformed date")
	}
	for _, v := range []string{"", "10", "10.0.1.2", "10.00", "macOS 13"} {
		check("min-os "+v, set("min-os", v), "malformed lowest system")
	}
	for _, f := range []string{"", "../a.msi", `..\a.msi`, "a/b.msi", ".msi", "a..msi", "C:a.msi", "a b.msi"} {
		check("file "+f, set("file", f), "unsafe file name")
	}
	for _, s := range []string{"", "0", "-1", "+1", "01", "1.5", "1000000000000"} {
		check("size "+s, set("size", s), "malformed size")
	}
	for _, s := range []string{"", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		check("sha256 "+s, set("sha256", s), "malformed checksum")
	}
	for _, m := range []string{"", "yes", "True", "1"} {
		check("mandatory "+m, set("mandatory", m), "for mandatory")
	}

	fill := MaxText - len(set("notes", "")) - len("1000") + len("0")
	longest := set("notes", strings.Repeat("n", fill))
	if len(longest) != MaxText {
		t.Fatalf("the longest text has %d bytes", len(longest))
	}
	if _, err := k.Check(AppRelease, "windows-amd64", []byte(longest), release.sign([]byte(longest))); err != nil {
		t.Errorf("a text of %d bytes: %v", len(longest), err)
	}
	check("one byte too long", set("notes", strings.Repeat("n", fill+1)), "longer than 2000 bytes")
}

func TestTextWriterRefusesWhatCheckersRefuse(t *testing.T) {
	r := appRelease()
	r.Notes = strings.Repeat("n", MaxText)
	_, err := r.Text()
	refused(t, "too long", err, "longer than 2000 bytes")
	r = appRelease()
	r.Notes = "two\nlines"
	_, err = r.Text()
	refused(t, "two lines", err, "number of lines")
	r = appRelease()
	r.Label = "proidentity-agent-release-v1"
	_, err = r.Text()
	refused(t, "unknown label", err, "not the label of a release")
}

func TestAnotherProductOrSystemIsRefused(t *testing.T) {
	k := program(t)
	_, err := k.Check(ServerRelease, "windows-amd64", file(t, "app.txt"), string(file(t, "app.sig")))
	refused(t, "app as server", err, "isn't a proidentity-server-release-v1")
	_, err = k.Check(AppRelease, "linux-amd64", file(t, "server.txt"), string(file(t, "server.sig")))
	refused(t, "server as app", err, "isn't a proidentity-app-release-v1")
	_, err = k.Check(AppRelease, "darwin-arm64", file(t, "app.txt"), string(file(t, "app.sig")))
	refused(t, "Windows on a Mac", err, "another system")
}

func TestSignatures(t *testing.T) {
	release, offline, next, _ := testKeys(t)
	text, sigs := file(t, "server.txt"), string(file(t, "server.sig"))
	check := func(name, sigs, want string) {
		t.Helper()
		_, err := program(t).Check(ServerRelease, "linux-amd64", text, sigs)
		refused(t, name, err, want)
	}
	good := release.sign(text)
	key := "key " + release.ID + "\n"
	ed := Line("ed25519", release.ed25519(text))

	check("other key under our ID", key+strings.SplitN(next.sign(text), "\n", 2)[1], "Ed25519 signature")
	check("no Ed25519", key, "Ed25519 signature")
	check("signature of another text", release.sign(file(t, "app.txt")), "Ed25519 signature")
	check("no key ID", strings.TrimPrefix(good, key), "don't say which key")
	check("short key ID", strings.Replace(good, release.ID, release.ID[:16], 1), "don't say which key")
	check("empty", "", "complete line")
	check("last line cut off", strings.TrimSuffix(sigs, "\n"), "complete line")
	check("key twice", good+key, "twice")
	check("Ed25519 twice", good+ed, "twice")
	check("unknown name twice", good+"new 1\nnew 1\n", "twice")
	check("CRLF", strings.ReplaceAll(good, "\n", "\r\n"), "isn't base64")
	check("not base64", key+"ed25519 !\n", "isn't base64")
	check("empty line", good+"\n", "malformed line")
	check("no value", good+"new\n", "malformed line")

	if _, err := program(t).Check(ServerRelease, "linux-amd64", text, "later something new\n"+sigs); err != nil {
		t.Errorf("an unknown entry isn't skipped: %v", err)
	}

	// The offline key signs lists of keys and nothing else.
	_, err := program(t).Check(ServerRelease, "linux-amd64", text, offline.sign(text))
	if !errors.Is(err, ErrUnknownKey) {
		t.Errorf("release signed by the offline key: %v", err)
	}
	_, err = program(t).Check(ServerRelease, "linux-amd64", text, next.sign(text))
	if !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
}

// Also a program that can't check the ML-DSA half sees whether it is there.
func TestMLDSAHalfHasItsLength(t *testing.T) {
	release, offline, next, _ := testKeys(t)
	text := file(t, "server.txt")
	good := signMLDSA65(release.MLDSA65Seed, text)
	without := "key " + release.ID + "\n" + Line("ed25519", release.ed25519(text))
	if _, err := program(t).Check(ServerRelease, "linux-amd64", text, without+Line("mldsa65", good)); err != nil {
		t.Fatal(err)
	}
	listText := ListText(1, listDate, next.public())
	list := func(half string) string {
		return Line("keys-text", listText) + Line("keys-ed25519", offline.ed25519(listText)) + half + Line("pub-ed25519", next.Ed25519) + Line("pub-mldsa65", next.MLDSA65)
	}
	if took, err := program(t).Take(list(Line("keys-mldsa65", signMLDSA65(offline.MLDSA65Seed, listText)))); !took {
		t.Fatal(err)
	}
	for name, sig := range map[string][]byte{"empty": {}, "one byte short": good[1:], "one byte long": append([]byte{0}, good...)} {
		_, err := program(t).Check(ServerRelease, "linux-amd64", text, without+Line("mldsa65", sig))
		refused(t, name, err, "ML-DSA signature is missing or wrong")
		_, err = program(t).Take(list(Line("keys-mldsa65", sig)))
		refused(t, "list, "+name, err, "isn't signed by the offline key")
	}
	_, err := program(t).Check(ServerRelease, "linux-amd64", text, without)
	refused(t, "missing", err, "ML-DSA signature is missing or wrong")
	_, err = program(t).Take(list(""))
	refused(t, "list, missing", err, "isn't signed by the offline key")
}

// damagedList returns the list in server-damaged.sig, whose ML-DSA signature has one
// wrong bit. A program built with Go before 1.27 can't see that, and keeps it.
func damagedList(t *testing.T) string {
	t.Helper()
	_, list, _ := strings.Cut(string(file(t, "server-damaged.sig")), "keys-text ")
	return "keys-text " + list
}

func TestKeptListWithADamagedMLDSAHalf(t *testing.T) {
	release, offline, next, _ := testKeys(t)
	text := file(t, "server.txt")
	check := func(k *Keys, sigs string) error {
		_, err := k.Check(ServerRelease, "linux-amd64", text, sigs)
		return err
	}
	_, complete, _ := strings.Cut(string(file(t, "server-next.sig")), "keys-text ")
	complete = "keys-text " + complete
	oldKey, newKey := release.sign(text), next.sign(text)

	// From a server: either refused, or taken over by a program that can't check it.
	k := program(t)
	took, err := k.Take(damagedList(t))
	if checksMLDSA {
		refused(t, "damaged list from a server", err, "isn't signed by the offline key")
	} else if !took || k.Kept() != damagedList(t) || k.Damaged() {
		t.Errorf("list that can't be checked: %v %v", took, err)
	}

	// The next program reads what this one kept, and may be able to check it. One that
	// can't only finds out that the half is missing.
	kept := damagedList(t)
	if !checksMLDSA {
		before, after, _ := strings.Cut(kept, "keys-mldsa65 ")
		_, after, _ = strings.Cut(after, "\n")
		kept = before + Line("keys-mldsa65", nil) + after
	}
	restored := func() *Keys {
		t.Helper()
		k := program(t)
		if err := k.Restore(kept); err != nil || !k.Damaged() || k.Kept() != kept {
			t.Fatalf("kept list: %v, damaged %v", err, k.Damaged())
		}
		return k
	}
	k = restored()
	if key, n := k.Current(); key.ID() != next.ID || n != 1 {
		t.Errorf("the kept list doesn't count: number %d", n)
	}
	if err := check(k, oldKey); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("the withdrawn key counts again: %v", err)
	}
	if err := check(k, newKey); !errors.Is(err, ErrDamagedList) {
		t.Errorf("the new key counts without a complete list: %v", err)
	}
	if took, _ := k.Take(kept); took {
		t.Error("the damaged list was taken over once more")
	}
	other := offline.signList(ListText(1, listDate.AddDate(0, 0, 1), next.public()), next)
	if took, _ := k.Take(other); took {
		t.Error("another text with the same number was taken over")
	}
	if err := check(k, newKey+complete); err != nil {
		t.Errorf("new key with a complete list: %v", err)
	}
	if k.Damaged() || k.Kept() != complete {
		t.Error("the complete list wasn't kept")
	}
	if err := check(k, newKey); err != nil {
		t.Errorf("new key afterwards: %v", err)
	}
	if err := check(k, oldKey); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("old key afterwards: %v", err)
	}
	if took, _ := k.Take(complete); took {
		t.Error("a complete list was taken over twice")
	}
	k = restored()
	if took, err := k.Take(offline.signList(ListText(2, listDate, next.public()), next)); !took || k.Damaged() {
		t.Errorf("the next list: %v %v", took, err)
	}

	// The key of a program that is newer than the list isn't touched.
	k = program(t)
	k.Number = 1
	if err := k.Restore(kept); err != nil || k.Damaged() || check(k, oldKey) != nil {
		t.Errorf("older than the program: %v, damaged %v", err, k.Damaged())
	}

	// Damaged is only what the offline key signed with its Ed25519 half.
	k = program(t)
	refused(t, "kept list signed by another key", k.Restore(release.signList(ListText(1, listDate, next.public()), next)), "isn't signed by the offline key")
	if k.Damaged() || k.Kept() != "" || check(k, oldKey) != nil {
		t.Error("a list by another key withdraws ours")
	}
	k = program(t)
	if err := k.Restore(complete); err != nil || k.Damaged() || check(k, newKey) != nil {
		t.Errorf("a complete kept list: %v, damaged %v", err, k.Damaged())
	}
}

func TestProgramWithoutKeysAcceptsNothing(t *testing.T) {
	text, sigs := file(t, "server.txt"), string(file(t, "server.sig"))
	full := program(t)
	for name, k := range map[string]*Keys{
		"no keys":           {},
		"no offline key":    {Release: full.Release},
		"half release key":  {Release: Public{Ed25519: full.Release.Ed25519}, Offline: full.Offline},
		"half offline key":  {Release: full.Release, Offline: Public{Ed25519: full.Offline.Ed25519}},
		"release key short": {Release: Public{full.Release.Ed25519[:31], full.Release.MLDSA65}, Offline: full.Offline},
	} {
		if _, err := k.Check(ServerRelease, "linux-amd64", text, sigs); !errors.Is(err, ErrNoKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without keys there is no ID either that a signature could name.
	if id := (Public{}).ID(); id != "" {
		t.Errorf("no key has the ID %q", id)
	}
}

func TestBuiltinKeysAreAllThereOrNone(t *testing.T) {
	k := Builtin()
	if releaseEd25519+releaseMLDSA65+offlineEd25519+offlineMLDSA65 != "" && (!k.Release.complete() || !k.Offline.complete()) {
		t.Fatal("keys.go has something that isn't a key")
	}
}

func TestListOfKeys(t *testing.T) {
	release, offline, next, nextOffline := testKeys(t)
	text := file(t, "server.txt")
	check := func(k *Keys, sigs string) error {
		_, err := k.Check(ServerRelease, "linux-amd64", text, sigs)
		return err
	}
	list := func(number int64, key testKey) string {
		return offline.signList(ListText(number, listDate, key.public()), key)
	}

	want := "proidentity-release-keys-v1\nnumber:1:1\ndate:20:2027-03-01T09:00:00Z\nkey:64:" + next.ID + "\n"
	if got := string(ListText(1, listDate, next.public())); got != want {
		t.Fatalf("list:\n%s", got)
	}

	k := program(t)
	if err := check(k, string(file(t, "server-next.sig"))); err != nil {
		t.Fatalf("new key with its list: %v", err)
	}
	if key, n := k.Current(); key.ID() != next.ID || n != 1 {
		t.Fatalf("the list wasn't taken over: number %d", n)
	}
	if err := check(k, release.sign(text)); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("old key afterwards: %v", err)
	}
	if err := check(k, next.sign(text)); err != nil {
		t.Errorf("new key without its list, which is known now: %v", err)
	}

	// The list withdraws the very key that signed this package.
	if err := check(program(t), string(file(t, "server-withdrawn.sig"))); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("package with a list against its own key: %v", err)
	}
	if err := check(program(t), string(file(t, "server-unknown.sig"))); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("list by an unknown offline key: %v", err)
	}

	// What was kept is checked again when it is read.
	kept := k.Kept()
	again := program(t)
	if took, err := again.Take(kept); !took || err != nil {
		t.Fatalf("kept list: %v %v", took, err)
	}
	if err := check(again, next.sign(text)); err != nil {
		t.Errorf("after a restart: %v", err)
	}
	if took, _ := program(t).Take(strings.Replace(kept, "keys-ed25519 ", "keys-ed25519 AAAA", 1)); took {
		t.Error("a changed list was taken over")
	}
	if program(t).Kept() != "" {
		t.Error("a program without a list keeps one")
	}

	// Only a higher number counts.
	k = program(t)
	if took, err := k.Take(list(2, next)); !took || err != nil {
		t.Fatalf("list 2: %v %v", took, err)
	}
	for _, n := range []int64{1, 2} {
		if took, _ := k.Take(list(n, release)); took {
			t.Errorf("list %d taken over after 2", n)
		}
	}
	if err := check(k, release.sign(text)+list(1, release)); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("key named only by an older list: %v", err)
	}
	if err := check(k, nextOffline.sign(text)+list(1, nextOffline)); !errors.Is(err, ErrWithdrawnKey) {
		t.Errorf("key that was never built in, named by an older list: %v", err)
	}
	// The built-in key has a number too.
	k = program(t)
	k.Number = 3
	if took, _ := k.Take(list(3, next)); took {
		t.Error("list with the number of the built-in key taken over")
	}
	if took, _ := k.Take(list(4, next)); !took {
		t.Error("list 4 not taken over after a built-in 3")
	}

	refusedList := func(name, sigs, want string) {
		t.Helper()
		k := program(t)
		took, err := k.Take(sigs)
		if took || k.Kept() != "" {
			t.Errorf("%s: taken over", name)
		}
		refused(t, name, err, want)
		// The list is ignored, the package with the key that counts is still good.
		if err := check(k, release.sign(text)+sigs); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	listText := ListText(1, listDate, next.public())
	refusedList("signed by the release key", release.signList(listText, next), "isn't signed by the offline key")
	refusedList("signed by another offline key", nextOffline.signList(listText, next), "isn't signed by the offline key")
	refusedList("another key than the list names", offline.signList(listText, nextOffline), "isn't the one the list of keys names")
	refusedList("no key", strings.Split(offline.signList(listText, next), "pub-ed25519")[0], "isn't the one the list of keys names")
	bad := func(old, new string) string {
		return offline.signList([]byte(strings.Replace(string(listText), old, new, 1)), next)
	}
	refusedList("number 0", bad("number:1:1", "number:1:0"), "malformed number")
	refusedList("negative number", bad("number:1:1", "number:2:-1"), "malformed number")
	refusedList("date", bad("T09", "T99"), "malformed date")
	refusedList("label of a release", bad("-keys-", "-app-"), "isn't a proidentity-release-keys-v1")
	refusedList("CRLF", bad("\n", "\r\n"), "isn't a proidentity-release-keys-v1")
	refusedList("extra line", offline.signList(append(bytes.Clone(listText), "x:1:x\n"...), next), "number of lines")
	// A list with an empty ID must not fit "no key".
	refusedList("empty ID", offline.signList(ListText(1, listDate, Public{}), testKey{}), "isn't the one the list of keys names")
}

func TestKeyIDAndShortCode(t *testing.T) {
	release, offline, next, nextOffline := testKeys(t)
	seen := map[string]bool{}
	for _, k := range []testKey{release, offline, next, nextOffline} {
		if k.public().ID() != k.ID || ShortCode(k.ID) != k.Code || seen[k.ID] {
			t.Errorf("ID %s, code %s", k.public().ID(), ShortCode(k.public().ID()))
		}
		seen[k.ID] = true
	}
	// Both halves are in the ID.
	if (Public{release.Ed25519, next.MLDSA65}).ID() == release.ID || (Public{next.Ed25519, release.MLDSA65}).ID() == release.ID {
		t.Error("the ID doesn't depend on both halves")
	}
	if got := ShortCode("00443214c74254b635cf" + strings.Repeat("ff", 22)); got != "0123-4567-89AB-CDEF" {
		t.Errorf("short code %s", got)
	}
	if ShortCode("") != "" || ShortCode("0044") != "" {
		t.Error("a short code for something that isn't an ID")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.7.41", "0.7.40", true}, {"0.7.40", "0.7.40", false}, {"0.7.40", "0.7.41", false},
		{"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true},
		{"13.0", "12.0", true}, {"13.0", "13.0.1", false}, {"13.0.1", "13.0", true}, {"13.0", "13.0.0", false},
	} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s, %s) is not %v", c.a, c.b, c.want)
		}
	}
}

func TestFeedEntry(t *testing.T) {
	b, _ := json.Marshal(Entry{Text: []byte("text"), Sigs: "key x\n", URL: "/a"})
	if string(b) != `{"text":"dGV4dA==","sigs":"key x\n","url":"/a"}` {
		t.Fatalf("%s", b)
	}
}
