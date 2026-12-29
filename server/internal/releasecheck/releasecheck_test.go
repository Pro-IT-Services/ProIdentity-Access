package releasecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proidentity"
	"proidentity/internal/testrelease"
	"proidentity/relsig"
)

const packageName = "ProIdentity-Access-Server-0.7.41-linux-amd64.tar.gz"

// server is an installed server that knows the test keys, and one package for it.
type server struct {
	t        *testing.T
	keys     map[string]testrelease.Key
	keysFile string
	release  relsig.Release
	content  string // of the package
	problems string // what the last check said
}

func newServer(t *testing.T) *server {
	t.Helper()
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, keys: keys, keysFile: filepath.Join(t.TempDir(), "release-keys.txt"), content: "the package"}
	sum := sha256.Sum256([]byte(s.content))
	s.release = relsig.Release{Label: relsig.ServerRelease, System: "linux-amd64", Version: "0.7.41", File: packageName,
		Date: time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC), Size: int64(len(s.content)), SHA256: hex.EncodeToString(sum[:])}
	return s
}

func (s *server) text() []byte {
	s.t.Helper()
	text, err := s.release.Text()
	if err != nil {
		s.t.Fatal(err)
	}
	return text
}

// run is one start of the program.
func (s *server) run(args ...string) (code int, out string) {
	builtin := &relsig.Keys{Release: s.keys["release"].Public(), Offline: s.keys["offline"].Public()}
	var o, p bytes.Buffer
	code = Command(args, builtin, s.keysFile, &o, &p)
	s.problems = p.String()
	return code, o.String()
}

// check checks the package. newKey may be "".
func (s *server) check(newKey string, text []byte, sigs string) int {
	s.t.Helper()
	folder := s.t.TempDir()
	path := func(name, content string) string {
		p := filepath.Join(folder, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			s.t.Fatal(err)
		}
		return p
	}
	args := []string{path(packageName, s.content), "0.7.41", "linux-amd64", path("text", string(text)), path("sigs", sigs)}
	if newKey != "" {
		args = append([]string{"--new-key", newKey}, args...)
	}
	code, _ := s.run(args...)
	return code
}

func (s *server) want(what string, got, want int, says string) {
	s.t.Helper()
	if got != want || !strings.Contains(s.problems, says) {
		s.t.Errorf("%s: exit code %d, want %d with %q. It said: %s", what, got, want, says, s.problems)
	}
}

func TestCheckRefusesEverythingButTheSignedPackage(t *testing.T) {
	s := newServer(t)
	key := s.keys["release"]
	good := s.release
	s.want("the signed package", s.check("", s.text(), key.Sign(s.text())), 0, "")

	for _, c := range []struct {
		what, says string
		change     func()
	}{
		{"an older package under a new number", "the package is version 0.7.40, not 0.7.41", func() { s.release.Version = "0.7.40" }},
		{"another system", "for another system", func() { s.release.System = "linux-arm64" }},
		{"another file name", "the signature is for the file other.tar.gz", func() { s.release.File = "other.tar.gz" }},
		{"another size", "size or checksum", func() { s.release.Size++ }},
		{"another checksum", "size or checksum", func() { s.release.SHA256 = strings.Repeat("0", 64) }},
		{"another product", "isn't a proidentity-server-release-v1", func() { s.release.Label, s.release.MinOS = relsig.AppRelease, "13.0" }},
	} {
		s.release = good
		c.change()
		s.want(c.what, s.check("", s.text(), key.Sign(s.text())), 1, c.says)
	}
	s.release = good

	s.want("a signature of another text", s.check("", s.text(), key.Sign([]byte("x"))), 1, "signature is missing or wrong")
	s.want("no signature", s.check("", s.text(), "key "+key.ID+"\n"), 1, "signature is missing or wrong")
	// One good signature isn't enough: both halves of the key have to have signed it.
	halves, other := strings.SplitAfter(key.Sign(s.text()), "\n"), strings.SplitAfter(key.Sign([]byte("x")), "\n") // key, ed25519, mldsa65
	s.want("without ML-DSA", s.check("", s.text(), halves[0]+halves[1]), 1, "ML-DSA signature is missing or wrong")
	s.want("ML-DSA of another text", s.check("", s.text(), halves[0]+halves[1]+other[2]), 1, "ML-DSA signature is missing or wrong")
	s.want("the same with --new-key", s.check(key.Code, s.text(), halves[0]+halves[1]+other[2]+key.PublicLines()), 1, "ML-DSA signature is missing or wrong")
	s.want("Ed25519 of another text", s.check("", s.text(), halves[0]+other[1]+halves[2]), 1, "Ed25519 signature is missing or wrong")
	s.want("an empty signature file", s.check("", s.text(), ""), 1, "signatures")
	s.want("a program without keys", Command([]string{"p", "0.7.41", "linux-amd64", s.keysFile, s.keysFile}, &relsig.Keys{}, s.keysFile, &bytes.Buffer{}, &bytes.Buffer{}), 1, "")

	s.content = "the_package"
	s.want("a package with one byte changed", s.check("", s.text(), key.Sign(s.text())), 1, "size or checksum")

	if code, _ := s.run("--versions"); code != 1 || !strings.Contains(s.problems, "Usage") {
		t.Errorf("a wrong command ends with %d", code)
	}
}

func TestExitCode3OnlyForAnUnknownKey(t *testing.T) {
	s := newServer(t)
	next, text := s.keys["next-release"], s.text()
	s.want("unknown key", s.check("", text, next.Sign(text)), 3, "")
	s.want("unknown key, named by an unknown offline key", s.check("", text, next.Sign(text)+s.keys["next-offline"].List(1, s.release.Date, next)), 3, "")
	s.want("withdrawn key", s.check("", text, s.keys["release"].Sign(text)+s.keys["offline"].List(1, s.release.Date, next)), 1, "withdrawn")
}

func TestTheNewestListOfKeysIsKept(t *testing.T) {
	s := newServer(t)
	offline, release, next, third := s.keys["offline"], s.keys["release"], s.keys["next-release"], s.keys["next-offline"]
	text := s.text()

	s.want("a list names the new key", s.check("", text, next.Sign(text)+offline.List(1, s.release.Date, next)), 0, "")
	first, err := os.ReadFile(s.keysFile)
	if err != nil {
		t.Fatal(err)
	}
	s.want("the withdrawn key, without a list", s.check("", text, release.Sign(text)), 1, "withdrawn")
	s.want("the new key, without a list", s.check("", text, next.Sign(text)), 0, "")
	if code, out := s.run("--version"); code != 0 || !strings.Contains(out, "Release key: "+next.Code+"\n") || !strings.Contains(out, "Key list: 1\n") {
		t.Errorf("--version doesn't show the kept list: %s", out)
	}

	// Also the list of a package that is refused counts from now on.
	s.want("the withdrawn key brings list 2", s.check("", text, release.Sign(text)+offline.List(2, s.release.Date, third)), 1, "withdrawn")
	second, _ := os.ReadFile(s.keysFile)
	if bytes.Equal(first, second) {
		t.Error("list 2 wasn't kept")
	}
	s.want("back to list 1", s.check("", text, next.Sign(text)+offline.List(1, s.release.Date, next)), 1, "withdrawn")
	if now, _ := os.ReadFile(s.keysFile); !bytes.Equal(now, second) {
		t.Error("a lower number replaced list 2")
	}

	// A folder in the place of the file: it can't be written.
	s = newServer(t)
	s.keysFile = t.TempDir()
	s.want("a list that can't be kept", s.check("", text, next.Sign(text)+offline.List(1, s.release.Date, next)), 1, "can't be kept")
}

// A program built with Go before 1.27 keeps a list with a damaged ML-DSA half, and the
// next one finds that out. The withdrawn key must not come back, and people have to see
// why the new one doesn't count yet.
func TestADamagedListOfKeysIsShown(t *testing.T) {
	s := newServer(t)
	release, next, text := s.keys["release"], s.keys["next-release"], s.text()
	list := s.keys["offline"].List(1, s.release.Date, next)
	before, after, _ := strings.Cut(list, "keys-mldsa65 ")
	_, after, _ = strings.Cut(after, "\n")
	damaged := before + "keys-mldsa65 AAAA\n" + after // damaged also for Go 1.26
	if err := os.WriteFile(s.keysFile, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}

	const says = "Key list: 1\nThis list is damaged. "
	if code, out := s.run("--version"); code != 0 || !strings.Contains(out, "Release key: "+next.Code+"\n") || !strings.Contains(out, says) {
		t.Errorf("--version doesn't show it: %d %s", code, out)
	}
	s.want("the withdrawn key", s.check("", text, release.Sign(text)), 1, "withdrawn")
	s.want("the new key without a complete list", s.check("", text, next.Sign(text)), 1, "is damaged")
	s.want("the new key with a complete list", s.check("", text, next.Sign(text)+list), 0, "")
	if kept, _ := os.ReadFile(s.keysFile); string(kept) != list {
		t.Error("the complete list wasn't kept")
	}
	if _, out := s.run("--version"); strings.Contains(out, "damaged") {
		t.Errorf("--version still calls it damaged: %s", out)
	}
}

func TestNewKeyNeedsTheRightCode(t *testing.T) {
	s := newServer(t)
	release, offline, next, nextOffline := s.keys["release"], s.keys["offline"], s.keys["next-release"], s.keys["next-offline"]
	text := s.text()
	sigs := next.Sign(text) + next.PublicLines()

	s.want("the right code", s.check(next.Code, text, sigs), 0, "")
	if nextOffline.Code != "F841-NJWW-24PE-409R" {
		t.Fatal("this test needs a code with 0 and 1")
	}
	s.want("the code as people type it", s.check("f84l njww 24pe 4o9r ", text, nextOffline.Sign(text)+nextOffline.PublicLines()), 0, "")
	s.want("the way after a skipped version", s.check(next.Code, text, next.Sign(text)+nextOffline.List(1, s.release.Date, next)), 0, "")

	wrong := []byte(next.Code)
	for i := range wrong {
		if wrong[i] == '-' {
			continue
		}
		c := bytes.Clone(wrong)
		if c[i]++; !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", rune(c[i])) {
			c[i] = '7'
			if wrong[i] == '7' {
				c[i] = '8'
			}
		}
		s.want("a wrong code "+string(c), s.check(string(c), text, sigs), 1, "has this code")
	}
	s.want("the code of the present key", s.check(release.Code, text, sigs), 1, "has this code")
	s.want("a code that is too short", s.check(next.Code[:14], text, sigs), 1, "has this code")
	s.want("no public halves", s.check(next.Code, text, next.Sign(text)), 1, "doesn't name the key")
	s.want("one public half", s.check(next.Code, text, next.Sign(text)+relsig.Line("pub-ed25519", next.Ed25519)), 1, "doesn't name the key")
	s.want("public halves of another key than the ID", s.check(next.Code, text, nextOffline.Sign(text)+next.PublicLines()), 1, "two different keys")
	s.want("an unsigned package", s.check(next.Code, text, "key "+next.ID+"\n"+next.PublicLines()), 1, "signature is missing or wrong")
	s.want("another key signed", s.check(next.Code, text, strings.Replace(nextOffline.Sign(text), nextOffline.ID, next.ID, 1)+next.PublicLines()), 1, "signature is missing or wrong")
	s.want("a withdrawn key with its right code", s.check(release.Code, text, release.Sign(text)+offline.List(1, s.release.Date, next)), 1, "has this code")
	// The list is kept now, so the package can bring the halves of the withdrawn key.
	s.want("a withdrawn key with its right code and halves", s.check(release.Code, text, release.Sign(text)+release.PublicLines()), 1, "withdrawn")

	s = newServer(t)
	s.want("an older package with the right code", func() int {
		s.release.Version = "0.7.40"
		return s.check(next.Code, s.text(), next.Sign(s.text())+next.PublicLines())
	}(), 1, "0.7.40, not 0.7.41")
}

func TestVersionShowsTheReleaseOfTheSource(t *testing.T) {
	s := newServer(t)
	code, out := s.run("--version")
	want := "Version: " + proidentity.Version + "\nDate: " + proidentity.Date + "\nRelease key: " + s.keys["release"].Code +
		"\nOffline key: " + s.keys["offline"].Code + "\nKey list: 0\n"
	if code != 0 || out != want {
		t.Errorf("exit code %d:\n%s\nwant:\n%s", code, out, want)
	}
	if code, out := s.run("--supported"); code != 0 || out != "1\n" {
		t.Errorf("--supported: exit code %d, %q", code, out)
	}
	var o bytes.Buffer
	Command([]string{"--version"}, &relsig.Keys{}, "", &o, &o)
	if !strings.Contains(o.String(), "Release key: none") {
		t.Errorf("a program without keys says: %s", o.String())
	}
}
