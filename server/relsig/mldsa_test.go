//go:build go1.27

package relsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const checksMLDSA = true

func mldsaKey(seed []byte) *mldsa.PrivateKey {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err)
	}
	return k
}

func signMLDSA65(seed, text []byte) []byte {
	sig, err := mldsaKey(seed).SignDeterministic(text, nil)
	if err != nil {
		panic(err)
	}
	return sig
}

func TestMLDSAIsRequired(t *testing.T) {
	release, offline, next, _ := testKeys(t)
	text := file(t, "server.txt")
	check := func(name, sigs string) {
		t.Helper()
		_, err := program(t).Check(ServerRelease, "linux-amd64", text, sigs)
		refused(t, name, err, "ML-DSA signature is missing or wrong")
	}
	without := "key " + release.ID + "\n" + Line("ed25519", release.ed25519(text))
	check("missing", without)
	check("empty", without+"mldsa65 \n")
	check("by another key", without+Line("mldsa65", signMLDSA65(next.MLDSA65Seed, text)))
	check("of another text", without+Line("mldsa65", signMLDSA65(release.MLDSA65Seed, file(t, "app.txt"))))
	wrong := signMLDSA65(release.MLDSA65Seed, text)
	wrong[100] ^= 1
	check("one bit wrong", without+Line("mldsa65", wrong))
	check("too short", without+Line("mldsa65", wrong[:3308]))

	// The same for a list of keys.
	list := ListText(1, listDate, next.public())
	lines := strings.SplitAfter(offline.signList(list, next), "\n")
	if !strings.HasPrefix(lines[2], "keys-mldsa65 ") {
		t.Fatal(lines[2])
	}
	took, err := program(t).Take(strings.Join(append(append([]string{}, lines[:2]...), lines[3:]...), ""))
	if took {
		t.Error("list without ML-DSA taken over")
	}
	refused(t, "list", err, "isn't signed by the offline key")
}

// The files in testdata are always the same bytes. They freeze the format.
func TestFiles(t *testing.T) {
	keys := map[string]testKey{}
	for _, name := range []string{"release", "offline", "next-release", "next-offline"} {
		seed := func(half string) []byte {
			s := sha256.Sum256([]byte("ProIdentity TEST key, not secret: " + name + " " + half))
			return s[:]
		}
		k := testKey{Ed25519Seed: seed("ed25519"), MLDSA65Seed: seed("mldsa65")}
		k.Ed25519 = ed25519.NewKeyFromSeed(k.Ed25519Seed).Public().(ed25519.PublicKey)
		k.MLDSA65 = mldsaKey(k.MLDSA65Seed).PublicKey().Bytes()
		k.ID = k.public().ID()
		k.Code = ShortCode(k.ID)
		keys[name] = k
	}
	release, offline, next, nextOffline := keys["release"], keys["offline"], keys["next-release"], keys["next-offline"]
	keysJSON, _ := json.MarshalIndent(keys, "", "  ")
	app, _ := appRelease().Text()
	server, _ := serverRelease().Text()
	list := ListText(1, listDate, next.public())
	b64 := base64.StdEncoding.EncodeToString
	halfWrong := signMLDSA65(offline.MLDSA65Seed, list)
	good := Line("keys-mldsa65", halfWrong)
	halfWrong[100] ^= 1
	damaged := strings.Replace(offline.signList(list, next), good, Line("keys-mldsa65", halfWrong), 1)

	for name, want := range map[string]string{
		"testdata/keys.json":            string(keysJSON) + "\n",
		"testdata/app.txt":              string(app),
		"testdata/app.sig":              release.sign(app),
		"testdata/server.txt":           string(server),
		"testdata/server.sig":           release.sign(server),
		"testdata/server-next.sig":      next.sign(server) + offline.signList(list, next),
		"testdata/server-withdrawn.sig": release.sign(server) + offline.signList(list, next),
		"testdata/server-unknown.sig":   next.sign(server) + nextOffline.signList(list, next),
		"testdata/server-damaged.sig":   next.sign(server) + damaged,
		"keys_relsigtest.go": fmt.Sprintf(`//go:build relsigtest

package relsig

// The public halves of the test keys in testdata, only for builds with this tag.
const (
	releaseEd25519 = %q
	releaseMLDSA65 = %q
	offlineEd25519 = %q
	offlineMLDSA65 = %q
	keysNumber     = 0
)
`, b64(release.Ed25519), b64(release.MLDSA65), b64(offline.Ed25519), b64(offline.MLDSA65)),
	} {
		path := filepath.FromSlash(name)
		if os.Getenv("RELSIG_WRITE") == "1" {
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(path)
		// Git may have given the Go file Windows line endings.
		if strings.HasSuffix(name, ".go") {
			got = bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n"))
		}
		if err != nil || string(got) != want {
			t.Errorf("%s isn't what this code makes (%v)", name, err)
		}
	}
}
