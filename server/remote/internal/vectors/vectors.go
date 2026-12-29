// Package vectors is for tests only: it reads and writes the files in testdata/vectors and
// makes the keys used there. The keys come from their names, so everybody has them, and no
// program may ever import this package.
package vectors

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Update writes the files anew. After the first release a vector never changes again.
var Update = flag.Bool("update", false, "write the test vectors anew")

func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Seed is 32 bytes that belong to a name.
func Seed(name string) [32]byte { return sha256.Sum256([]byte("test vector: " + name)) }

func ID(name string) text.ID { s := Seed(name); return text.ID(s[:16]) }

func Fingerprint(name string) text.Fingerprint {
	return Must(text.FingerprintOf(Pair(name)))
}

func Key(name string) sign.Key {
	pq, classic := Seed("ml-dsa "+name), Seed("p-256 "+name)
	return sign.Key{PQ: Must(mldsa.NewPrivateKey(mldsa.MLDSA65(), pq[:])), Classic: Must(ecdsa.ParseRawPrivateKey(elliptic.P256(), classic[:]))}
}

func Pair(name string) text.Pair { return Must(Key(name).Public()) }

// Check compares got with the file, or writes the file with -update.
func Check[T any](t *testing.T, name string, got T) {
	t.Helper()
	b := Must(json.MarshalIndent(got, "", "  "))
	b = append(b, '\n')
	path := Path(name)
	if *Update {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if old, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(old, b) {
		t.Errorf("%s: this program makes other bytes than the test vector", name)
	}
}

// Load reads a file that can't be made twice the same.
func Load(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(Path(name))
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func Path(name string) string {
	return filepath.Join("..", "testdata", "vectors", name+".json")
}
