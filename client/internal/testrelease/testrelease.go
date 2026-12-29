// Package testrelease signs releases with the public test keys of relsig, for tests.
// It reads the keys from the source tree, so no program contains them.
package testrelease

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"wg-client/relsig"
)

// Key is one test pair, with its private halves.
type Key struct {
	Ed25519Seed []byte `json:"ed25519_seed"`
	MLDSA65Seed []byte `json:"mldsa65_seed"`
	Ed25519     []byte `json:"ed25519"`
	MLDSA65     []byte `json:"mldsa65"`
	ID          string `json:"id"`
	Code        string `json:"code"`
}

// Keys returns the pairs "release", "offline", "next-release" and "next-offline".
func Keys() (map[string]Key, error) {
	_, here, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "relsig", "testdata", "keys.json"))
	if err != nil {
		return nil, err
	}
	keys := map[string]Key{}
	return keys, json.Unmarshal(data, &keys)
}

func (k Key) Public() relsig.Public { return relsig.Public{Ed25519: k.Ed25519, MLDSA65: k.MLDSA65} }

func (k Key) ed25519(text []byte) []byte {
	return ed25519.Sign(ed25519.NewKeyFromSeed(k.Ed25519Seed), text)
}

// Sign returns a signature file for a text.
func (k Key) Sign(text []byte) string {
	return "key " + k.ID + "\n" + relsig.Line("ed25519", k.ed25519(text)) + relsig.Line("mldsa65", signMLDSA65(k.MLDSA65Seed, text))
}

// PublicLines returns the lines that name the key itself.
func (k Key) PublicLines() string {
	return relsig.Line("pub-ed25519", k.Ed25519) + relsig.Line("pub-mldsa65", k.MLDSA65)
}

// List returns the lines of a list of keys, signed by the offline key k, that
// names next.
func (k Key) List(number int64, date time.Time, next Key) string {
	text := relsig.ListText(number, date, next.Public())
	return relsig.Line("keys-text", text) + relsig.Line("keys-ed25519", k.ed25519(text)) +
		relsig.Line("keys-mldsa65", signMLDSA65(k.MLDSA65Seed, text)) + next.PublicLines()
}
