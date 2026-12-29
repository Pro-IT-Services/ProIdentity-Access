// Package earlierkeys knows a few releases that a withdrawn key has signed. After a
// withdrawal the feed still holds one, for apps that can't check any other. Only
// exactly these texts pass: whatever else somebody signs with a stolen key doesn't.
//
// It is for handing them out. Whether something gets installed, a program decides
// with its own keys and never with this list.
package earlierkeys

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"proidentity/relsig"
)

// keys.json is written by the signing tool together with the feed. Normally the list is
// empty.
//
//go:embed keys.json
var file []byte

// Key is a withdrawn release key with the texts that may still carry its signature.
type Key struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
	Texts   []Text `json:"texts"`
}

type Text struct {
	Label   string `json:"label"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"` // of the text, hex
}

type List []Key

// Builtin returns the list of this source.
func Builtin() (List, error) {
	var l List
	if err := json.Unmarshal(file, &l); err != nil {
		return nil, fmt.Errorf("internal/earlierkeys/keys.json is damaged: %w", err)
	}
	return l, nil
}

// Check returns the release that text describes, if it is one of these texts and
// its key has signed it.
func (l List) Check(label, system string, text []byte, sigs string) (*relsig.Release, error) {
	sum := sha256.Sum256(text)
	for _, k := range l {
		for _, t := range k.Texts {
			if t.Label != label || t.SHA256 != hex.EncodeToString(sum[:]) {
				continue
			}
			// The offline key would only matter for a list of keys. There has to be one.
			key := relsig.Public{Ed25519: k.Ed25519, MLDSA65: k.MLDSA65}
			r, err := (&relsig.Keys{Release: key, Offline: key}).Check(label, system, text, sigs)
			if err == nil && r.Version != t.Version {
				err = errors.New("the list of earlier keys names another version for this text")
			}
			return r, err
		}
	}
	return nil, errors.New("it is signed with a key that doesn't count, and the list of earlier keys doesn't name it")
}
