package text

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Signed is a text with its two signatures (package sign). It never names its key: the
// reader knows which one must have signed.
type Signed struct {
	Text    []byte
	PQ      [3309]byte // ML-DSA-65
	Classic []byte     // ECDSA P-256, DER
}

type signedJSON struct {
	Text    string `json:"text"`
	PQ      string `json:"pq"`
	Classic string `json:"classic"`
}

func (s Signed) MarshalJSON() ([]byte, error) {
	e := base64.RawURLEncoding.EncodeToString
	return json.Marshal(signedJSON{e(s.Text), e(s.PQ[:]), e(s.Classic)})
}

func (s *Signed) UnmarshalJSON(b []byte) error {
	var j signedJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	var parts [3][]byte
	for i, x := range []string{j.Text, j.PQ, j.Classic} {
		var err error
		if parts[i], err = base64.RawURLEncoding.DecodeString(x); err != nil {
			return fmt.Errorf("signed text: %w", err)
		}
	}
	if len(parts[0]) == 0 || len(parts[1]) != len(s.PQ) || len(parts[2]) == 0 {
		return errors.New("signed text: a part is missing or has the wrong length")
	}
	*s = Signed{parts[0], [3309]byte(parts[1]), parts[2]}
	return nil
}

// MarshalJSON writes a public key as a list of its two halves, ML-DSA-65 first.
func (p Pair) MarshalJSON() ([]byte, error) {
	e := base64.RawURLEncoding.EncodeToString
	return json.Marshal([]string{e(p.PQ[:]), e(p.Classic[:])})
}

func (p *Pair) UnmarshalJSON(b []byte) error {
	var halves [][]byte
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	for _, x := range list {
		h, err := base64.RawURLEncoding.DecodeString(x)
		if err != nil {
			return fmt.Errorf("public key: %w", err)
		}
		halves = append(halves, h)
	}
	if len(halves) != 2 || len(halves[0]) != len(p.PQ) || len(halves[1]) != len(p.Classic) {
		return errors.New("public key: a half is missing or has the wrong length")
	}
	*p = Pair{[1952]byte(halves[0]), P256Key(halves[1])}
	return nil
}
