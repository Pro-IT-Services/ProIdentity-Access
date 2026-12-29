package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// Seeds is what a Key is made from, for keys that lie in a file: the seed of ML-DSA-65, then
// the private number of P-256.
type Seeds [64]byte

func NewSeeds() (s Seeds) {
	for {
		rand.Read(s[:])
		if _, err := s.Key(); err == nil { // one number in 4 billion is too large for P-256
			return s
		}
	}
}

func (s Seeds) Key() (Key, error) {
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:32])
	if err != nil {
		return Key{}, err
	}
	classic, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), s[32:])
	return Key{pq, classic}, err
}

// In JSON seeds are base64url without padding, for a file that only its owner can read.
func (s Seeds) MarshalText() ([]byte, error) {
	return base64.RawURLEncoding.AppendEncode(nil, s[:]), nil
}

func (s *Seeds) UnmarshalText(b []byte) error {
	d, err := base64.RawURLEncoding.AppendDecode(nil, b)
	if err != nil || len(d) != len(s) {
		return errors.New("sign: these aren't the seeds of a key")
	}
	*s = Seeds(d)
	return nil
}
