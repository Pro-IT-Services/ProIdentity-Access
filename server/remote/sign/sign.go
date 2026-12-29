// Package sign makes and checks the pair of signatures under every text of remote
// management: ML-DSA-65 and ECDSA P-256. Both must be valid, so an attacker has to break
// both methods.
package sign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"proidentity/remote/text"
)

// Key is a private pair. The classic half may live in a TPM or Secure Enclave: only its
// Sign is used. Both of them know P-256 but not Ed25519.
type Key struct {
	PQ      *mldsa.PrivateKey
	Classic crypto.Signer
}

func NewKey() (Key, error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return Key{}, err
	}
	classic, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return Key{pq, classic}, err
}

func (k Key) Public() (text.Pair, error) { return PairOf(k.PQ.PublicKey(), k.Classic.Public()) }

// PairOf is the reverse of Parse.
func PairOf(pq *mldsa.PublicKey, classic crypto.PublicKey) (text.Pair, error) {
	k, err := P256Of(classic)
	return text.Pair{PQ: [1952]byte(pq.Bytes()), Classic: k}, err
}

// P256Of is the reverse of ParseP256.
func P256Of(k crypto.PublicKey) (out text.P256Key, err error) {
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return out, err
	}
	if len(b) != len(out) {
		return out, errors.New("sign: the classic key isn't P-256")
	}
	copy(out[:], b)
	return out, nil
}

// Sign signs the text of v. There is no way to sign anything without a label.
func (k Key) Sign(v text.Labeled) (text.Signed, error) {
	b, err := text.Bytes(v)
	if err != nil {
		return text.Signed{}, err
	}
	pq, err := k.PQ.Sign(rand.Reader, b, &mldsa.Options{})
	if err != nil {
		return text.Signed{}, err
	}
	sum := sha256.Sum256(b)
	classic, err := k.Classic.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return text.Signed{}, err
	}
	return text.Signed{Text: b, PQ: [3309]byte(pq), Classic: classic}, nil
}

// p256Header is what stands before the point in the SubjectPublicKeyInfo of a P-256 key.
var p256Header = []byte("\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00")

// Parse returns the two keys of a pair. Every key has exactly one accepted form.
func Parse(p text.Pair) (*mldsa.PublicKey, *ecdsa.PublicKey, error) {
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ[:])
	if err != nil {
		return nil, nil, err
	}
	classic, err := ParseP256(p.Classic)
	return pq, classic, err
}

// ParseP256 reads a classic key, also that of a security key or phone.
func ParseP256(k text.P256Key) (*ecdsa.PublicKey, error) {
	// Not with x509: it also reads other curves with something behind them, and six spellings
	// of one key. Each has a keys hash of its own, so a blocked key could come back.
	point, ok := bytes.CutPrefix(k[:], p256Header)
	if !ok {
		return nil, errors.New("sign: the classic key isn't P-256")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

// Open checks both signatures of s against the key that must have signed at this place, and
// only then reads the text, which must have the label of T.
func Open[T text.Labeled](by text.Pair, s text.Signed) (T, error) {
	var none T
	pq, classic, err := Parse(by)
	if err != nil {
		return none, err
	}
	if err := mldsa.Verify(pq, s.Text, s.PQ[:], &mldsa.Options{}); err != nil {
		return none, fmt.Errorf("sign: %w", err)
	}
	sum := sha256.Sum256(s.Text)
	if !ecdsa.VerifyASN1(classic, sum[:], s.Classic) {
		return none, errors.New("sign: the classic signature is wrong")
	}
	return text.Read[T](s.Text)
}
