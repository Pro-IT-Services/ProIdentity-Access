// Package lock encrypts something for exactly one recipient, with HPKE (RFC 9180):
//
//	method (1 byte) | encapsulated key (1,120 bytes) | encrypted data
//
// The method has a number of its own, because HPKE with ML-KEM still follows a draft. When
// Go changes to the finished standard, that becomes method 2, and what was locked before
// can still be opened.
package lock

import (
	"crypto/hpke"
	"crypto/sha256"
	"errors"

	"proidentity/remote/text"
)

// Method1 is X25519 with ML-KEM-768 (KEM 0x647a), HKDF-SHA-384 and AES-256-GCM.
const Method1 = 1

var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA384()
	aead = hpke.AES256GCM()
)

func NewKey() (hpke.PrivateKey, error) { return kem.GenerateKey() }

// ParseKey reads a private key that was stored with its Bytes method.
func ParseKey(b []byte) (hpke.PrivateKey, error) { return kem.NewPrivateKey(b) }

// ParsePublic reads a public key. Not every value is one.
func ParsePublic(k text.HPKEKey) (hpke.PublicKey, error) { return kem.NewPublicKey(k[:]) }

func Public(k hpke.PrivateKey) text.HPKEKey { return text.HPKEKey(k.PublicKey().Bytes()) }

// Seal locks data for the owner of a public key. what says for whom and for which purpose.
// The result doesn't show who made it, so the sender must sign its SHA-256.
func Seal(to text.HPKEKey, what text.Lock, data []byte) ([]byte, error) {
	k, err := ParsePublic(to)
	if err != nil {
		return nil, err
	}
	info, err := text.Bytes(what)
	if err != nil {
		return nil, err
	}
	b, err := hpke.Seal(k, kdf, aead, info, data)
	return append([]byte{Method1}, b...), err
}

// Open opens locked bytes. signed is their SHA-256 from a text whose signature the caller
// has checked: anybody can lock something for a public key.
func Open(k hpke.PrivateKey, what text.Lock, locked []byte, signed text.Hash) ([]byte, error) {
	if sha256.Sum256(locked) != signed {
		return nil, errors.New("lock: these aren't the bytes that the sender signed")
	}
	if len(locked) == 0 || locked[0] != Method1 {
		return nil, errors.New("lock: unknown method, a newer version of this program is needed")
	}
	info, err := text.Bytes(what)
	if err != nil {
		return nil, err
	}
	return hpke.Open(k, kdf, aead, info, locked[1:])
}
