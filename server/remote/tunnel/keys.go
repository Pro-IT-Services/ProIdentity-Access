package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Key is a WireGuard key: private, public, or shared by two sides.
type Key [32]byte

func (k Key) hex() string    { return hex.EncodeToString(k[:]) }
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (k Key) IsZero() bool   { return k == Key{} }

func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Key) UnmarshalText(b []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil || len(raw) != len(k) {
		return errors.New("not a WireGuard key")
	}
	copy(k[:], raw)
	return nil
}

func NewPrivateKey() Key {
	p, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // only if the system has no random numbers
	}
	return Key(p.Bytes())
}

// Public is the public half of a private key.
func (k Key) Public() Key {
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		panic(err) // every 32 bytes are a key
	}
	return Key(p.PublicKey().Bytes())
}

// NewSharedKey makes the extra secret of one device. Without it the tunnel itself wouldn't
// hold against a quantum computer.
func NewSharedKey() (k Key) {
	rand.Read(k[:]) // never fails
	return k
}
