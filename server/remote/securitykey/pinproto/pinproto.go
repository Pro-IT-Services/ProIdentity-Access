// Package pinproto implements PIN/UV auth protocols one and two of CTAP 2.1
// (section 6.5). They protect the PIN and the recording secret on the way between
// computer and key. YubiKeys before 5.4 know only protocol one.
package pinproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"proidentity/remote/fido"
)

// Session is the shared secret of one key agreement.
type Session struct {
	Version int
	hmacKey []byte
	aesKey  []byte
}

// Wipe clears the secrets as far as Go allows it.
func (s *Session) Wipe() {
	clear(s.hmacKey)
	clear(s.aesKey)
}

// New calculates the shared secret from our private and their public key.
func New(version int, priv *ecdh.PrivateKey, peer *ecdh.PublicKey) (*Session, error) {
	z, err := priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(z)
	switch version {
	case 1:
		k := sha256.Sum256(z)
		return &Session{1, append([]byte(nil), k[:]...), append([]byte(nil), k[:]...)}, nil
	case 2:
		salt := make([]byte, 32)
		h, err := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
		if err != nil {
			return nil, err
		}
		a, err := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
		if err != nil {
			return nil, err
		}
		return &Session{2, h, a}, nil
	}
	return nil, fmt.Errorf("PIN protocol %d is unknown", version)
}

// Encrypt pads nothing: all values in these protocols are multiples of 16 bytes.
func (s *Session) Encrypt(plain []byte) ([]byte, error) {
	if len(plain) == 0 || len(plain)%aes.BlockSize != 0 {
		return nil, errors.New("length is not a multiple of 16")
	}
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	var out []byte
	if s.Version == 2 {
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		out = append(out, iv...)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	return append(out, ct...), nil
}

func (s *Session) Decrypt(ct []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if s.Version == 2 {
		if len(ct) < aes.BlockSize {
			return nil, errors.New("ciphertext is too short")
		}
		iv, ct = ct[:aes.BlockSize], ct[aes.BlockSize:]
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext has a wrong length")
	}
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return out, nil
}

// Authenticate signs a message with the shared secret.
func (s *Session) Authenticate(msg []byte) []byte { return Authenticate(s.Version, s.hmacKey, msg) }

func (s *Session) Verify(msg, mac []byte) bool {
	return subtle.ConstantTimeCompare(s.Authenticate(msg), mac) == 1
}

// Authenticate is also used with the PIN token instead of the shared secret.
func Authenticate(version int, key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	sum := m.Sum(nil)
	if version == 1 {
		return sum[:16]
	}
	return sum
}

// COSE encodes a key agreement key. Algorithm -25 is what the specification asks
// for here, although the real method is the one above.
func COSE(pub *ecdh.PublicKey) map[int]any {
	raw := pub.Bytes()
	return map[int]any{1: 2, 3: -25, -1: 1, -2: raw[1:33], -3: raw[33:65]}
}

func ParseCOSE(b []byte) (*ecdh.PublicKey, error) {
	var k struct {
		Kty int    `cbor:"1,keyasint"`
		Alg int    `cbor:"3,keyasint"`
		Crv int    `cbor:"-1,keyasint"`
		X   []byte `cbor:"-2,keyasint"`
		Y   []byte `cbor:"-3,keyasint"`
	}
	if err := fido.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	if k.Kty != 2 || k.Crv != 1 || len(k.X) != 32 || len(k.Y) != 32 {
		return nil, errors.New("not a P-256 key")
	}
	return ecdh.P256().NewPublicKey(append(append([]byte{4}, k.X...), k.Y...))
}
