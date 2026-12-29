// Package fido reads what a security key sends: its authenticator data and, when it is
// registered, its public key. It is strict on purpose: these bytes decide who may open a
// device, so anything unknown is an error.
package fido

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Flags in authenticator data (WebAuthn, section 6.1), and the names they have there.
const (
	Touched    = 0x01 // UP
	Verified   = 0x04 // UV: PIN or fingerprint
	Copyable   = 0x08 // BE: may be copied to other devices, so it is a passkey
	Copied     = 0x10 // BS
	Registered = 0x40 // AT: model, credential ID and public key follow
	Extended   = 0x80 // ED: answers to extensions follow
)

// ES256 is ECDSA with P-256 and SHA-256, the only method we use.
const ES256 = -7

const maxCredential = 1023 // WebAuthn, section 5.8.3

// A key sends no member twice, no open lengths, no tags and nothing deeply nested. Whatever
// has these was made by somebody else.
var strict = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   6,
		MaxArrayElements:  256,
		MaxMapPairs:       64,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive, // otherwise "FMT" counts as "fmt"
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Unmarshal reads exactly one CBOR value and refuses anything behind it. It isn't strict about
// spellings: null is read as 0 or "", and a number may be longer than it has to be. So whoever
// needs one single form has to check a signature over the bytes.
func Unmarshal(b []byte, v any) error { return strict.Unmarshal(b, v) }

// Bytes is a byte string and nothing else. Into a []byte, cbor would also read a list of
// numbers or null.
type Bytes []byte

// UnmarshalCBOR is called by cbor, always with one complete value.
func (b *Bytes) UnmarshalCBOR(value []byte) error {
	if value[0]>>5 != 2 {
		return errors.New("fido: not a byte string")
	}
	return strict.Unmarshal(value, (*[]byte)(b))
}

// AuthData is authenticator data. The last fields are there only in a registration.
type AuthData struct {
	Name       [32]byte // SHA-256 of the name it was signed for
	Flags      byte
	Extensions map[string]cbor.RawMessage

	Model      [16]byte // AAGUID
	Credential []byte
	Public     text.P256Key
}

func (a AuthData) Has(flag byte) bool { return a.Flags&flag != 0 }

// ParseAuthData reads authenticator data to its end.
func ParseAuthData(b []byte) (a AuthData, err error) {
	if len(b) < 37 { // name, flags, and a counter that nobody needs
		return a, errors.New("fido: authenticator data is cut off")
	}
	a.Name, a.Flags, b = [32]byte(b), b[32], b[37:]
	if a.Flags&^(Touched|Verified|Copyable|Copied|Registered|Extended) != 0 {
		return a, errors.New("fido: unknown flags")
	}
	if a.Has(Copied) && !a.Has(Copyable) {
		return a, errors.New("fido: copied, but not copyable")
	}
	if a.Has(Registered) {
		if b, err = a.registration(b); err != nil {
			return a, err
		}
	}
	if a.Has(Extended) {
		if b, err = strict.UnmarshalFirst(b, &a.Extensions); err != nil {
			return a, fmt.Errorf("fido: extensions: %w", err)
		}
		if len(a.Extensions) == 0 {
			return a, errors.New("fido: extensions are announced, but there are none")
		}
	}
	if len(b) != 0 {
		return a, errors.New("fido: bytes behind the authenticator data")
	}
	return a, nil
}

func (a *AuthData) registration(b []byte) (rest []byte, err error) {
	if len(b) < 18 {
		return nil, errors.New("fido: the registration is cut off")
	}
	n := int(binary.BigEndian.Uint16(b[16:]))
	a.Model, b = [16]byte(b), b[18:]
	if n == 0 || n > maxCredential || n > len(b) {
		return nil, errors.New("fido: impossible length of the credential ID")
	}
	a.Credential, b = bytes.Clone(b[:n]), b[n:]
	var key map[int]cbor.RawMessage
	if rest, err = strict.UnmarshalFirst(b, &key); err == nil {
		a.Public, err = publicKey(key)
	}
	if err != nil {
		return nil, fmt.Errorf("fido: public key: %w", err)
	}
	return rest, nil
}

// publicKey accepts one form: kind EC2, ES256, P-256, x, y, and nothing else.
func publicKey(key map[int]cbor.RawMessage) (none text.P256Key, err error) {
	if len(key) != 5 {
		return none, fmt.Errorf("%d members", len(key))
	}
	for member, want := range map[int]int{1: 2, 3: ES256, -1: 1} {
		var got int
		if err := Unmarshal(key[member], &got); err != nil || got != want {
			return none, fmt.Errorf("member %d isn't %d", member, want)
		}
	}
	point := []byte{4}
	for _, member := range []int{-2, -3} {
		var c Bytes
		if err := Unmarshal(key[member], &c); err != nil || len(c) != 32 {
			return none, fmt.Errorf("member %d hasn't 32 bytes", member)
		}
		point = append(point, c...)
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return none, err
	}
	return sign.P256Of(k)
}
