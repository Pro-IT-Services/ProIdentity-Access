// Package webauthn checks what a security key has signed or registered for a web page. We have one such page: the owner's own one, on which he gives
// permits (package serverid). Everything else is signed in our app, without a browser (package approval).
//
// Between the key and our text stand the bytes that the browser writes: for which page, for what, and which challenge. Whoever checks knows all of it
// beforehand.
package webauthn

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"proidentity/remote/approval"
	"proidentity/remote/fido"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

var (
	ErrFormat = errors.New("webauthn: this isn't what a browser gives after a signature")
	ErrKind   = errors.New("webauthn: signed for something else")
	ErrText   = errors.New("webauthn: another text was signed")
	ErrPage   = errors.New("webauthn: signed on another page")
)

// What a browser says a signature is for.
const (
	Get    = "webauthn.get"
	Create = "webauthn.create" // a new key
)

// Signature is what a browser gives after a touch, in the original bytes.
type Signature struct {
	AuthData   []byte `json:"auth"`
	ClientData []byte `json:"client"`
	Signature  []byte `json:"signature"` // DER
}

// Bytes is a signature in one piece, as it stands in a permit.
func (s Signature) Bytes() ([]byte, error) { return json.Marshal(s) }

func Read(b []byte) (s Signature, err error) {
	if err := json.Unmarshal(b, &s, json.RejectUnknownMembers(true)); err != nil {
		return Signature{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	return s, nil
}

// Name is the name under which a page asks security keys (RP ID): its host, never one above it.
func Name(page string) (string, error) {
	u, err := url.Parse(page)
	if err != nil || u.Host == "" || u.Scheme+"://"+u.Host != page {
		return "", fmt.Errorf("webauthn: %q isn't the address of a page", page)
	}
	return u.Hostname(), nil
}

// Check says that the security key with this public half has signed exactly challenge, on this page, after PIN and touch.
func Check(page string, public text.P256Key, challenge []byte, s Signature) error {
	if err := CheckClientData(page, Get, challenge, s.ClientData); err != nil {
		return err
	}
	name, err := Name(page)
	if err != nil {
		return err
	}
	d, err := fido.ParseAuthData(s.AuthData)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if err := approval.CheckFlagsFor(name, d); err != nil {
		return err
	}
	if d.Has(fido.Registered) || d.Has(fido.Extended) { // we ask for neither
		return approval.ErrUnexpected
	}
	k, err := sign.ParseP256(public)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(approval.Message(s.AuthData, s.ClientData))
	if !ecdsa.VerifyASN1(k, digest[:], s.Signature) {
		return approval.ErrSignature
	}
	return nil
}

// CheckClientData reads what the browser has written. A page inside a foreign one counts as foreign. Browsers may add members, and say so.
func CheckClientData(page, kind string, challenge, b []byte) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
	switch {
	case c.Type != kind:
		return ErrKind
	case len(challenge) == 0 || c.Challenge != base64.RawURLEncoding.EncodeToString(challenge):
		return ErrText
	case c.Origin != page || c.CrossOrigin || !slices.Contains([]string{"", page}, c.TopOrigin):
		return ErrPage
	}
	return nil
}
