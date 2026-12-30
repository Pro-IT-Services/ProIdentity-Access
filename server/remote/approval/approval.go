// Package approval checks what somebody has confirmed with a security key or a phone. The
// texts are the family "approval" of package text. Control, the app and the agents use the
// same check.
//
// A security key never signs our text itself. It signs its own data and then the SHA-256 of
// the text. A browser would write JSON at this place. Whoever checks builds the text from
// what it knows itself, so nothing made on a web page fits.
package approval

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"

	"proidentity/remote/fido"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Names are our names for security keys, first and second choice. The first one is in use.
// No web page can ever have it, because of the colon. Behind the colon stands a word: with
// a number or nothing it would be an address. The filter for remote desktop refuses both.
var Names = [2]string{"proidentity-access:approval", "approval.proidentity.invalid"}

// Each way to fail has its own error, so tests can prove that an attack is refused for the
// right reason and not by accident.
var (
	ErrUnknownKey = errors.New("approval: this key doesn't count here")
	ErrName       = errors.New("approval: signed under another name than ours")
	ErrNoTouch    = errors.New("approval: the key wasn't touched")
	ErrNoPIN      = errors.New("approval: neither PIN nor fingerprint was checked")
	ErrCopyable   = errors.New("approval: this is a passkey that can be copied, not a security key")
	ErrUnexpected = errors.New("approval: the key sent something that doesn't belong here")
	ErrSignature  = errors.New("approval: the signature is wrong")
	ErrNewKey     = errors.New("approval: the new key is neither a security key nor a phone that could ever sign")
	ErrMisleading = errors.New("approval: a value that could be taken for something else")
)

// Key is a registered security key.
type Key struct {
	Person     string // user ID
	Credential []byte
	Public     text.P256Key
}

// ID is the key ID: what the short code of a key is made of, and its name in every record.
func (k Key) ID() (text.Hash, error) {
	return text.Sum(text.KeySecurityKey{Name: Names[0], Credential: k.Credential, Key: k.Public})
}

// Signature is what a security key gives. The text isn't part of it.
type Signature struct {
	Key       text.Hash // key ID
	AuthData  []byte
	Signature []byte
}

// Check says whose key has signed exactly v. The keys are those that count at this place,
// from the checker's own record. secret means that the key has calculated its recording
// secret with this signature. Only that proves that it can.
//
// The signature has a second valid form, and v may have been signed long ago. So whoever
// acts on it needs OneTime.Use as well.
func Check(keys []Key, v text.Approval, s Signature) (by Key, secret bool, err error) {
	b, err := text.Bytes(v)
	if err != nil {
		return Key{}, false, err
	}
	if err := checkValues(v); err != nil {
		return Key{}, false, err
	}
	key, err := find(keys, s.Key)
	if err != nil {
		return Key{}, false, err
	}
	d, err := fido.ParseAuthData(s.AuthData)
	if err != nil {
		return Key{}, false, fmt.Errorf("%w: %w", ErrUnexpected, err)
	}
	if err := CheckFlags(d); err != nil {
		return Key{}, false, err
	}
	if d.Has(fido.Registered) { // a registration never counts as an approval
		return Key{}, false, ErrUnexpected
	}
	if secret, err = hasSecret(v, d); err != nil {
		return Key{}, false, err
	}
	public, err := sign.ParseP256(key.Public)
	if err != nil {
		return Key{}, false, err
	}
	digest := sha256.Sum256(Message(s.AuthData, b))
	if !ecdsa.VerifyASN1(public, digest[:], s.Signature) {
		return Key{}, false, ErrSignature
	}
	return key, secret, nil
}

// checkValues refuses what package text allows, but what nobody could use or read correctly.
// It counts for both kinds of keys: a critical device and switching on never go to a phone.
func checkValues(v text.Approval) error {
	var words, twoFactor []string
	switch v := v.(type) {
	case text.ApprovalConfirmKey:
		_, _, err := newKey(v)
		return err
	case text.ApprovalAcceptDevice:
		// Beside our "no" only real ranges can stand, each in its only written form. IPv4 written
		// as IPv6 is a range of IPv4 for some programs and one of IPv6 for others.
		for _, s := range v.Connector {
			if p, err := netip.ParsePrefix(s); err != nil || p.Addr().Is4In6() || p.Masked().String() != s {
				return fmt.Errorf("%w: the range %q", ErrMisleading, s)
			}
		}
	case text.ApprovalChange:
		words = []string{v.Change, v.For, v.Before, v.After}
		for _, a := range v.FirstRights {
			twoFactor = append(twoFactor, a.TwoFactor)
		}
	case text.ApprovalSwitchOn:
		for _, a := range v.Accounts {
			twoFactor = append(twoFactor, a.TwoFactor)
		}
	case text.ApprovalOpenPart:
		words = v.Words
	}
	for _, s := range words {
		if _, err := text.NameIn(s); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrMisleading, s, err)
		}
	}
	for _, s := range twoFactor {
		switch s {
		case text.TwoFactorOff, text.TwoFactorApp, text.TwoFactorProIdentity:
		default:
			return fmt.Errorf("%w: the 2FA %q", ErrMisleading, s)
		}
	}
	return nil
}

// Message is what a security key signs, also when it is registered.
func Message(authData, text []byte) []byte {
	sum := sha256.Sum256(text)
	return append(bytes.Clone(authData), sum[:]...)
}

// CheckFlags is for every signature of a security key, also for its registration.
func CheckFlags(d fido.AuthData) error { return CheckFlagsFor(Names[0], d) }

// CheckFlagsFor is CheckFlags for a signature under another name than ours: that of a web page (package webauthn).
func CheckFlagsFor(name string, d fido.AuthData) error {
	switch {
	case d.Name != sha256.Sum256([]byte(name)):
		return ErrName
	case !d.Has(fido.Touched):
		return ErrNoTouch
	case !d.Has(fido.Verified):
		return ErrNoPIN
	case d.Has(fido.Copyable):
		return ErrCopyable
	}
	return nil
}

func find(keys []Key, id text.Hash) (Key, error) {
	for _, k := range keys {
		if have, err := k.ID(); err == nil && have == id {
			return k, nil
		}
	}
	return Key{}, ErrUnknownKey
}

// hasSecret allows one answer to an extension, and only where we ask for the secret: when
// something is opened that is locked for a person, and right after registering, over the same
// text again.
func hasSecret(v text.Approval, d fido.AuthData) (bool, error) {
	if len(d.Extensions) == 0 {
		return false, nil
	}
	switch v.(type) {
	case text.ApprovalRegisterKey, text.ApprovalOpenPart, text.ApprovalOpenRecording, text.ApprovalAccess:
	default:
		return false, ErrUnexpected
	}
	var locked fido.Bytes // the app has the key to it
	if err := fido.Unmarshal(d.Extensions["hmac-secret"], &locked); err != nil || len(d.Extensions) != 1 {
		return false, ErrUnexpected
	}
	switch len(locked) {
	case 32, 48, 64, 80: // one or two secrets, with and without 16 bytes in front
		return true, nil
	}
	return false, ErrUnexpected
}
