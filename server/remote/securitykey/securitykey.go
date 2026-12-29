// Package securitykey is what the app sees of a security key, the same on Windows and Mac:
// Windows' own window (winkey) or our own client over USB (ctap, machid). It also says which keys
// count (Policy). Builds with the tag softkey have a key made of software instead, for test
// machines only.
package securitykey

import (
	"context"
	"errors"

	"proidentity/remote/approval"
	"proidentity/remote/text"
)

// Token is one way to reach a security key. Each call asks the person for one touch, and for PIN
// or fingerprint. It ends after two minutes, or with ctx.
type Token interface {
	// Register gives everything that the key sends, with the maker's proof. known are the
	// credential IDs of all registered keys: one of them isn't registered a second time.
	Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) (object []byte, err error)
	// Sign approves v with one of these keys. With a salt (approval.Salt) it also gives the
	// recording secret for it, only for the caller's memory.
	Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error)
}

// ShownName is our name in Windows' window.
const ShownName = "ProIdentity Access"

var (
	ErrCancelled  = errors.New("securitykey: cancelled, or not touched in time")
	ErrRegistered = errors.New("securitykey: this key is already registered")
	ErrUnknown    = errors.New("securitykey: this isn't one of the registered keys")
	ErrWrongPIN   = errors.New("securitykey: wrong PIN")
	ErrLocked     = errors.New("securitykey: the key is locked after too many wrong PINs")
	ErrReplug     = errors.New("securitykey: three wrong PINs in a row: take the key out and put it in again")
	ErrNoPIN      = errors.New("securitykey: this key has no PIN yet")
	ErrFewTries   = errors.New("securitykey: too few PIN tries left on this key, so nobody is asked")
	ErrUnfit      = errors.New("securitykey: this key can't do what we need")
	ErrNoKey      = errors.New("securitykey: no security key is plugged in")
)
