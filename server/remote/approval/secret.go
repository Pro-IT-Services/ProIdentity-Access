package approval

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"

	"proidentity/remote/text"
)

// The recording secret of a security key is HMAC-SHA-256 of a salt with a random value that
// never leaves the key.

// Salt goes to the key unchanged, on Windows and Mac. It isn't secret and lies beside what
// is locked. random is new for every item, so the secret of one opens no other. A web page
// can only ask for salts of the form SHA-256("WebAuthn PRF", 0x00, …), so never for ours.
func Salt(random text.Random) (text.Hash, error) { return text.Sum(text.SecretSalt{Random: random}) }

// LockKey turns the secret into the AES-256 key that locks something for one security key.
func LockKey(secret [32]byte, key text.Hash) ([]byte, error) {
	if secret == [32]byte{} {
		return nil, errors.New("approval: no secret")
	}
	info, err := text.Bytes(text.SecretLock{Key: key})
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, secret[:], nil, string(info), 32)
}
