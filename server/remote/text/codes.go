package text

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"strings"
)

// Sum is the SHA-256 of a text. For a text of the family "key" this is its keys hash.
func Sum(v Labeled) (Hash, error) {
	b, err := Bytes(v)
	return sha256.Sum256(b), err
}

// FingerprintOf returns the fingerprint of a main key. It is longer than other hashes,
// because everything hangs on this key for years.
func FingerprintOf(mainKey Pair) (Fingerprint, error) {
	b, err := Bytes(KeyMain{mainKey})
	return sha512.Sum384(b), err
}

// Crockford's alphabet, without I, L, O and U.
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// ShortCode is what two people compare: 16 characters from the first 10 bytes of h.
func ShortCode(h Hash) string { return code(h[:10]) }

// ListCode is the code over a whole list: 32 characters from 20 bytes.
func ListCode(h Hash) string { return code(h[:20]) }

func code(b []byte) string {
	s := crockford.EncodeToString(b)
	for i := len(s) - 4; i > 0; i -= 4 {
		s = s[:i] + "-" + s[i:]
	}
	return s
}

var typed = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1")

// TypedCode brings a code that somebody typed into the form of ShortCode or ListCode: small
// letters, spaces, missing dashes, and O, I and L for 0 and 1 are fine.
func TypedCode(s string) (string, error) {
	s = typed.Replace(strings.ToUpper(s))
	b, err := crockford.DecodeString(s)
	// Go's decoder ignores line breaks and a letter too many.
	if err != nil || len(b) != 10 && len(b) != 20 || crockford.EncodeToString(b) != s {
		return "", errors.New("this isn't a code")
	}
	return code(b), nil
}
