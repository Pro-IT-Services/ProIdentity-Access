package approval

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Whoever confirms with the 6-digit code from the phone signs with a key that the app has made on this computer. Everybody checks this signature
// like that of a security key. Only the server sees the code, so without the server's help this key alone opens nothing.

// Computer is such a key.
type Computer struct {
	Person string // user ID
	text.AccessComputer
}

func (c Computer) ID() (text.Hash, error) {
	return text.Sum(text.KeyComputer{Key: c.Key, HPKE: c.HPKE})
}

// ComputerSignature is what it gives. The text isn't part of it.
type ComputerSignature struct {
	Computer  text.Hash // its ID
	Signature []byte
}

func withCode(v text.Approval, id text.Hash) ([]byte, error) {
	b, err := text.Bytes(v)
	if err == nil {
		b, err = text.Bytes(text.ApprovalWithCode{Computer: id, Text: sha256.Sum256(b)})
	}
	return b, err
}

// SignOnComputer signs v with the private half of c.
func SignOnComputer(private *ecdsa.PrivateKey, c text.AccessComputer, v text.Approval) (s ComputerSignature, err error) {
	if s.Computer, err = (Computer{AccessComputer: c}).ID(); err != nil {
		return s, err
	}
	b, err := withCode(v, s.Computer)
	if err != nil {
		return s, err
	}
	digest := sha256.Sum256(b)
	s.Signature, err = ecdsa.SignASN1(rand.Reader, private, digest[:])
	return s, err
}

// CheckComputer says whose computer has signed exactly v. As with Check, whoever acts on it needs OneTime.Use as well.
func CheckComputer(list []Computer, v text.Approval, s ComputerSignature) (Computer, error) {
	if err := checkValues(v); err != nil {
		return Computer{}, err
	}
	for _, c := range list {
		if id, err := c.ID(); err != nil || id != s.Computer {
			continue
		}
		b, err := withCode(v, s.Computer)
		if err != nil {
			return Computer{}, err
		}
		public, err := sign.ParseP256(c.Key)
		if err != nil {
			return Computer{}, err
		}
		if digest := sha256.Sum256(b); !ecdsa.VerifyASN1(public, digest[:], s.Signature) {
			return Computer{}, ErrSignature
		}
		return c, nil
	}
	return Computer{}, ErrUnknownKey
}
