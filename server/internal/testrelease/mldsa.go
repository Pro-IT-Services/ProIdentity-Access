//go:build go1.27

package testrelease

import (
	"crypto/mldsa"
	"crypto/rand"
)

func signMLDSA65(seed, text []byte) []byte {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err) // the seeds are fixed
	}
	sig, err := key.Sign(rand.Reader, text, nil)
	if err != nil {
		panic(err)
	}
	return sig
}
