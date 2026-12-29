//go:build go1.27

package relsig

import "crypto/mldsa"

func verifyMLDSA65(key, text, sig []byte) bool {
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key)
	return err == nil && mldsa.Verify(pub, text, sig, nil) == nil
}
