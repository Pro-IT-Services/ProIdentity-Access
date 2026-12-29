//go:build !go1.27

package relsig

const checksMLDSA = false

// signMLDSA65 returns something of the right length: nothing here can make a signature
// or look into one.
func signMLDSA65(seed, text []byte) []byte { return make([]byte, 3309) }
