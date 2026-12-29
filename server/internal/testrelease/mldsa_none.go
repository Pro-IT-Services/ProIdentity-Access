//go:build !go1.27

package testrelease

// Go before 1.27 can't make a signature, and its programs only look at the length.
func signMLDSA65(seed, text []byte) []byte { return make([]byte, 3309) }
