package link

import (
	"crypto/tls"
	_ "unsafe" // for go:linkname
)

// Go lets nobody choose the cipher of TLS 1.3 and prefers AES with 128 bits, but our rules
// ask for 256. These two lists are the only way to change the order. Go keeps them
// reachable on purpose (go.dev/issue/67401), but gives no promise, so Client and Server
// look at the result of every connection and refuse a cipher with 128 bits.
//
// It applies to the whole program. The weaker cipher stays in the list, so connections to
// other companies' servers still work.

//go:linkname withAES crypto/tls.defaultCipherSuitesTLS13
var withAES []uint16

//go:linkname withoutAES crypto/tls.defaultCipherSuitesTLS13NoAES
var withoutAES []uint16

func init() {
	withAES = []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256}
	// For processors without AES instructions, where ChaCha20 is faster and AES in software
	// would be open to timing attacks.
	withoutAES = []uint16{tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256}
}

func strongCipher(id uint16) bool {
	return id == tls.TLS_AES_256_GCM_SHA384 || id == tls.TLS_CHACHA20_POLY1305_SHA256
}
