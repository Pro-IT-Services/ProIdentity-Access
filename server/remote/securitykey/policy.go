//go:build !softkey

package securitykey

import "proidentity/remote/attest"

// Policy says which security keys count. Control, app and device use this one.
func Policy() attest.Policy { return attest.Default() }
