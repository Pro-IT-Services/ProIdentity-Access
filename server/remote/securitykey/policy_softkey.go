//go:build softkey

package securitykey

import (
	"proidentity/remote/attest"
	"proidentity/remote/securitykey/softkey"
)

// Policy also accepts software keys, which everybody can make. Only for test machines: no release
// may be built with the tag softkey (tools/remotecheck, K16).
func Policy() attest.Policy {
	p, soft := attest.Default(), softkey.Shared().Policy()
	p.Models = append(soft.Models, p.Models...)
	for name, m := range soft.Makers {
		p.Makers[name] = m
	}
	return p
}
