package attest

import (
	"proidentity/remote/approval"
	"proidentity/remote/fido"
)

// Bio is the limit of the Bio Series.
var Bio = bio

// Proof checks only the maker's proof of a registration, also of one for a web page.
func (p Policy) Proof(signed, object []byte) (fido.AuthData, error) {
	o, err := parse(object)
	if err != nil {
		return fido.AuthData{}, err
	}
	d, err := fido.ParseAuthData(o.authData)
	if err == nil {
		_, _, err = p.proof(o, d, approval.Message(o.authData, signed))
	}
	return d, err
}

var Roots, Intermediates = certificates(yubicoRoots), certificates(yubicoIntermediates)
