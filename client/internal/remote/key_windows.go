//go:build !softkey

package remote

import (
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/winkey"
)

// openKey: Windows shows its own window and asks for the PIN itself. nil: this Windows is too old.
func openKey(*Service) securitykey.Token {
	k, err := winkey.Open()
	if err != nil {
		return nil
	}
	return k
}
