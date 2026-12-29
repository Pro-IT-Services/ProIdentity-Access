//go:build !softkey

package remote

import (
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/machid"
)

// openKey: macOS has no window for our keys, so the page asks for the PIN.
func openKey(s *Service) securitykey.Token {
	return machid.Token{Which: s.which, AskPIN: s.askPIN, Touch: s.blink}
}
