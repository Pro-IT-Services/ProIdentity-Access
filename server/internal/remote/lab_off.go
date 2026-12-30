//go:build linux && !lab

package remote

import (
	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones"
)

// Only builds with the tag lab can switch remote management on by a command.
const labBuild = false

var labWords []string

// phonesWith is ProIdentity itself.
func phonesWith(_ string, a pushauth.Account) (phoneService, error) {
	return phones.New(pushauth.Here().Client(a)), nil
}

func (c *Control) lab([]string) (string, int) { return "ERROR: unknown command", 2 }
