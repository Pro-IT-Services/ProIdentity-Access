//go:build linux && !lab

package remote

import "proidentity/internal/remote/phones"

// Only builds with the tag lab can switch remote management on by a command.
const labBuild = false

var labWords []string

// phonesWith is ProIdentity itself.
func phonesWith(_, key string) (phoneService, error) { return phones.New(key) }

func (c *Control) lab([]string) (string, int) { return "ERROR: unknown command", 2 }
