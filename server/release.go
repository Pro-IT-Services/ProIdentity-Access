// Package proidentity says which release this source belongs to.
package proidentity

import (
	_ "embed"
	"regexp"
)

// The release build writes version, day and key into the install script, and only
// there. Read from it, they are the same in the package, in Docker and in a build
// by hand. The time of a build would let year-old source look new.
//
//go:embed install-release.sh
var installScript string

var (
	Version = installValue("release_version") // "0.7.40"
	Date    = installValue("release_date")    // "2027-01-15"
)

func installValue(name string) string {
	m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindStringSubmatch(installScript)
	if m == nil {
		return ""
	}
	return m[1]
}
