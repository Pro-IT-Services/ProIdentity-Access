// Package update says which version runs here and what a management server offers.
//
// Trust model: the daemon runs as LocalSystem / root, so it must never install a
// package just because someone handed it a URL. For every package the release key
// signs a short text (package relsig) with system, version, file name, size and
// SHA-256, so a package is only installed if it is byte-for-byte the one of a
// release, for this system, and newer than what is running.
package update

import (
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
)

// Version is the running build's version, stamped at build time:
//
//	-ldflags "-X wg-client/internal/update.Version=0.7.40"
var Version = "0.0.0-dev"

// BuildDate is the date of the commit this program was built from (RFC 3339),
// stamped like Version. The time of the build would let year-old source look new.
var BuildDate = ""

// UnsignedBuild is "true" in test builds made without a Windows signature
// (build.ps1 -SkipSign). Only those accept an unsigned installer as an update.
var UnsignedBuild = ""

// Feed is latest.json of a management server. The other fields in it are for apps
// before 0.7.40: a version signed with the key they know. This app never looks at
// them, whatever version they name.
//
// Each release is a relsig.Entry. Its url isn't signed, so it may only be a path on
// the same server: any other address would learn who asks for updates.
type Feed struct {
	Releases []json.RawMessage `json:"releases"`
}

// MaxReleases is how many entries of a feed are read. The release build writes no more.
const MaxReleases = 3

// MaxPackageSize bounds downloads (the installers are ~10–60 MB).
const MaxPackageSize = 512 << 20

// CurrentPlatform is the system of the running binary, as the signed texts name it.
func CurrentPlatform() string { return runtime.GOOS + "-" + runtime.GOARCH }

// Newer reports whether version a is greater than b (dotted numeric).
func Newer(a, b string) bool {
	ap, bp := parse(a), parse(b)
	for i := 0; i < len(ap) || i < len(bp); i++ {
		av, bv := 0, 0
		if i < len(ap) {
			av = ap[i]
		}
		if i < len(bp) {
			bv = bp[i]
		}
		if av != bv {
			return av > bv
		}
	}
	return false
}

func parse(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}
