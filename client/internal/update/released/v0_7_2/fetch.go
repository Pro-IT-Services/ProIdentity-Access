package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var errNotNewer = errors.New("the published client is not newer than this one")

// Fetch is the end of fetchManifest in internal/daemon/updater.go of app 0.7.2
// (commit a656ca7 of the client). Only the package name in front of the names is
// gone, and the platform is an argument, so one test covers Windows and Mac.
func Fetch(body io.Reader, verify func(*Manifest) error, platform string) (*Manifest, error) {
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&m); err != nil {
		return nil, fmt.Errorf("read update manifest: %w", err)
	}
	// Nothing older or equal is ever installed, so it needn't be verified
	// (servers may still publish an unsigned manifest from before 0.7.2).
	if !Newer(m.Version, Version) {
		return &m, errNotNewer
	}
	if err := verify(&m); err != nil {
		return nil, fmt.Errorf("update rejected: %w", err)
	}
	if m.Platform != platform {
		return nil, fmt.Errorf("update rejected: built for %s, not %s", m.Platform, platform)
	}
	return &m, nil
}
