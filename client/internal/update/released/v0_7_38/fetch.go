package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var errNotNewer = errors.New("the published client is not newer than this one")

// Fetch is the end of fetchManifest in internal/daemon/updater.go of app 0.7.38
// (commit 89e5b1c of the client). Only the package name in front of the names is
// gone, the platform is an argument, so one test covers Windows and Mac, and a
// read error isn't wrapped for other users.
func Fetch(body io.Reader, verify func(*Manifest) error, platform string) (*Manifest, error) {
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&m); err != nil {
		return nil, fmt.Errorf("read update manifest: %w", err)
	}
	// Nothing from the manifest is believed, or shown to anyone, before its
	// signature is checked. Whoever answers this request may be anyone.
	verifyErr := verify(&m)
	if !Newer(m.Version, Version) {
		// Nothing older or equal is ever installed, so a bad signature doesn't
		// matter here (servers may still publish an unsigned manifest from
		// before 0.7.2), but then its version isn't repeated either.
		if verifyErr != nil {
			return &Manifest{}, errNotNewer
		}
		return &m, errNotNewer
	}
	if verifyErr != nil {
		return nil, fmt.Errorf("update rejected: %w", verifyErr)
	}
	if m.Platform != platform {
		return nil, fmt.Errorf("update rejected: built for %s, not %s", m.Platform, platform)
	}
	return &m, nil
}
