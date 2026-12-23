//go:build !windows && !darwin

package dashboard

import "errors"

// OpenWithOS is not supported on this platform.
func OpenWithOS(target string) error {
	return errors.New("opening programs is not supported on this platform")
}
