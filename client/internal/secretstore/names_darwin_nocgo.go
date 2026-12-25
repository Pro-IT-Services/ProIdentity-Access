//go:build darwin && !cgo

package secretstore

import "errors"

// The app itself is always built with cgo.
func names() ([]string, error) { return nil, errors.New("listing secrets needs cgo") }
