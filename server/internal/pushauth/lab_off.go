//go:build !lab

package pushauth

import "encoding/json"

// pinnedRoots are ProIdentity's own.
func pinnedRoots() (roots []Root, err error) { return roots, json.Unmarshal(rootsFile, &roots) }
