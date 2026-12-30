//go:build lab

package pushauth

import (
	"encoding/json"
	"os"
)

// pinnedRoots on a test machine: those of the stand-in, if PROIDENTITY_PUSH_STANDIN names the file that it writes
// (internal/remote/phones/standin/serve). No release has this file (K16).
func pinnedRoots() (roots []Root, err error) {
	file := os.Getenv("PROIDENTITY_PUSH_STANDIN")
	if file == "" {
		return roots, json.Unmarshal(rootsFile, &roots)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var at struct {
		Roots []Root `json:"roots"`
	}
	return at.Roots, json.Unmarshal(b, &at)
}
