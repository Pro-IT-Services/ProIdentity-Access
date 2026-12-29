//go:build !windows

package remote

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// signedBy asks macOS' own tool, which also looks whether the signature is valid. Only with an identity that Apple knows somebody has signed.
func signedBy(f *os.File) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R=anchor apple generic", "--", f.Name()).Run(); err != nil {
		return "", err
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-d", "--verbose=2", "--", f.Name()).CombinedOutput()
	for line := range bytes.Lines(out) {
		if by, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("Authority=")); ok {
			return string(by), err
		}
	}
	return "", errors.Join(err, errors.New("nobody has signed it"))
}
