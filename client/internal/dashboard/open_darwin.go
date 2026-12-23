//go:build darwin

package dashboard

import (
	"bytes"
	"fmt"
	"os/exec"
	"time"
)

// openWait is how long OpenWithOS waits for open to say that it failed. It does
// so at once, for example when no program is installed for the address.
const openWait = 3 * time.Second

// OpenWithOS opens target with its default handler through /usr/bin/open (one
// argument, no shell). Targets starting with '-' are refused so open can't
// read them as options. The target must have been validated.
func OpenWithOS(target string) error {
	if target == "" || target[0] == '-' {
		return ErrDashOption
	}
	return startAndCheck(exec.Command("/usr/bin/open", target), openWait)
}

// startAndCheck reports a command that fails within wait. One that takes longer
// goes on by itself.
func startAndCheck(cmd *exec.Cmd, wait time.Duration) error {
	var said bytes.Buffer
	cmd.Stderr = &said
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("open: %w: %s", err, bytes.TrimSpace(said.Bytes()))
		}
	case <-time.After(wait):
	}
	return nil
}
