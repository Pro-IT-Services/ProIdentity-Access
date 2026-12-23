//go:build darwin

package secretstore

import (
	"os/exec"
	"strings"
)

var loginKeychain = keychain{run: func(stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command("/usr/bin/security", args...)
	cmd.Stdin = strings.NewReader(stdin)
	if stdin != "" {
		return cmd.CombinedOutput() // for the error message
	}
	return cmd.Output()
}}

func put(name string, value []byte) error { return loginKeychain.put(name, value) }

func get(name string) ([]byte, error) { return loginKeychain.get(name) }

func remove(name string) error {
	loginKeychain.delete(name)
	return nil
}
