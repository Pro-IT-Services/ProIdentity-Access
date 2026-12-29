//go:build !windows && !darwin

package remote

import "errors"

func AgentHere() bool { return true }

func InstallAgent(string, string, Fetch) error { return errors.New("not on this system") }
