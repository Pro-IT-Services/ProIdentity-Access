//go:build !windows && !darwin

package remote

import (
	"errors"
	"os"
)

func StartDesktop() (*DesktopHelper, error) { return startHelper("") }

func openHeld(path string) (*os.File, error) { return os.Open(path) }

func startHelper(string) (*DesktopHelper, error) { return nil, errors.New("this system has no RDP helper") }
