//go:build !darwin

package main

import "errors"

// UninstallApp is for macOS: Windows has its own place for it.
func (a *App) UninstallApp(_ bool) error {
	return errors.New(tr("err.uninstallInWindows"))
}

func ranForUninstaller([]string) bool { return false }
