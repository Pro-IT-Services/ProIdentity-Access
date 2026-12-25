//go:build !darwin && !windows

package main

import "errors"

// UninstallApp is for macOS and Windows.
func (a *App) UninstallApp(_ bool) error {
	return errors.New(tr("err.uninstallInWindows"))
}

func ranForUninstaller([]string) bool { return false }
