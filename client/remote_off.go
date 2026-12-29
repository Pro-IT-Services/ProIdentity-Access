//go:build !remote

package main

import "github.com/wailsapp/wails/v2/pkg/options"

// remotePart is what normal builds have instead of remote management: nothing. See
// remote_on.go.
type remotePart struct{}

func (remotePart) signedOut() {}

func ranForRemote([]string) bool { return false }

func withRemote(_ *App, o *options.App) *options.App { return o }
