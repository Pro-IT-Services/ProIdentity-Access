package main

import (
	"context"
	"sync/atomic"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// quitting is set when the app is to end, and not only its window: for Wails the X of the window can
// be the same. See remote_on.go.
var quitting atomic.Bool

func quit(ctx context.Context) {
	quitting.Store(true)
	runtime.Quit(ctx)
}
