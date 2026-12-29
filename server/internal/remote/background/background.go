// Package background runs the work of remote management inside the VPN server. A panic there
// would end the server and with it every VPN connection. So nothing in internal/remote starts
// a goroutine by itself: background_test.go refuses it.
package background

import (
	"fmt"
	"log"
	"runtime/debug"
)

// Group is a part of the work. Failed hears of a panic, once the goroutine has ended.
type Group struct {
	Failed func(name, reason string)
}

func (g Group) Go(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("ERROR: remote management, %s: %v\n%s", name, r, debug.Stack())
				g.Failed(name, fmt.Sprint(r))
			}
		}()
		fn()
	}()
}
