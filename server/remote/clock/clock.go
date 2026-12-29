// Package clock measures running time that also counts sleep. Go's own doesn't on Linux
// and Mac, so a limit of 15 seconds could last a night there.
package clock

import "time"

// Now is the time since some fixed moment, usually the start of the computer. Only
// differences mean something. Nobody can set this clock.
func Now() time.Duration { return now() }
