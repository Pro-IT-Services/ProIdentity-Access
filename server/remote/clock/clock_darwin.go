package clock

import (
	"time"

	"golang.org/x/sys/unix"
)

// Apple's CLOCK_MONOTONIC_RAW is mach_continuous_time. Its CLOCK_MONOTONIC is calculated
// from the date and follows its corrections: after 16 days it was a second off.
func now() time.Duration {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &t); err != nil {
		panic(err)
	}
	return time.Duration(t.Nano())
}
