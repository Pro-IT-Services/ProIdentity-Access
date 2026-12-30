package access

import "time"

// SetNow moves the clock of the one-time values. The function it returns puts it back.
func SetNow(f func() time.Duration) (back func()) {
	old := now
	now = f
	return func() { now = old }
}

// SetWall does the same for the time of day.
func SetWall(f func() time.Time) (back func()) {
	old := wall
	wall = f
	return func() { wall = old }
}

var SameName = sameName
