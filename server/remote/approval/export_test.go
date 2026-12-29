package approval

import (
	"crypto/rand"
	"reflect"
	"testing"
	"time"

	"proidentity/remote/clock"
	"proidentity/remote/text"
)

// Sleep lets the clock of this package run on by d, like a computer that wakes up.
func Sleep(t *testing.T, d time.Duration) {
	before := running
	running = func() time.Duration { return before() + d }
	t.Cleanup(func() { running = clock.Now })
}

// NewValue is for texts that needn't be open. A program gets its values only from Open.
func NewValue() (v text.OneTimeValue) {
	rand.Read(v.Random[:])
	return v
}

// CountsSleep tells whether outside of tests this package uses package clock.
func CountsSleep() bool {
	return reflect.ValueOf(running).Pointer() == reflect.ValueOf(clock.Now).Pointer()
}
