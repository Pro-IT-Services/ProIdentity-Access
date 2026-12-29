package clock

import (
	"testing"
	"time"
)

// Whether it counts sleep can only be seen on a computer that sleeps. This prints the
// clock, so it can be compared with the time since the start of the computer.
func TestNow(t *testing.T) {
	a, start := Now(), time.Now()
	time.Sleep(200 * time.Millisecond)
	if d := Now() - a - time.Since(start); d < -20*time.Millisecond || d > 20*time.Millisecond {
		t.Fatalf("runs differently from Go's clock: %v", d)
	}
	t.Logf("time since the start, with sleep: %v", Now().Round(time.Second))
}
