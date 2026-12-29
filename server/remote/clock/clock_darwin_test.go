package clock

import (
	"testing"
	"time"
)

// A clock calculated from the date has only whole microseconds on a Mac, the real running
// time has finer steps.
func TestNotFromTheDate(t *testing.T) {
	for range 1000 {
		if Now()%time.Microsecond != 0 {
			return
		}
	}
	t.Error("this clock is calculated from the date")
}
