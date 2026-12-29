package reach

import (
	"testing"
	"time"
)

// Quiet makes the time shorter after which a session without pictures ends.
func Quiet(t *testing.T, d time.Duration) {
	before := quiet
	quiet = d
	t.Cleanup(func() { quiet = before })
}
