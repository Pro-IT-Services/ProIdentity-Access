//go:build darwin

package machid

import "testing"

// Only what is possible without a key: the list, and an ID that doesn't exist.
func TestWithoutKey(t *testing.T) {
	d, err := List()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d security keys plugged in", len(d))
	if c, err := Open(1); err == nil {
		c.Close()
		t.Error("opened a device that doesn't exist")
	}
}
