//go:build remote

package main

import "testing"

// The X of the window asks before it takes a connection away, and what ends the app isn't held up.
func TestLeaving(t *testing.T) {
	for _, c := range []struct {
		quits         bool
		connections   int
		stays         bool
		asked, hidden int
	}{
		{false, 0, true, 0, 1},
		{false, 2, true, 2, 0},
		{true, 2, false, 0, 0},
	} {
		asked, hidden := 0, 0
		if stays := leaving(c.quits, c.connections, func(n int) { asked = n }, func() { hidden++ }); stays != c.stays || asked != c.asked || hidden != c.hidden {
			t.Errorf("%+v: stays %v, asked about %d, hidden %d", c, stays, asked, hidden)
		}
	}
}
