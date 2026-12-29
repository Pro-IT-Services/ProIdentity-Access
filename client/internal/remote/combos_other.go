//go:build !windows

package remote

// keyboard: macOS gives such combinations only to a program that may control the whole computer. What it
// doesn't keep, the page gets anyway.
var keyboard *combos
