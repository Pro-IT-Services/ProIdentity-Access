//go:build !darwin

package remote

// awake: only macOS slows down programs without a window in sight.
func awake() func() { return func() {} }
