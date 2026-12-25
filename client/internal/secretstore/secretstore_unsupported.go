//go:build !windows && !darwin && !linux

package secretstore

import "fmt"

func put(name string, value []byte) error {
	return fmt.Errorf("secure secret storage is not supported on this platform")
}

func get(name string) ([]byte, error) {
	return nil, ErrNotFound
}

func remove(name string) error {
	return nil
}

func names() ([]string, error) { return nil, nil }
