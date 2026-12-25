//go:build darwin && cgo

package secretstore

import "testing"

func TestKeychainAccounts(t *testing.T) {
	if got, err := keychainAccounts("ProIdentity test, no such service"); len(got) > 0 || err != nil {
		t.Fatalf("items of a service that doesn't exist: %q, %v", got, err)
	}
}
