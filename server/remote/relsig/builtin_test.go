//go:build !relsigtest

package relsig

import "testing"

func TestTestKeysNeedTheTag(t *testing.T) {
	release, offline, _, _ := testKeys(t)
	k := Builtin()
	if k.Release.ID() == release.ID || k.Offline.ID() == offline.ID {
		t.Fatal("a test key is built in")
	}
	if _, err := k.Check(ServerRelease, "linux-amd64", file(t, "server.txt"), string(file(t, "server.sig"))); err == nil {
		t.Fatal("a release signed with the test key was accepted")
	}
}
