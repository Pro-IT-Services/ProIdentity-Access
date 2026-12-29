//go:build relsigtest

package relsig

import "testing"

func TestTestKeysWithTheTag(t *testing.T) {
	if _, err := Builtin().Check(ServerRelease, "linux-amd64", file(t, "server.txt"), string(file(t, "server.sig"))); err != nil {
		t.Fatal(err)
	}
}
