//go:build !relsigtest

package proidentity

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"proidentity/internal/testrelease"
	"proidentity/relsig"
)

func TestInstallScriptHasTheReleaseKeyOfTheProgram(t *testing.T) {
	if err := sameKey(installValue("release_key"), installValue("release_key_id"), relsig.Builtin().Release); err != nil {
		t.Error(err)
	}
}

func TestAnotherKeyInTheInstallScriptIsNoticed(t *testing.T) {
	keys, err := testrelease.Keys()
	if err != nil {
		t.Fatal(err)
	}
	k, other := keys["release"], keys["next-release"]
	inPEM := func(k testrelease.Key) string {
		der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(k.Ed25519))
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	if err := sameKey(inPEM(k), k.ID, k.Public()); err != nil {
		t.Error(err)
	}
	for what, err := range map[string]error{
		"another key":            sameKey(inPEM(other), k.ID, k.Public()),
		"another ID":             sameKey(inPEM(k), other.ID, k.Public()),
		"no key":                 sameKey("", "", k.Public()),
		"no key in the program":  sameKey(inPEM(k), k.ID, relsig.Public{}),
		"only a key, without ID": sameKey(inPEM(k), "", relsig.Public{}),
	} {
		if err == nil {
			t.Errorf("not noticed: %s", what)
		}
	}
}
