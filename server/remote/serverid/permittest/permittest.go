// Package permittest is the owner of the release key in tests: with keys made for one test, never with a real one.
package permittest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/serverid"
	"proidentity/remote/text"
)

type Owner struct {
	T       testing.TB
	Public  serverid.Keys
	classic ed25519.PrivateKey
	pq      *mldsa.PrivateKey
}

func New(t testing.TB) *Owner {
	t.Helper()
	public, classic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &Owner{t, serverid.Keys{Release: relsig.Public{Ed25519: public, MLDSA65: pq.PublicKey().Bytes()}}, classic, pq}
}

// Sign signs any text as the release key does.
func (o *Owner) Sign(b []byte) *text.Signed {
	o.T.Helper()
	pq, err := o.pq.Sign(rand.Reader, b, nil)
	if err != nil {
		o.T.Fatal(err)
	}
	return &text.Signed{Text: b, PQ: [3309]byte(pq), Classic: ed25519.Sign(o.classic, b)}
}

// Permit is for the server with this main key and the domain example.com, from a day ago on. More changes it before it is signed.
func (o *Owner) Permit(mainKey text.Fingerprint, list uint64, more ...func(*text.PermitServer)) *text.Signed {
	o.T.Helper()
	now, domain := time.Now(), "example.com"
	p := text.PermitServer{Number: uint64(now.Unix()), Kind: serverid.FreeKind, Organisation: "Example Ltd", Domain: &domain, MainKey: mainKey, List: list,
		From: uint64(now.Add(-24 * time.Hour).Unix()), Until: uint64(now.Add(300 * 24 * time.Hour).Unix())}
	for _, f := range more {
		f(&p)
	}
	b, err := text.Bytes(p)
	if err != nil {
		o.T.Fatal(err)
	}
	return o.Sign(b)
}
