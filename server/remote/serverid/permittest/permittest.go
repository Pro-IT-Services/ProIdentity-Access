// Package permittest is whoever gives permits in tests, with the release key or on the page for permits: with keys made for one test, never with a
// real one.
package permittest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"proidentity/remote/relsig"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/serverid"
	"proidentity/remote/text"
	"proidentity/remote/webauthn"
)

type Owner struct {
	T       testing.TB
	Public  serverid.Keys
	classic ed25519.PrivateKey
	pq      *mldsa.PrivateKey
	page    *Page // signs instead
}

// Both ways in which a permit is signed: with the release key, and on the owner's page for permits.
func Both(t testing.TB) map[string]*Owner {
	p := NewPage(t, "https://permits.example.com")
	return map[string]*Owner{"with the release key": New(t), "on the page": {T: t, Public: serverid.Keys{Own: []serverid.PageKey{p.Public}}, page: p}}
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
	return &Owner{T: t, Public: serverid.Keys{Release: relsig.Public{Ed25519: public, MLDSA65: pq.PublicKey().Bytes()}}, classic: classic, pq: pq}
}

// Sign signs any text as the release key does.
func (o *Owner) Sign(b []byte) *text.Signed {
	o.T.Helper()
	if o.page != nil {
		return o.page.Sign(b)
	}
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

// Page is the owner's page for permits in tests: a security key made of software, and the machine's half.
type Page struct {
	T      testing.TB
	Public serverid.PageKey
	Key    *softkey.Key
	PQ     *mldsa.PrivateKey
}

func NewPage(t testing.TB, page string) *Page {
	t.Helper()
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	k := softkey.New(softkey.NewMaker("Software"))
	if k.Name, err = webauthn.Name(page); err != nil {
		t.Fatal(err)
	}
	return &Page{t, serverid.PageKey{Page: page, Keys: text.Pair{PQ: [1952]byte(pq.PublicKey().Bytes()), Classic: k.Record("").Public}}, k, pq}
}

// Sign signs any text as a permit is signed there.
func (p *Page) Sign(b []byte) *text.Signed {
	p.T.Helper()
	sum := sha256.Sum256(b)
	var s webauthn.Signature
	s.AuthData, s.ClientData, s.Signature = p.Key.SignOn(p.Public.Page, sum[:])
	return p.With(b, s)
}

// With puts a signature of the security key under a text, together with the machine's half.
func (p *Page) With(b []byte, s webauthn.Signature) *text.Signed {
	p.T.Helper()
	pq, e1 := p.PQ.Sign(rand.Reader, b, nil)
	classic, e2 := s.Bytes()
	if err := errors.Join(e1, e2); err != nil {
		p.T.Fatal(err)
	}
	return &text.Signed{Text: b, PQ: [3309]byte(pq), Classic: classic}
}
