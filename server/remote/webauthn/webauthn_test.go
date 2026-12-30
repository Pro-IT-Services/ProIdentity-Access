package webauthn_test

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"proidentity/remote/approval"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/webauthn"
)

const page = "https://permits.example.com"

var maker = softkey.NewMaker("Software")

func newKey(page string) *softkey.Key {
	k := softkey.New(maker)
	k.Name, _ = webauthn.Name(page)
	return k
}

func signature(authData, clientData, signature []byte) webauthn.Signature {
	return webauthn.Signature{AuthData: authData, ClientData: clientData, Signature: signature}
}

func TestCheck(t *testing.T) {
	k, sum := newKey(page), sha256.Sum256([]byte("this one"))
	public := k.Record("").Public
	challenge := sum[:]
	client := func(change ...string) []byte {
		return []byte(strings.NewReplacer(change...).Replace(string(softkey.ClientData("webauthn.get", page, challenge))))
	}
	with := func(change func(*softkey.Key)) webauthn.Signature {
		c := *k
		change(&c)
		return signature(c.SignOn(page, challenge))
	}
	good := signature(k.SignOn(page, challenge))
	b, err := good.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := webauthn.Read(b); err != nil || webauthn.Check(page, public, challenge, back) != nil {
		t.Error("a good one:", err)
	}
	spoiled := func(s webauthn.Signature) webauthn.Signature {
		s.Signature = slices.Clone(s.Signature)
		s.Signature[len(s.Signature)-1] ^= 1
		return s
	}
	for name, c := range map[string]struct {
		s    webauthn.Signature
		want error
	}{
		"a new member of the browser":  {signature(k.SignClientData(client(`false}`, `false,"new":"x"}`))), nil},
		"a new key":                    {signature(k.SignClientData(client("webauthn.get", "webauthn.create"))), webauthn.ErrKind},
		"a payment":                    {signature(k.SignClientData(client("webauthn.get", "payment.get"))), webauthn.ErrKind},
		"another text":                 {signature(k.SignOn(page, make([]byte, 32))), webauthn.ErrText},
		"a page below":                 {signature(k.SignOn("https://a.permits.example.com", challenge)), webauthn.ErrPage},
		"another port":                 {signature(k.SignOn(page+":8443", challenge)), webauthn.ErrPage},
		"without https":                {signature(k.SignOn("http://permits.example.com", challenge)), webauthn.ErrPage},
		"in a frame":                   {signature(k.SignClientData(client(`"crossOrigin":false`, `"crossOrigin":true`))), webauthn.ErrPage},
		"in a foreign page":            {signature(k.SignClientData(client(`false}`, `false,"topOrigin":"https://evil.example"}`))), webauthn.ErrPage},
		"a member twice":               {signature(k.SignClientData(client(`{"type"`, `{"type":"webauthn.create","type"`))), webauthn.ErrFormat},
		"something behind it":          {signature(k.SignClientData(append(client(), '{', '}'))), webauthn.ErrFormat},
		"under another name":           {with(func(k *softkey.Key) { k.Name = "example.com" }), approval.ErrName},
		"under our name for approvals": {with(func(k *softkey.Key) { k.Name = approval.Names[0] }), approval.ErrName},
		"without a touch":              {with(func(k *softkey.Key) { k.Flags = 0x04 }), approval.ErrNoTouch},
		"without PIN":                  {with(func(k *softkey.Key) { k.Flags = 0x01 }), approval.ErrNoPIN},
		"a passkey":                    {with(func(k *softkey.Key) { k.Flags = 0x0d }), approval.ErrCopyable},
		"damaged":                      {spoiled(good), approval.ErrSignature},
		"another security key":         {signature(newKey(page).SignOn(page, challenge)), approval.ErrSignature},
		"nothing":                      {webauthn.Signature{}, webauthn.ErrFormat},
	} {
		if err := webauthn.Check(page, public, challenge, c.s); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, expected %v", name, err, c.want)
		}
	}
	if err := webauthn.Check(page, public, nil, signature(k.SignOn(page, nil))); err != webauthn.ErrText {
		t.Error("without a challenge:", err)
	}
	for _, bad := range []string{"", "{}x", `{"auth":"","more":1}`, "0E\x02"} {
		if _, err := webauthn.Read([]byte(bad)); !errors.Is(err, webauthn.ErrFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestName(t *testing.T) {
	for page, want := range map[string]string{"https://permits.example.com": "permits.example.com", "https://permits.example.com:8443": "permits.example.com", "http://localhost:8470": "localhost",
		"permits.example.com": "", "https://permits.example.com/": "", "https://a@permits.example.com": "", "https://": "", "": ""} {
		if got, err := webauthn.Name(page); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", page, got, err)
		}
	}
}
