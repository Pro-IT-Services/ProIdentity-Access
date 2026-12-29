package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"proidentity/internal/model"
)

// A passkey from its registration to a sign-in, with the bytes a browser sends. What it
// depends on is the library that reads CBOR (fxamacker/cbor), which comes in only through
// go-webauthn: run this after every change of its version.
func TestPasskeyFromRegistrationToSignIn(t *testing.T) {
	const name, origin = "vpn.example.test", "https://vpn.example.test"
	wa, err := NewWebAuthn(name, "Test", origin)
	if err != nil {
		t.Fatal(err)
	}
	user := &WebAuthnUser{User: &model.User{ID: "5f0c2a5e-6b1d-4a53-9a2e-0d8f6c1b7e44", Username: "ann"}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := bytes.Repeat([]byte{7}, 48)
	point, _ := key.PublicKey.ECDH()
	x, y := point.Bytes()[1:33], point.Bytes()[33:]
	// EC2, ES256, P-256, x, y in the order security keys use.
	cose := append(append(append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x...), 0x22, 0x58, 0x20), y...)

	b64 := base64.RawURLEncoding.EncodeToString
	rp := sha256.Sum256([]byte(name))
	authData := func(flags byte, count uint32, tail []byte) []byte {
		return append(binary.BigEndian.AppendUint32(append(rp[:], flags), count), tail...)
	}
	client := func(kind, challenge string) []byte {
		b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin})
		return b
	}
	request := func(response map[string]string) *http.Request {
		b, _ := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": response})
		return httptest.NewRequest("POST", "/", bytes.NewReader(b))
	}
	session := func(sd *webauthn.SessionData) webauthn.SessionData {
		b, err := MarshalSession(sd)
		if err != nil {
			t.Fatal(err)
		}
		back, err := UnmarshalSession(b)
		if err != nil {
			t.Fatal(err)
		}
		return *back
	}

	creation, sd, err := wa.BeginRegistration(user, webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}))
	if err != nil {
		t.Fatal(err)
	}
	registration := authData(0x45, 0, append(append(make([]byte, 16), 0, byte(len(id))), append(append([]byte{}, id...), cose...)...))
	// {"fmt": "none", "attStmt": {}, "authData": …}
	parts := append(append([]byte("\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"), byte(len(registration))), registration...)
	register := func(object []byte) (*webauthn.Credential, error) {
		return wa.FinishRegistration(user, session(sd), request(map[string]string{
			"attestationObject": b64(object), "clientDataJSON": b64(client("webauthn.create", creation.Response.Challenge.String()))}))
	}
	for what, object := range map[string][]byte{
		"a member twice": append([]byte("\xa4\x63fmt\x64none"), parts...),
		"open length":    append(append([]byte{0xbf}, parts...), 0xff),
		"cut off":        append([]byte{0xa3}, parts[:len(parts)-1]...),
	} {
		if _, err := register(object); err == nil {
			t.Errorf("registered: %s", what)
		}
	}
	cred, err := register(append([]byte{0xa3}, parts...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cred.ID, id) || !bytes.Equal(cred.PublicKey, cose) {
		t.Fatalf("stored other bytes than the key has sent: %x", cred.PublicKey)
	}

	user.Passkeys = []*model.Passkey{{CredentialID: cred.ID, PublicKey: cred.PublicKey}}
	assertion, sd, err := wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(flags byte) error {
		data, c := authData(flags, 1, nil), client("webauthn.get", assertion.Response.Challenge.String())
		clientHash := sha256.Sum256(c)
		digest := sha256.Sum256(append(append([]byte{}, data...), clientHash[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		_, err = wa.FinishLogin(user, session(sd), request(map[string]string{"authenticatorData": b64(data), "clientDataJSON": b64(c), "signature": b64(sig)}))
		return err
	}
	if err := signIn(0x05); err != nil {
		t.Error(err)
	}
	if signIn(0x01) == nil {
		t.Error("signed in without PIN or fingerprint")
	}
}
