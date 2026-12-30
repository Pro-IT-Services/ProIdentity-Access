// Package softkey is a security key made of software, with its maker, only for tests and for test
// machines with the build tag softkey (TestOnlyInTests). It is written apart from the code that checks its answers.
//
// It has no PIN of its own and no USB side: whoever calls it is the person who types the PIN
// and touches the key.
package softkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/approval"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Key is a key with one registration. A test may change its fields to spoil one thing.
type Key struct {
	Name    string // it is registered under
	Model   [16]byte
	Proof   func(message []byte) (format string, statement any)
	Flags   byte           // of everything it signs
	Outputs map[string]any // what it says about itself when it is registered

	Credential []byte
	private    *ecdsa.PrivateKey
	random     []byte // for the recording secret
}

// New is a key that m.Policy accepts.
func New(m *Maker) *Key {
	k := &Key{Name: approval.Names[0], Model: Model, Proof: m.Factory(Model, Firmware, nil).Prove, Flags: 0x05,
		Outputs: map[string]any{"credProtect": 3, "hmac-secret": true}, Credential: make([]byte, 48), private: newKey(), random: make([]byte, 32)}
	rand.Read(k.Credential)
	rand.Read(k.random)
	return k
}

// Record is what a checker stores for the key once it is registered and confirmed.
func (k *Key) Record(person string) approval.Key {
	return approval.Key{Person: person, Credential: k.Credential, Public: must(sign.P256Of(k.private.Public()))}
}

// Register gives the complete registration, as Windows or our Mac client hand it over.
func (k *Key) Register(v text.ApprovalRegisterKey) []byte { return k.register(must(text.Bytes(v))) }

func (k *Key) register(signed []byte) []byte {
	point := must(k.private.PublicKey.Bytes())
	cose := Encode(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	tail := binary.BigEndian.AppendUint16(k.Model[:], uint16(len(k.Credential)))
	tail = append(append(tail, k.Credential...), cose...)
	data := k.authData(k.Flags|0x40, tail, k.Outputs)
	format, statement := k.Proof(message(data, signed))
	return Encode(map[string]any{"fmt": format, "attStmt": statement, "authData": data})
}

// RegisterOn is what a browser gives after a registration on a web page (https://permits.example.com). The key's Name is that of the page.
func (k *Key) RegisterOn(page string, challenge []byte) (clientData, object []byte) {
	clientData = ClientData("webauthn.create", page, challenge)
	return clientData, k.register(clientData)
}

// SignOn is what a browser gives after a touch on a web page.
func (k *Key) SignOn(page string, challenge []byte) (authData, clientData, signature []byte) {
	return k.SignClientData(ClientData("webauthn.get", page, challenge))
}

// SignClientData signs whatever a browser may have written.
func (k *Key) SignClientData(clientData []byte) (authData, same, signature []byte) {
	data := k.authData(k.Flags, nil, nil)
	return data, clientData, signWith(k.private, message(data, clientData))
}

// ClientData is written by the browser, not by the page.
func ClientData(kind, page string, challenge []byte) []byte {
	return fmt.Appendf(nil, `{"type":"%s","challenge":"%s","origin":"%s","crossOrigin":false}`, kind, base64.RawURLEncoding.EncodeToString(challenge), page)
}

// Sign approves v. With a salt it also gives the recording secret.
func (k *Key) Sign(v text.Approval, salt []byte) (s approval.Signature, secret []byte) {
	var outputs map[string]any
	if salt != nil {
		m := hmac.New(sha256.New, k.random)
		m.Write(salt)
		secret = m.Sum(nil)
		onTheWay := make([]byte, 48) // the real one is encrypted for the app
		rand.Read(onTheWay)
		outputs = map[string]any{"hmac-secret": onTheWay}
	}
	return k.SignBytes(must(text.Bytes(v)), k.Flags, nil, outputs), secret
}

// SignBytes signs anything, also what a good key never sends.
func (k *Key) SignBytes(b []byte, flags byte, tail []byte, outputs map[string]any) approval.Signature {
	data := k.authData(flags, tail, outputs)
	record := k.Record("")
	return approval.Signature{Key: must(record.ID()), AuthData: data, Signature: signWith(k.private, message(data, b))}
}

func (k *Key) authData(flags byte, tail []byte, outputs map[string]any) []byte {
	name := sha256.Sum256([]byte(k.Name))
	if outputs != nil {
		flags |= 0x80
		tail = append(tail, Encode(outputs)...)
	}
	return append(append(name[:], flags, 0, 0, 0, 7), tail...)
}

func message(authData, b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(append([]byte{}, authData...), sum[:]...)
}

// Encode writes CBOR in the form that security keys use.
func Encode(v any) []byte { return must(must(cbor.CTAP2EncOptions().EncMode()).Marshal(v)) }

func newKey() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

func signWith(k *ecdsa.PrivateKey, message []byte) []byte {
	sum := sha256.Sum256(message)
	return must(ecdsa.SignASN1(rand.Reader, k, sum[:]))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
