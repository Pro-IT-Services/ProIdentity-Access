// Package attest checks the registration of a security key by the proof of its maker: that
// it is a genuine key of a model on our list, that it can't be copied, and that it was made
// for exactly this request. It needs no connection. Control, app and agent use the same
// check. Whoever keeps the text beside the complete registration can repeat it later.
package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/approval"
	"proidentity/remote/fido"
	"proidentity/remote/text"
	"proidentity/remote/webauthn"
)

var (
	ErrFormat      = errors.New("attest: the registration can't be read")
	ErrNoProof     = errors.New("attest: the key sent no proof of its maker")
	ErrSelfMade    = errors.New("attest: the proof is self-made")
	ErrProofKind   = errors.New("attest: this kind of proof doesn't count")
	ErrProof       = errors.New("attest: the proof doesn't belong to this registration")
	ErrUnlisted    = errors.New("attest: this model isn't on the list")
	ErrWithdrawn   = errors.New("attest: this model is withdrawn")
	ErrMaker       = errors.New("attest: the proof doesn't come from the maker of this model")
	ErrModel       = errors.New("attest: the proof belongs to another model")
	ErrCertificate = errors.New("attest: the certificate in the proof isn't one for security keys")
	ErrOldFirmware = errors.New("attest: the firmware is too old, so the proof of this key can be forged")
	ErrNoFirmware  = errors.New("attest: the certificate doesn't name the firmware, so nobody knows whether it is new enough")
	ErrUnprotected = errors.New("attest: the key doesn't confirm that it always asks for PIN or fingerprint")
	ErrRegistered  = errors.New("attest: this key is already registered")
)

// Policy says which keys count. It is part of the signed program, never a setting of the
// server.
type Policy struct {
	Models []Model
	Makers map[string]Maker
	Now    func() time.Time // the checker's trusted time, as in package link; nil = the computer's clock
}

// ModelID is the model number (AAGUID).
type ModelID [16]byte

func (m ModelID) String() string {
	h := hex.EncodeToString(m[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type Model struct {
	ID          ModelID
	Name        string
	Maker       string
	Old         bool    // sold before the firmware that counts
	MinFirmware [3]byte // instead of the maker's, if it isn't zero
	Withdrawn   Withdrawal
}

// Withdrawal says how long keys of a model still count that are already registered. No key
// of it can be registered any more.
type Withdrawal int

const (
	NotWithdrawn Withdrawal = iota
	In14Days                // time to replace them, because only the proof of new ones can be forged
	AtOnce                  // the keys themselves can be copied, or used without PIN or fingerprint
)

type Maker struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
	Firmware      asn1.ObjectIdentifier // where its certificates name the firmware
	MinFirmware   [3]byte
}

//go:embed roots/yubico-roots.pem
var yubicoRoots []byte

//go:embed roots/yubico-intermediates.pem
var yubicoIntermediates []byte

// Default is the policy of the product.
func Default() Policy {
	return Policy{Models: yubicoModels, Makers: map[string]Maker{"Yubico": {
		Roots:         pool(certificates(yubicoRoots)),
		Intermediates: pool(certificates(yubicoIntermediates)),
		Firmware:      asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 13, 1},
		MinFirmware:   [3]byte{5, 7, 0},
	}}}
}

func pool(list []*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range list {
		p.AddCert(c)
	}
	return p
}

func certificates(b []byte) (out []*x509.Certificate) {
	for {
		var block *pem.Block
		if block, b = pem.Decode(b); block == nil {
			return out
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic(err) // the file is part of the program
		}
		out = append(out, c)
	}
}

func id(s string) ModelID {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil {
		panic(err) // the list is part of the program
	}
	return ModelID(b)
}

func (p Policy) model(id ModelID) (Model, error) {
	for _, m := range p.Models {
		if m.ID == id {
			return m, nil
		}
	}
	return Model{}, fmt.Errorf("%w: %v", ErrUnlisted, id)
}

// Counts says whether a registered key of a model still counts. since is how long ago the
// checker first saw the mark of this very model, in its own running time (package clock),
// added up across restarts. So neither a newer list nor a clock that is set back or forward
// changes anything.
func (p Policy) Counts(id ModelID, since time.Duration) error {
	m, err := p.model(id)
	if err != nil {
		return err
	}
	if m.Withdrawn == NotWithdrawn || m.Withdrawn == In14Days && since < 14*24*time.Hour {
		return nil
	}
	return ErrWithdrawn
}

// Key is an accepted key.
type Key struct {
	approval.Key
	Model    Model
	Firmware string
}

// Check accepts a registration for v, which the caller has built itself. object is all that
// the key has sent. known are the credential IDs of all registered keys.
//
// ErrWithdrawn is the only error that comes with the key: everything else was right. No such
// key can be registered any more. About one that already is, Counts decides.
func (p Policy) Check(v text.ApprovalRegisterKey, object []byte, known [][]byte) (Key, error) {
	b, err := text.Bytes(v)
	if err != nil {
		return Key{}, err
	}
	return p.check(approval.Names[0], v.Person, b, object, known)
}

// CheckPage is Check for a key that a browser has registered on a page of ours (package webauthn).
func (p Policy) CheckPage(page string, challenge, clientData, object []byte, known [][]byte) (Key, error) {
	name, err := webauthn.Name(page)
	if err == nil {
		err = webauthn.CheckClientData(page, webauthn.Create, challenge, clientData)
	}
	if err != nil {
		return Key{}, err
	}
	return p.check(name, "", clientData, object, known)
}

// check: signed is what the key has signed together with its own data.
func (p Policy) check(name, person string, signed, object []byte, known [][]byte) (Key, error) {
	o, err := parse(object)
	if err != nil {
		return Key{}, err
	}
	d, err := fido.ParseAuthData(o.authData)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if err := approval.CheckFlagsFor(name, d); err != nil {
		return Key{}, err
	}
	if !d.Has(fido.Registered) {
		return Key{}, fmt.Errorf("%w: no public key", ErrFormat)
	}
	k := Key{Key: approval.Key{Person: person, Credential: d.Credential, Public: d.Public}}
	if k.Model, k.Firmware, err = p.proof(o, d, approval.Message(o.authData, signed)); err != nil {
		return Key{}, err
	}
	if err := protected(d); err != nil {
		return Key{}, err
	}
	for _, c := range known {
		if bytes.Equal(c, d.Credential) {
			return Key{}, ErrRegistered
		}
	}
	if k.Model.Withdrawn != NotWithdrawn {
		return k, ErrWithdrawn
	}
	return k, nil
}

// maxObject is far more than a real key sends, about 4 KB. Without a limit, certificates with
// huge RSA keys cost seconds of computing time, and anybody can make them.
const maxObject = 16 << 10

type object struct {
	format    string
	statement map[string]cbor.RawMessage
	authData  fido.Bytes
}

// parse accepts exactly three parts. What stood beside them wouldn't be signed. The object
// itself isn't signed either: the same parts in another order are another object for the same
// key. So its bytes are never an ID, and never tell whether a key is already known.
func parse(b []byte) (o object, err error) {
	if len(b) > maxObject {
		return o, fmt.Errorf("%w: %d bytes", ErrFormat, len(b))
	}
	var m map[string]cbor.RawMessage
	if err := fido.Unmarshal(b, &m); err != nil {
		return o, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if len(m) != 3 {
		return o, fmt.Errorf("%w: %d parts", ErrFormat, len(m))
	}
	for name, to := range map[string]any{"fmt": &o.format, "attStmt": &o.statement, "authData": &o.authData} {
		if err := fido.Unmarshal(m[name], to); err != nil {
			return o, fmt.Errorf("%w: %s: %w", ErrFormat, name, err)
		}
	}
	return o, nil
}

// The model number in a certificate (WebAuthn, section 8.2.1).
var modelExtension = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// proof checks that the maker of this model has signed message.
func (p Policy) proof(o object, d fido.AuthData, message []byte) (m Model, firmware string, err error) {
	if o.format == "none" {
		return m, "", ErrNoProof
	}
	if o.format != "packed" { // an old key without PIN, a computer or a phone
		return m, "", fmt.Errorf("%w: %.20q", ErrProofKind, o.format)
	}
	if _, ok := o.statement["x5c"]; !ok {
		return m, "", ErrSelfMade
	}
	var alg int
	var signature fido.Bytes
	var chain []fido.Bytes
	for name, to := range map[string]any{"alg": &alg, "sig": &signature, "x5c": &chain} {
		if err := fido.Unmarshal(o.statement[name], to); err != nil {
			return m, "", fmt.Errorf("%w: %s: %w", ErrFormat, name, err)
		}
	}
	if len(o.statement) != 3 || len(chain) == 0 || len(chain) > 5 {
		return m, "", fmt.Errorf("%w: other parts in the proof", ErrFormat)
	}
	if alg != fido.ES256 {
		return m, "", fmt.Errorf("%w: method %d", ErrProofKind, alg)
	}
	var certs []*x509.Certificate
	for _, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return m, "", fmt.Errorf("%w: %w", ErrCertificate, err)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]

	if m, err = p.model(d.Model); err != nil {
		return m, "", err
	}

	// 1. A root of the maker of this model, not any root we happen to know. Certificates that
	// the key sends along only help to find the way there.
	maker := p.Makers[m.Maker]
	between := maker.Intermediates.Clone()
	for _, c := range certs[1:] {
		between.AddCert(c)
	}
	options := x509.VerifyOptions{Roots: maker.Roots, Intermediates: between, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if p.Now != nil {
		options.CurrentTime = p.Now()
	}
	if _, err := leaf.Verify(options); err != nil {
		return m, "", fmt.Errorf("%w: %w", ErrMaker, err)
	}

	// 2. The same roots also sign certificates for smartcards, which prove something else.
	if !leaf.BasicConstraintsValid || leaf.IsCA || len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.OrganizationalUnit[0] != "Authenticator Attestation" {
		return m, "", ErrCertificate
	}

	// 3. WebAuthn allows a certificate that names no model. We don't: the proof of one model
	// would do for all.
	if model := octets(leaf, modelExtension); !bytes.Equal(model, d.Model[:]) {
		return m, "", ErrModel
	}

	// 4. Exactly this registration.
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return m, "", fmt.Errorf("%w: another kind of key", ErrCertificate)
	}
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return m, "", ErrProof
	}

	// 5. The keys of the maker could be read out of devices with older firmware (Yubico's
	// notice YSA-2024-03), so there even a perfect proof says nothing.
	fw := octets(leaf, maker.Firmware)
	least := p.least(m)
	if len(fw) == 3 {
		firmware = fmt.Sprintf("%d.%d.%d", fw[0], fw[1], fw[2])
	}
	switch {
	case m.Old || firmware != "" && bytes.Compare(fw, least[:]) < 0:
		return m, "", &OldFirmware{m.Name, firmware, version(least), ErrOldFirmware}
	case firmware == "":
		return m, "", &OldFirmware{m.Name, "", version(least), ErrNoFirmware}
	}
	return m, firmware, nil
}

// octets reads an extension that holds nothing but bytes. nil: there is none like that.
func octets(c *x509.Certificate, name asn1.ObjectIdentifier) (b []byte) {
	for _, e := range c.Extensions {
		if e.Id.Equal(name) {
			if rest, err := asn1.Unmarshal(e.Value, &b); err != nil || len(rest) != 0 {
				return nil
			}
		}
	}
	return b
}

// protected reads what the key says about itself, and only here signed by its maker.
func protected(d fido.AuthData) error {
	var level int
	for name, value := range d.Extensions {
		var err error
		switch name {
		case "credProtect":
			err = fido.Unmarshal(value, &level)
		case "hmac-secret":
			// "yes" is no proof, and Windows may leave the question out. What counts is the
			// first signature with a secret (approval.Check).
			var ignored bool
			err = fido.Unmarshal(value, &ignored)
		default:
			return fmt.Errorf("%w: %.20q", approval.ErrUnexpected, name)
		}
		if err != nil {
			return fmt.Errorf("%w: %s", ErrFormat, name)
		}
	}
	if level != 3 {
		return ErrUnprotected
	}
	return nil
}
