package softkey

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"proidentity/remote/attest"
)

// Model is an invented model, and Firmware is new enough for it.
var (
	Model    = [16]byte([]byte("software key no1"))
	Firmware = []byte{5, 7, 4}
)

var firmwareExtension = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 13, 1}

// Maker is the maker of software keys.
type Maker struct {
	Root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func NewMaker(name string) *Maker {
	k := newKey()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, PublicKey: k.Public()}
	return &Maker{certificate(c, c, k), k}
}

// Policy accepts the keys of this maker and nothing else.
func (m *Maker) Policy() attest.Policy {
	roots := x509.NewCertPool()
	roots.AddCert(m.Root)
	return attest.Policy{
		Models: []attest.Model{{ID: Model, Name: "Software key", Maker: "Software"}},
		Makers: map[string]attest.Maker{"Software": {Roots: roots, Intermediates: x509.NewCertPool(), Firmware: firmwareExtension, MinFirmware: [3]byte{5, 7, 0}}},
	}
}

// Factory is a certificate with its key, as they lie in many real keys.
type Factory struct {
	Chain []*x509.Certificate
	key   *ecdsa.PrivateKey
}

// Factory makes the certificate for a model. change may spoil it.
func (m *Maker) Factory(model [16]byte, firmware []byte, change func(*x509.Certificate)) *Factory {
	k, c := newKey(), template(model, firmware)
	if change != nil {
		change(c)
	}
	if c.PublicKey == nil {
		c.PublicKey = k.Public()
	}
	return &Factory{[]*x509.Certificate{certificate(c, m.Root, m.key)}, k}
}

// Under is what somebody can make who has taken the key out of one device.
func (f *Factory) Under(model [16]byte, firmware []byte) *Factory {
	k, c := newKey(), template(model, firmware)
	c.PublicKey = k.Public()
	return &Factory{append([]*x509.Certificate{certificate(c, f.Chain[0], f.key)}, f.Chain...), k}
}

func template(model [16]byte, firmware []byte) *x509.Certificate {
	extensions := []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: must(asn1.Marshal(model[:]))}}
	if firmware != nil {
		extensions = append(extensions, pkix.Extension{Id: firmwareExtension, Value: must(asn1.Marshal(firmware))})
	}
	return &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		Subject:               pkix.Name{Country: []string{"SE"}, Organization: []string{"Software"}, OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "Software key"},
		BasicConstraintsValid: true, ExtraExtensions: extensions}
}

// Prove is the maker's proof under a registration.
func (f *Factory) Prove(message []byte) (string, any) {
	var chain [][]byte
	for _, c := range f.Chain {
		chain = append(chain, c.Raw)
	}
	return "packed", map[string]any{"alg": -7, "sig": signWith(f.key, message), "x5c": chain}
}

func certificate(c, parent *x509.Certificate, by *ecdsa.PrivateKey) *x509.Certificate {
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, c, parent, c.PublicKey, by))))
}
