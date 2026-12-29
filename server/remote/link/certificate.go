package link

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

type Role string

const (
	App     Role = "app"
	Agent   Role = "agent"
	Relay   Role = "relay"
	Control Role = "control"
	Scan    Role = "scan"
)

// Identity is what a certificate is for: exactly one role and one random ID.
type Identity struct {
	Role Role
	ID   text.ID
}

const scheme = "proidentity-remote://"

func (i Identity) String() string { return scheme + string(i.Role) + "/" + i.ID.String() }

func parseIdentity(s string) (Identity, error) {
	rest, ok := strings.CutPrefix(s, scheme)
	role, id, _ := strings.Cut(rest, "/")
	i := Identity{Role: Role(role)}
	var err error
	if i.ID, err = text.ParseID(id); err != nil || !ok {
		return Identity{}, errors.New("certificate holds no identity")
	}
	switch i.Role {
	case App, Agent, Relay, Control, Scan:
		return i, nil
	}
	return Identity{}, fmt.Errorf("certificate holds the unknown role %q", role)
}

// lifetimes of new certificates. A role that isn't here gets none yet.
var lifetimes = map[Role]time.Duration{App: 24 * time.Hour, Agent: 30 * 24 * time.Hour, Relay: 30 * 24 * time.Hour, Control: 30 * 24 * time.Hour}

// Authority signs certificates. Each of its two halves signs only its own kind.
type Authority struct {
	Key         sign.Key
	PQ, Classic []byte // its own certificates
}

func NewAuthority(server text.ID, key sign.Key, now time.Time) (a Authority, err error) {
	a.Key = key
	t := &x509.Certificate{Subject: pkix.Name{CommonName: server.String()}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	if a.PQ, err = create(t, t, key.PQ.PublicKey(), key.PQ); err != nil {
		return a, err
	}
	a.Classic, err = create(t, t, key.Classic.Public(), key.Classic)
	return a, err
}

// Issue makes both certificates of an identity. Everything in them comes from the caller's
// own record, never from a request. Only an app's certificate names its computer, all
// others can be seen by strangers.
func (a Authority) Issue(id Identity, computer string, keys text.Pair, now time.Time) (pq, classic []byte, err error) {
	life, ok := lifetimes[id.Role]
	if !ok {
		return nil, nil, fmt.Errorf("link: no certificates for the role %q", id.Role)
	}
	name, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: tagURI, Bytes: []byte(id.String())}})
	if err != nil {
		return nil, nil, err
	}
	t := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(life), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: oidNames, Critical: true, Value: name}}}
	if id.Role == App {
		if err := text.CheckName(computer); err != nil {
			return nil, nil, fmt.Errorf("link: name of the computer: %w", err)
		}
		t.Subject.CommonName = computer
	} else if computer != "" {
		return nil, nil, errors.New("link: only an app's certificate names a computer")
	}
	pqKey, classicKey, err := sign.Parse(keys)
	if err != nil {
		return nil, nil, err
	}
	pqAuthority, err := x509.ParseCertificate(a.PQ)
	if err != nil {
		return nil, nil, err
	}
	classicAuthority, err := x509.ParseCertificate(a.Classic)
	if err != nil {
		return nil, nil, err
	}
	if pq, err = create(t, pqAuthority, pqKey, a.Key.PQ); err != nil {
		return nil, nil, err
	}
	classic, err = create(t, classicAuthority, classicKey, a.Key.Classic)
	return pq, classic, err
}

// The extension "subject alternative name" and, in it, the kind "URI".
var oidNames = asn1.ObjectIdentifier{2, 5, 29, 17}

const tagURI = 6

func create(t, parent *x509.Certificate, pub crypto.PublicKey, by crypto.Signer) ([]byte, error) {
	serial := make([]byte, 16)
	rand.Read(serial)
	serial[0] &= 0x7f
	c := *t
	c.SerialNumber = new(big.Int).SetBytes(serial)
	return x509.CreateCertificate(rand.Reader, &c, parent, pub, by)
}

// Trust holds the certificates of the authority from the signed list of working keys. The
// two halves are kept apart, so that neither can stand in for the other.
type Trust struct{ pq, classic *x509.CertPool }

// NewTrust doesn't look at the dates: a device that has just started may not know the right
// time yet. Every connection checks them.
func NewTrust(pq, classic []byte) (Trust, error) {
	pool := func(der []byte, method func(*x509.Certificate) bool) (*x509.CertPool, string, error) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, "", err
		}
		if !method(c) || !c.IsCA || c.KeyUsage != x509.KeyUsageCertSign {
			return nil, "", errors.New("link: this isn't the certificate of an authority of the expected kind")
		}
		// Every certificate repeats this name, and strangers can read it.
		if _, err := text.ParseID(c.Subject.CommonName); err != nil || len(c.Subject.Names) != 1 {
			return nil, "", errors.New("link: the authority must have the server's ID as its name and nothing else")
		}
		p := x509.NewCertPool()
		p.AddCert(c)
		return p, c.Subject.CommonName, nil
	}
	p, server, err := pool(pq, isMLDSA65)
	if err != nil {
		return Trust{}, err
	}
	c, same, err := pool(classic, isP256)
	if err != nil {
		return Trust{}, err
	}
	if server != same {
		return Trust{}, errors.New("link: the two halves of the authority belong to different servers")
	}
	return Trust{p, c}, nil
}

func isMLDSA65(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA65() && c.SignatureAlgorithm == x509.MLDSA65
}

func isP256(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256() && c.SignatureAlgorithm == x509.ECDSAWithSHA256
}

// holder is whom a valid certificate names.
type holder struct {
	Identity
	computer string // only of an app
}

// check accepts a certificate that this authority has signed itself, with the expected
// method, valid now, with one identity and nothing else in it.
func check(c *x509.Certificate, authority *x509.CertPool, method func(*x509.Certificate) bool, now time.Time) (h holder, err error) {
	if !method(c) {
		return h, fmt.Errorf("certificate uses %v signed with %v", c.PublicKeyAlgorithm, c.SignatureAlgorithm)
	}
	// Without intermediates only the authority itself can have signed.
	if _, err := c.Verify(x509.VerifyOptions{Roots: authority, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return h, err
	}
	if c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature || len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) != 0 {
		return h, errors.New("certificate may be used for something else than signing")
	}
	var names []asn1.RawValue
	for _, e := range c.Extensions {
		if e.Id.Equal(oidNames) && e.Critical {
			if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
				return h, err
			}
		}
	}
	if len(names) != 1 || names[0].Tag != tagURI { // Verify refuses names of another class
		return h, errors.New("certificate must hold one identity and nothing else")
	}
	id, err := parseIdentity(string(names[0].Bytes))
	if err != nil {
		return h, err
	}
	computer := c.Subject.CommonName
	if id.Role == App {
		if err := text.CheckName(computer); err != nil {
			return h, fmt.Errorf("name of the computer: %w", err)
		}
	}
	if n := len(c.Subject.Names); id.Role == App && n != 1 || id.Role != App && n != 0 {
		return h, errors.New("certificate names somebody")
	}
	return holder{id, computer}, nil
}

// Identity checks a certificate that this server has just sent and says whom it names. An
// app learns its own ID this way.
func (t Trust) Identity(pq []byte, now time.Time) (Identity, error) {
	c, err := x509.ParseCertificate(pq)
	if err != nil {
		return Identity{}, err
	}
	if t.pq == nil {
		return Identity{}, errors.New("link: no trusted keys")
	}
	h, err := check(c, t.pq, isMLDSA65, now)
	return h.Identity, err
}
