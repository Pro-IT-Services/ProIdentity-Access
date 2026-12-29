package link

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

func hexa(b []byte) string   { return hex.EncodeToString(b) }
func unhexa(s string) []byte { return vectors.Must(hex.DecodeString(s)) }

// What stands in every new certificate.
func TestIssue(t *testing.T) {
	const day = 24 * time.Hour
	now, serials := began.Truncate(time.Second), map[string]bool{}
	for _, x := range []struct {
		id       Identity
		computer string
		life     time.Duration
	}{{app, "PC-ČITÁREŇ", day}, {agent, "", 30 * day}, {relay, "", 30 * day}, {Identity{Control, vectors.ID("control")}, "", 30 * day}} {
		pq, classic, err := ca.Issue(x.id, x.computer, vectors.Pair("somebody"), now)
		if err != nil {
			t.Fatal(err)
		}
		for i, der := range [][]byte{pq, classic} {
			c := vectors.Must(x509.ParseCertificate(der))
			if c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 127 || c.SerialNumber.BitLen() < 90 || serials[c.SerialNumber.String()] {
				t.Errorf("%v: serial number %x", x.id, c.SerialNumber)
			}
			serials[c.SerialNumber.String()] = true
			if c.Issuer.String() != "CN="+vectors.ID("server").String() || c.Subject.CommonName != x.computer || !c.NotBefore.Equal(now.Add(-time.Hour)) || !c.NotAfter.Equal(now.Add(x.life)) {
				t.Errorf("%v: issuer %v, subject %v, from %v until %v", x.id, c.Issuer, c.Subject, c.NotBefore, c.NotAfter)
			}
			h, err := check(c, []*x509.CertPool{ca.Trust.pq, ca.Trust.classic}[i], []func(*x509.Certificate) bool{isMLDSA65, isP256}[i], now)
			if err != nil || h.Identity != x.id || h.computer != x.computer {
				t.Errorf("%v: read as %v, %v", x.id, h, err)
			}
			if _, err := check(c, []*x509.CertPool{ca.Trust.classic, ca.Trust.pq}[i], []func(*x509.Certificate) bool{isMLDSA65, isP256}[i], now); err == nil {
				t.Errorf("%v: the other half of the authority stands in for this one", x.id)
			}
		}
	}
	for name, f := range map[string]func() error{
		"scan service, which has no lifetime yet": func() error { _, _, err := ca.Issue(Identity{Scan, agent.ID}, "", vectors.Pair("x"), now); return err },
		"unknown role": func() error {
			_, _, err := ca.Issue(Identity{"admin", agent.ID}, "", vectors.Pair("x"), now)
			return err
		},
		"agent with a computer":       func() error { _, _, err := ca.Issue(agent, "SRV-7", vectors.Pair("x"), now); return err },
		"app without a computer":      func() error { _, _, err := ca.Issue(app, "", vectors.Pair("x"), now); return err },
		"app with a hidden character": func() error { _, _, err := ca.Issue(app, "PC\u202e1", vectors.Pair("x"), now); return err },
		"no keys":                     func() error { _, _, err := ca.Issue(agent, "", text.Pair{}, now); return err },
	} {
		if f() == nil {
			t.Errorf("issued: %s", name)
		}
	}
}

func TestNewTrust(t *testing.T) {
	good := ca.config(relay)
	for name, x := range map[string][2][]byte{
		"exchanged": {ca.Classic, ca.PQ}, "twice ML-DSA": {ca.PQ, ca.PQ}, "twice classic": {ca.Classic, ca.Classic}, "empty": {nil, nil}, "only ML-DSA": {ca.PQ, nil},
		"somebody's certificate as the ML-DSA authority": {good.PQ, ca.Classic}, "somebody's certificate as the classic authority": {ca.PQ, good.Classic},
	} {
		if _, err := NewTrust(x[0], x[1]); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// Of the right kind, but with something else in one half.
	other := vectors.Must(NewAuthority(vectors.ID("other server"), vectors.Key("authority"), began))
	if _, err := NewTrust(ca.PQ, other.Classic); err == nil {
		t.Error("accepted: the halves of two servers")
	}
	for name, change := range map[string]func(*x509.Certificate){
		"":                             func(c *x509.Certificate) {},
		"may not sign certificates":    func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign },
		"no use named":                 func(c *x509.Certificate) { c.KeyUsage = 0 },
		"may also sign something else": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
		"not an authority":             func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false },
		"no name":                      func(c *x509.Certificate) { c.Subject = pkix.Name{} },
		"the name of a company":        func(c *x509.Certificate) { c.Subject.CommonName = "Example" },
		"also the name of a company":   func(c *x509.Certificate) { c.Subject.Organization = []string{"Example"} },
	} {
		c := &x509.Certificate{Subject: pkix.Name{CommonName: vectors.ID("server").String()}, NotBefore: began, NotAfter: began.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
		change(c)
		pq, classic := vectors.Must(create(c, c, ca.Key.PQ.Public(), ca.Key.PQ)), vectors.Must(create(c, c, ca.Key.Classic.Public(), ca.Key.Classic))
		for half, x := range map[string][2][]byte{"ML-DSA": {pq, ca.Classic}, "classic": {ca.PQ, classic}, "both": {pq, classic}} {
			if _, err := NewTrust(x[0], x[1]); (err == nil) != (name == "") {
				t.Errorf("%q, %s: %v", name, half, err)
			}
		}
	}
	for _, der := range [][]byte{ca.PQ, ca.Classic} {
		if c := vectors.Must(x509.ParseCertificate(der)); !c.NotAfter.Equal(began.AddDate(10, 0, 0).Truncate(time.Second).UTC()) || c.KeyUsage != x509.KeyUsageCertSign {
			t.Errorf("authority until %v, use %v", c.NotAfter, c.KeyUsage)
		}
	}
}

type certificateVectors struct {
	Time         int64               `json:"time"` // at which they are checked
	Server       string              `json:"server"`
	PQ           string              `json:"pq_authority"`
	Classic      string              `json:"classic_authority"`
	Certificates []certificateVector `json:"certificates"`
	Unique       string              `json:"unique"` // of the connection between the first two
	ClientProof  string              `json:"client_proof"`
	ServerProof  string              `json:"server_proof"`
}

type certificateVector struct {
	Role     Role   `json:"role"`
	ID       string `json:"id"`
	Computer string `json:"computer,omitempty"`
	PQ       string `json:"pq"`
	Classic  string `json:"classic"`
}

// always signs the same bytes for the same digest, so that a proof can stand in a file.
type always struct{ crypto.Signer }

func (a always) Sign(_ io.Reader, digest []byte, how crypto.SignerOpts) ([]byte, error) {
	return a.Signer.Sign(nil, digest, how)
}

// Certificates of every role, and both proofs of a connection from an app to an agent.
func TestCertificateVectors(t *testing.T) {
	now, unique := time.Unix(1798286400, 0), vectors.Seed("unique")
	holders := []Identity{app, agent, relay, {Control, vectors.ID("control")}}
	if *vectors.Update {
		a := vectors.Must(NewAuthority(vectors.ID("server"), vectors.Key("authority"), now))
		v := certificateVectors{Time: now.Unix(), Server: vectors.ID("server").String(), PQ: hexa(a.PQ), Classic: hexa(a.Classic), Unique: hexa(unique[:])}
		for _, id := range holders {
			computer := map[Role]string{App: "PC-ČITÁREŇ"}[id.Role]
			pq, classic, err := a.Issue(id, computer, vectors.Pair(string(id.Role)), now)
			if err != nil {
				t.Fatal(err)
			}
			v.Certificates = append(v.Certificates, certificateVector{id.Role, id.ID.String(), computer, hexa(pq), hexa(classic)})
		}
		vectors.Check(t, "certificates", v)
	}
	var v certificateVectors
	vectors.Load(t, "certificates", &v)
	trust := vectors.Must(NewTrust(unhexa(v.PQ), unhexa(v.Classic)))
	var configs []Config
	for i, x := range v.Certificates {
		pq, classic := vectors.Must(x509.ParseCertificate(unhexa(x.PQ))), vectors.Must(x509.ParseCertificate(unhexa(x.Classic)))
		first, err := check(pq, trust.pq, isMLDSA65, time.Unix(v.Time, 0))
		second, err2 := check(classic, trust.classic, isP256, time.Unix(v.Time, 0))
		if want := (holder{Identity{x.Role, vectors.Must(text.ParseID(x.ID))}, x.Computer}); err != nil || err2 != nil || first != want || second != want || want.Identity != holders[i] {
			t.Errorf("%s: %v %v, %v %v", x.Role, first, second, err, err2)
		}
		configs = append(configs, Config{Self: holders[i], PQ: pq.Raw, Classic: classic.Raw, Key: sign.Key{Classic: always{vectors.Key(string(x.Role)).Classic}}})
	}
	proofs := []*string{&v.ClientProof, &v.ServerProof}
	for i := range 2 {
		own, other := configs[i], configs[1-i]
		var b bytes.Buffer
		if err := sendProof(&b, &own, proof(i == 1, own.Self, own.PQ, other.PQ, unhexa(v.Unique))); err != nil {
			t.Fatal(err)
		}
		if *vectors.Update {
			*proofs[i] = hexa(b.Bytes())
		} else if hexa(b.Bytes()) != *proofs[i] {
			t.Error("the proof has other bytes")
		}
		der, sig, err := readProof(bytes.NewReader(unhexa(*proofs[i])))
		if err != nil || !bytes.Equal(der, own.Classic) || !verifyProof(vectors.Must(x509.ParseCertificate(der)), sig, proof(i == 1, own.Self, own.PQ, other.PQ, unhexa(v.Unique))) {
			t.Error("the proof in the file isn't accepted")
		}
	}
	if *vectors.Update {
		vectors.Check(t, "certificates", v)
	}
}

func FuzzCertificate(f *testing.F) {
	var v certificateVectors // from the file, because every process of the fuzzer needs the same ones
	vectors.Load(f, "certificates", &v)
	trust, genuine := vectors.Must(NewTrust(unhexa(v.PQ), unhexa(v.Classic))), map[string]bool{}
	for _, x := range v.Certificates {
		for i, der := range []string{x.PQ, x.Classic} {
			f.Add(unhexa(der), i == 0)
			genuine[string(vectors.Must(x509.ParseCertificate(unhexa(der))).RawTBSCertificate)] = true
		}
	}
	f.Fuzz(func(t *testing.T, der []byte, pq bool) {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		roots, method := trust.classic, isP256
		if pq {
			roots, method = trust.pq, isMLDSA65
		}
		// Only what the authority has signed. The signature itself has a second form in ECDSA.
		if _, err := check(c, roots, method, time.Unix(v.Time, 0)); err == nil && !genuine[string(c.RawTBSCertificate)] {
			t.Fatal("accepted a certificate that nobody issued")
		}
	})
}

func FuzzReadProof(f *testing.F) {
	f.Add(parts([]byte("certificate"), []byte("signature")))
	f.Fuzz(func(t *testing.T, b []byte) {
		cert, sig, err := readProof(bytes.NewReader(b))
		if err == nil && (len(cert) == 0 || len(sig) == 0 || len(cert) > 4096 || len(sig) > 4096 || !bytes.HasPrefix(b, parts(cert, sig))) {
			t.Fatal("read something else than there was")
		}
	})
}

func TestEveryRole(t *testing.T) {
	for _, role := range []Role{App, Agent, Relay, Control, Scan} {
		want := Identity{role, vectors.ID("somebody")}
		if got, err := parseIdentity(want.String()); err != nil || got != want {
			t.Errorf("%s: read as %v, %v", role, got, err)
		}
	}
}

func FuzzParseIdentity(f *testing.F) {
	f.Add(agent.String())
	f.Fuzz(func(t *testing.T, s string) {
		if id, err := parseIdentity(s); err == nil && id.String() != s {
			t.Fatalf("%q read as %v", s, id)
		}
	})
}
