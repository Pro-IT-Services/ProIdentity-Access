package attest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/fido"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/webauthn"
)

var request = text.ApprovalRegisterKey{Server: vectors.ID("server"), Person: "ann", Username: "Ann", OneTimeValue: value("one")}

func value(name string) text.OneTimeValue { return text.OneTimeValue{Random: vectors.Seed(name)} }

func model(n byte) attest.ModelID { return attest.ModelID{'m', n} }

// policy knows a second maker, and models with every mark.
func policy(maker, rival *softkey.Maker) attest.Policy {
	p := maker.Policy()
	p.Makers["Rival"] = rival.Policy().Makers["Software"]
	p.Models = append(p.Models,
		attest.Model{ID: model(1), Name: "Rival's key", Maker: "Rival"},
		attest.Model{ID: model(2), Name: "Withdrawn", Maker: "Software", Withdrawn: attest.In14Days},
		attest.Model{ID: model(3), Name: "Withdrawn at once", Maker: "Software", Withdrawn: attest.AtOnce},
		attest.Model{ID: model(4), Name: "Old", Maker: "Software", Old: true},
		attest.Model{ID: model(5), Name: "Later limit", Maker: "Software", MinFirmware: [3]byte{5, 7, 2}})
	return p
}

func refused(t *testing.T, what string, got attest.Key, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || want == nil && err != nil {
		t.Errorf("%s: %v, expected %v", what, err, want)
	}
	if (err == nil || errors.Is(err, attest.ErrWithdrawn)) != (got.Credential != nil) {
		t.Errorf("%s: a refused key must not come back, an accepted or withdrawn one must", what)
	}
}

func TestCheck(t *testing.T) {
	m := softkey.NewMaker("Maker")
	k := softkey.New(m)
	object, p := k.Register(request), m.Policy()
	got, err := p.Check(request, object, [][]byte{{1}, bytes.Repeat([]byte{2}, 48)})
	want := k.Record("ann")
	if err != nil || got.Person != "ann" || got.Public != want.Public || !bytes.Equal(got.Credential, want.Credential) || got.Firmware != "5.7.4" || got.Model.Name != "Software key" {
		t.Fatalf("%+v, %v", got, err)
	}
	_, err = p.Check(request, object, [][]byte{{1}, k.Credential})
	refused(t, "the same key again", attest.Key{}, err, attest.ErrRegistered)

	for name, change := range map[string]func(*text.ApprovalRegisterKey){
		"server":         func(r *text.ApprovalRegisterKey) { r.Server = vectors.ID("other") },
		"person":         func(r *text.ApprovalRegisterKey) { r.Person = "bob" },
		"username":       func(r *text.ApprovalRegisterKey) { r.Username = "Bob" },
		"one-time value": func(r *text.ApprovalRegisterKey) { r.OneTimeValue = value("another") },
	} {
		r := request
		change(&r)
		got, err := p.Check(r, object, nil)
		refused(t, "another "+name, got, err, attest.ErrProof)
	}
	if _, err := p.Check(text.ApprovalRegisterKey{}, object, nil); err == nil {
		t.Error("a text without contents")
	}

	// Somebody in between exchanges the public key.
	x, y := want.Public[27:], vectors.Pair("theirs").Classic
	swapped := bytes.Replace(bytes.Replace(object, x[:32], y[27:59], 1), x[32:], y[59:], 1)
	got, err = p.Check(request, swapped, nil)
	refused(t, "public key exchanged", got, err, attest.ErrProof)

	// Every bit counts.
	for i := range len(object) * 8 {
		b := bytes.Clone(object)
		b[i/8] ^= 1 << (i % 8)
		if _, err := p.Check(request, b, nil); err == nil {
			t.Errorf("accepted with another bit %d in byte %d", i%8, i/8)
		}
	}
	for i := range object {
		if _, err := p.Check(request, object[:i], nil); err == nil {
			t.Errorf("accepted, cut off at %d", i)
		}
	}
}

func TestProof(t *testing.T) {
	maker, rival := softkey.NewMaker("Maker"), softkey.NewMaker("Rival")
	// A factory of somebody else that calls itself like the maker, and a key out of a real device.
	forger, stolen := softkey.NewMaker("Maker"), maker.Factory(softkey.Model, softkey.Firmware, nil)
	good := maker.Factory(softkey.Model, softkey.Firmware, nil).Prove
	with := func(change func(*x509.Certificate)) func([]byte) (string, any) {
		return maker.Factory(softkey.Model, softkey.Firmware, change).Prove
	}
	edit := func(change func(map[string]any)) func([]byte) (string, any) {
		return func(b []byte) (string, any) {
			format, s := good(b)
			change(s.(map[string]any))
			return format, s
		}
	}
	called := func(name string) func([]byte) (string, any) {
		return func(b []byte) (string, any) { _, s := good(b); return name, s }
	}
	firmware := func(n byte, fw ...byte) func([]byte) (string, any) { return maker.Factory(model(n), fw, nil).Prove }
	for _, c := range []struct {
		what  string
		model [16]byte
		proof func([]byte) (string, any)
		want  error
	}{
		{"genuine", softkey.Model, good, nil},
		{"none", softkey.Model, func([]byte) (string, any) { return "none", map[string]any{} }, attest.ErrNoProof},
		{"self-made with a listed model", softkey.Model, edit(func(s map[string]any) { delete(s, "x5c") }), attest.ErrSelfMade},
		{"own factory with a listed model", softkey.Model, forger.Factory(softkey.Model, softkey.Firmware, nil).Prove, attest.ErrMaker},
		{"own factory that sends its root along", softkey.Model, func(b []byte) (string, any) {
			f := forger.Factory(softkey.Model, softkey.Firmware, nil)
			f.Chain = append(f.Chain, forger.Root)
			return f.Prove(b)
		}, attest.ErrMaker},
		{"certificate signed with a key out of a device", softkey.Model, stolen.Under(softkey.Model, softkey.Firmware).Prove, attest.ErrMaker},
		{"another listed maker", softkey.Model, rival.Factory(softkey.Model, softkey.Firmware, nil).Prove, attest.ErrMaker},
		{"the other maker with its own model", model(1), rival.Factory(model(1), softkey.Firmware, nil).Prove, nil},
		{"another model of the same maker", softkey.Model, firmware(5, 5, 7, 4), attest.ErrModel},
		{"certificate names no model", softkey.Model, with(func(c *x509.Certificate) { c.ExtraExtensions = c.ExtraExtensions[1:] }), attest.ErrModel},
		{"certificate with more than the model", softkey.Model, with(func(c *x509.Certificate) { c.ExtraExtensions[0].Value = append(c.ExtraExtensions[0].Value, 0) }), attest.ErrModel},
		{"model not on the list", model(9), firmware(9, 5, 7, 4), attest.ErrUnlisted},
		{"withdrawn model", model(2), firmware(2, 5, 7, 4), attest.ErrWithdrawn},
		{"model withdrawn at once", model(3), firmware(3, 5, 7, 4), attest.ErrWithdrawn},
		// "Withdrawn" says that everything else was right, so nothing forged may get this answer.
		{"own factory with a withdrawn model", model(2), forger.Factory(model(2), softkey.Firmware, nil).Prove, attest.ErrMaker},
		{"withdrawn model, signature over something else", model(2), func([]byte) (string, any) { return firmware(2, 5, 7, 4)([]byte("x")) }, attest.ErrProof},
		{"withdrawn model with old firmware", model(2), firmware(2, 5, 6, 0), attest.ErrOldFirmware},
		{"model sold before", model(4), firmware(4, 5, 7, 4), attest.ErrOldFirmware},
		{"model sold before, not named", model(4), firmware(4), attest.ErrOldFirmware},
		{"before the limit of this model", model(5), firmware(5, 5, 7, 1), attest.ErrOldFirmware},
		{"at the limit of this model", model(5), firmware(5, 5, 7, 2), nil},
		{"firmware of two numbers", model(5), firmware(5, 5, 8), attest.ErrNoFirmware},
		{"smartcard certificate of the maker", softkey.Model, with(func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "PIV Attestation"} }), attest.ErrCertificate},
		{"certificate for two uses", softkey.Model, with(func(c *x509.Certificate) {
			c.Subject.OrganizationalUnit = append(c.Subject.OrganizationalUnit, "Something longer than that, so it comes second")
		}), attest.ErrCertificate},
		{"certificate that may issue others", softkey.Model, with(func(c *x509.Certificate) { c.IsCA = true }), attest.ErrCertificate},
		{"certificate that doesn't say whether it may", softkey.Model, with(func(c *x509.Certificate) { c.BasicConstraintsValid = false }), attest.ErrCertificate},
		{"certificate for another kind of key", softkey.Model, with(func(c *x509.Certificate) { c.PublicKey = ed25519.PublicKey(make([]byte, 32)) }), attest.ErrCertificate},
		{"certificate that has run out", softkey.Model, with(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), attest.ErrMaker},
		{"signature over something else", softkey.Model, func([]byte) (string, any) { return good([]byte("x")) }, attest.ErrProof},
		{"old U2F form", softkey.Model, called("fido-u2f"), attest.ErrProofKind},
		{"a computer", softkey.Model, called("tpm"), attest.ErrProofKind},
		{"no name of the form", softkey.Model, called(""), attest.ErrProofKind},
		{"another method", softkey.Model, edit(func(s map[string]any) { s["alg"] = -257 }), attest.ErrProofKind},
		{"no method", softkey.Model, edit(func(s map[string]any) { delete(s, "alg"); s["gla"] = -7 }), attest.ErrFormat},
		{"no signature", softkey.Model, edit(func(s map[string]any) { delete(s, "sig") }), attest.ErrFormat},
		{"unknown part", softkey.Model, edit(func(s map[string]any) { s["ecdaaKeyId"] = []byte{1} }), attest.ErrFormat},
		{"no certificate", softkey.Model, edit(func(s map[string]any) { s["x5c"] = [][]byte{} }), attest.ErrFormat},
		{"6 certificates", softkey.Model, edit(func(s map[string]any) {
			c := s["x5c"].([][]byte)
			s["x5c"] = append(c, c[0], c[0], c[0], c[0], c[0])
		}), attest.ErrFormat},
		{"no real certificate", softkey.Model, edit(func(s map[string]any) { s["x5c"] = [][]byte{{0x30, 0}} }), attest.ErrCertificate},
	} {
		k := softkey.New(maker)
		k.Model, k.Proof = c.model, c.proof
		got, err := policy(maker, rival).Check(request, k.Register(request), nil)
		refused(t, c.what, got, err, c.want)
	}
}

// The limits of the product itself, with models that aren't marked as old. There only the
// firmware in the certificate says that a key is too old. Nothing but the root is ours.
func TestFirmwareOfTheProduct(t *testing.T) {
	m := softkey.NewMaker("Maker")
	unmarked := func(least [3]byte) attest.ModelID {
		for _, x := range attest.Default().Models {
			if !x.Old && x.MinFirmware == least {
				return x.ID
			}
		}
		t.Fatal("no such model")
		return attest.ModelID{}
	}
	normal, bio := unmarked([3]byte{}), unmarked(attest.Bio)
	for _, c := range []struct {
		what     string
		model    attest.ModelID
		firmware []byte
		want     error
	}{
		{"5.6", normal, []byte{5, 6, 0}, attest.ErrOldFirmware},
		{"the last one before 5.7", normal, []byte{5, 6, 255}, attest.ErrOldFirmware},
		{"5.7", normal, []byte{5, 7, 0}, nil},
		{"6.0", normal, []byte{6, 0, 0}, nil},
		{"not named", normal, nil, attest.ErrNoFirmware},
		{"Bio 5.7.1", bio, []byte{5, 7, 1}, attest.ErrOldFirmware},
		{"Bio 5.7.2", bio, []byte{5, 7, 2}, nil},
		{"Bio, not named", bio, nil, attest.ErrNoFirmware},
	} {
		p := attest.Default()
		p.Makers["Yubico"].Roots.AddCert(m.Root)
		k := softkey.New(m)
		k.Model, k.Proof = c.model, m.Factory(c.model, c.firmware, nil).Prove
		got, err := p.Check(request, k.Register(request), nil)
		refused(t, c.what, got, err, c.want)
	}
	k := softkey.New(m)
	_, err := attest.Default().Check(request, k.Register(request), nil)
	refused(t, "the software key in the product", attest.Key{}, err, attest.ErrUnlisted)
}

// What stands beside the three parts isn't signed.
func TestPartsOfTheObject(t *testing.T) {
	m := softkey.NewMaker("Maker")
	object := softkey.New(m).Register(request)
	for name, c := range map[string]struct {
		change func(map[string]cbor.RawMessage)
		want   error
	}{
		"unchanged":        {func(map[string]cbor.RawMessage) {}, nil},
		"a fourth part":    {func(o map[string]cbor.RawMessage) { o["epAtt"] = cbor.RawMessage{0xf5} }, attest.ErrFormat},
		"a missing part":   {func(o map[string]cbor.RawMessage) { delete(o, "fmt") }, attest.ErrFormat},
		"another spelling": {func(o map[string]cbor.RawMessage) { o["FMT"] = o["fmt"]; delete(o, "fmt") }, attest.ErrFormat},
	} {
		var o map[string]cbor.RawMessage
		if err := fido.Unmarshal(object, &o); err != nil {
			t.Fatal(err)
		}
		c.change(o)
		got, err := m.Policy().Check(request, softkey.Encode(o), nil)
		refused(t, name, got, err, c.want)
	}
	got, err := m.Policy().Check(request, append(bytes.Clone(object), 0), nil)
	refused(t, "a byte behind the end", got, err, attest.ErrFormat)
}

// The object itself isn't signed, only what is in it. So there are other objects for the same
// registration. They give the same key, and nothing else may be made of them.
func TestSameKeyInAnotherObject(t *testing.T) {
	m := softkey.NewMaker("Maker")
	object := softkey.New(m).Register(request)
	want := vectors.Must(m.Policy().Check(request, object, nil))
	var o struct {
		Format    cbor.RawMessage `cbor:"fmt"`
		Statement cbor.RawMessage `cbor:"attStmt"`
		Data      []byte          `cbor:"authData"`
	}
	if err := fido.Unmarshal(object, &o); err != nil {
		t.Fatal(err)
	}
	var numbers []uint16 // of a []uint8 cbor makes a byte string
	for _, b := range o.Data {
		numbers = append(numbers, uint16(b))
	}
	format, statement, data := append(softkey.Encode("fmt"), o.Format...), append(softkey.Encode("attStmt"), o.Statement...), softkey.Encode("authData")
	for name, c := range map[string]struct {
		object []byte
		want   error
	}{
		"parts in another order":   {slices.Concat([]byte{0xa3}, data, softkey.Encode(o.Data), statement, format), nil},
		"longer beginning":         {slices.Concat([]byte{0xb8, 3}, object[1:]), nil},
		"numbers instead of bytes": {slices.Concat([]byte{0xa3}, format, statement, data, softkey.Encode(numbers)), attest.ErrFormat},
	} {
		got, err := m.Policy().Check(request, c.object, nil)
		refused(t, name, got, err, c.want)
		if err == nil && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: another key", name)
		}
	}
}

// Without a limit, certificates with huge RSA keys cost seconds of computing time, and
// anybody can make them.
func TestLongObject(t *testing.T) {
	m := softkey.NewMaker("Maker")
	for _, c := range []struct {
		padding, least, most int
		want                 error
	}{{14800, 15 << 10, 16 << 10, nil}, {15800, 16<<10 + 1, 17 << 10, attest.ErrFormat}} {
		f := m.Factory(softkey.Model, softkey.Firmware, nil)
		long := m.Factory(softkey.Model, softkey.Firmware, func(x *x509.Certificate) {
			x.ExtraExtensions = append(x.ExtraExtensions, pkix.Extension{Id: []int{1, 2, 3}, Value: make([]byte, c.padding)})
		})
		f.Chain = append(f.Chain, long.Chain...)
		k := softkey.New(m)
		k.Proof = f.Prove
		object := k.Register(request)
		if len(object) < c.least || len(object) > c.most {
			t.Fatalf("the test itself is wrong: %d bytes", len(object))
		}
		got, err := m.Policy().Check(request, object, nil)
		refused(t, fmt.Sprintf("%d bytes", len(object)), got, err, c.want)
	}
}

// The maker has signed all of these, but the key says that it isn't good enough.
func TestWhatTheKeySays(t *testing.T) {
	m := softkey.NewMaker("Maker")
	protected := map[string]any{"credProtect": 3}
	for _, c := range []struct {
		what    string
		flags   byte
		outputs map[string]any
		want    error
	}{
		{"good", 0x05, map[string]any{"credProtect": 3, "hmac-secret": true}, nil},
		{"recording secret not confirmed, Windows may leave the question out", 0x05, protected, nil},
		{"no PIN", 0x01, protected, approval.ErrNoPIN},
		{"no touch", 0x04, protected, approval.ErrNoTouch},
		{"can be copied", 0x0d, protected, approval.ErrCopyable},
		{"was copied", 0x1d, protected, approval.ErrCopyable},
		{"answers without PIN, level 1", 0x05, map[string]any{"credProtect": 1}, attest.ErrUnprotected},
		{"answers without PIN, level 2", 0x05, map[string]any{"credProtect": 2}, attest.ErrUnprotected},
		{"says nothing about it", 0x05, map[string]any{"hmac-secret": true}, attest.ErrUnprotected},
		{"sends no answers", 0x05, nil, attest.ErrUnprotected},
		{"unknown answer", 0x05, map[string]any{"credProtect": 3, "largeBlobKey": true}, approval.ErrUnexpected},
		{"level of another type", 0x05, map[string]any{"credProtect": "3"}, attest.ErrFormat},
		{"secret instead of yes", 0x05, map[string]any{"credProtect": 3, "hmac-secret": make([]byte, 32)}, attest.ErrFormat},
	} {
		k := softkey.New(m)
		k.Flags, k.Outputs = c.flags, c.outputs
		got, err := m.Policy().Check(request, k.Register(request), nil)
		refused(t, c.what, got, err, c.want)
	}
	k := softkey.New(m)
	k.Name = approval.Names[1]
	got, err := m.Policy().Check(request, k.Register(request), nil)
	refused(t, "another name", got, err, approval.ErrName)

	// An approval is no registration.
	s, _ := softkey.New(m).Sign(request, nil)
	got, err = m.Policy().Check(request, softkey.Encode(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": s.AuthData}), nil)
	refused(t, "an approval", got, err, attest.ErrFormat)
}

func TestWithdrawn(t *testing.T) {
	m := softkey.NewMaker("Maker")
	p := policy(m, m)
	const day = 24 * time.Hour
	for _, c := range []struct {
		what  string
		model attest.ModelID
		since time.Duration
		want  error
	}{
		{"listed", softkey.Model, 1000 * day, nil},
		{"14 days, first day", model(2), 0, nil},
		{"14 days, shortly before the end", model(2), 14*day - 1, nil},
		{"14 days, over", model(2), 14 * day, attest.ErrWithdrawn},
		{"at once", model(3), 0, attest.ErrWithdrawn},
		{"not on the list", model(9), 0, attest.ErrUnlisted},
	} {
		if err := p.Counts(c.model, c.since); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v, expected %v", c.what, err, c.want)
		}
	}

	// A registration from before the mark can still be checked: the key comes with the error.
	k := softkey.New(m)
	k.Model, k.Proof = model(2), m.Factory(model(2), softkey.Firmware, nil).Prove
	object := k.Register(request)
	got, err := p.Check(request, object, nil)
	if want := k.Record("ann"); !errors.Is(err, attest.ErrWithdrawn) || got.Person != "ann" || got.Public != want.Public || got.Model.ID != model(2) || got.Firmware != "5.7.4" {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = p.Check(request, object, [][]byte{k.Credential})
	refused(t, "withdrawn and already registered", got, err, attest.ErrRegistered)
	k.Outputs = nil
	got, err = p.Check(request, k.Register(request), nil)
	refused(t, "withdrawn and unprotected", got, err, attest.ErrUnprotected)
}

// The time of whoever checks, not the clock of the computer.
func TestNow(t *testing.T) {
	m := softkey.NewMaker("Maker")
	year := func(n int) time.Time { return time.Now().AddDate(n, 0, 0) }
	k := softkey.New(m)
	k.Proof = m.Factory(softkey.Model, softkey.Firmware, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = year(2), year(4) }).Prove
	object := k.Register(request)
	for _, c := range []struct {
		what string
		now  func() time.Time
		want error
	}{
		{"computer's clock", nil, attest.ErrMaker},
		{"before", func() time.Time { return year(1) }, attest.ErrMaker},
		{"right time, wrong clock", func() time.Time { return year(3) }, nil},
		{"afterwards", func() time.Time { return year(5) }, attest.ErrMaker},
	} {
		p := m.Policy()
		p.Now = c.now
		got, err := p.Check(request, object, nil)
		refused(t, c.what, got, err, c.want)
	}
}

// Real registrations of real keys, published by Yubico. They were made for web pages, so
// only the maker's proof in them can be checked here. All have old firmware, and that is
// looked at last. So this answer says that everything before it was right.
func TestRealKeys(t *testing.T) {
	var file struct {
		Samples []struct {
			Name                               string
			ClientDataJSON                     string
			AttestationObject                  []byte
			AssertionClientDataJSON, Signature string
			AuthData                           string
		}
	}
	if err := json.Unmarshal(vectors.Must(os.ReadFile("testdata/yubico-samples.json")), &file); err != nil {
		t.Fatal(err)
	}
	genuine, signatures := 0, 0
	for _, x := range file.Samples {
		d, err := attest.Default().Proof([]byte(x.ClientDataJSON), x.AttestationObject)
		t.Logf("%-22s %v", x.Name, err)
		switch {
		case err == nil:
			t.Errorf("%s: accepted", x.Name)
		case errors.Is(err, attest.ErrOldFirmware):
			genuine++
			if _, err := attest.Default().Proof([]byte(x.ClientDataJSON+" "), x.AttestationObject); !errors.Is(err, attest.ErrProof) {
				t.Errorf("%s with other client data: %v", x.Name, err)
			}
		}
		// The sign-in that belongs to it shows that real keys sign their data, then the hash.
		if d.Public == (text.P256Key{}) {
			continue
		}
		data, signature := vectors.Must(base64.StdEncoding.DecodeString(x.AuthData)), vectors.Must(base64.StdEncoding.DecodeString(x.Signature))
		digest := sha256.Sum256(approval.Message(data, []byte(x.AssertionClientDataJSON)))
		if !ecdsa.VerifyASN1(vectors.Must(sign.ParseP256(d.Public)), digest[:], signature) {
			t.Errorf("%s: the signature of a real key isn't valid", x.Name)
		}
		signatures++
	}
	if genuine != 8 || signatures != 18 {
		t.Errorf("%d proofs and %d signatures of real keys, expected 8 and 18", genuine, signatures)
	}
}

// The list in the product. The numbers stand in section 18 of the security rules.
func TestList(t *testing.T) {
	p, seen, allowed := attest.Default(), map[attest.ModelID]bool{}, 0
	for _, m := range p.Models {
		if _, ok := p.Makers[m.Maker]; !ok || m.Name == "" || seen[m.ID] {
			t.Errorf("%v: no maker, no name, or twice", m.ID)
		}
		seen[m.ID] = true
		if !m.Old {
			allowed++
		}
		if err := p.Counts(m.ID, 0); err != nil {
			t.Error(err)
		}
	}
	if len(p.Models) != 71 || allowed != 54 {
		t.Errorf("%d models, %d of them allowed", len(p.Models), allowed)
	}
	if s := p.Models[0].ID.String(); s != "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa" {
		t.Error(s)
	}
	if len(attest.Roots) != 3 || len(attest.Intermediates) != 5 {
		t.Errorf("%d roots, %d below them", len(attest.Roots), len(attest.Intermediates))
	}
	yubico := p.Makers["Yubico"]
	for _, c := range append(attest.Intermediates, attest.Roots...) {
		if _, err := c.Verify(x509.VerifyOptions{Roots: yubico.Roots, Intermediates: yubico.Intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil || !c.IsCA {
			t.Error(c.Subject, err)
		}
	}
}

func FuzzCheck(f *testing.F) {
	m := softkey.NewMaker("Maker")
	object := softkey.New(m).Register(request)
	want := vectors.Must(m.Policy().Check(request, object, nil))
	f.Add(object)
	f.Fuzz(func(t *testing.T, b []byte) {
		if got, err := m.Policy().Check(request, b, nil); err == nil && !reflect.DeepEqual(got, want) {
			t.Fatal("accepted another key")
		}
	})
}

// The same rules for a key that is registered on the owner's page for permits.
func TestCheckPage(t *testing.T) {
	const page = "https://permits.example.com"
	maker := softkey.NewMaker("Software")
	p, challenge := maker.Policy(), []byte("0123456789abcdef0123456789abcdef")
	k := softkey.New(maker)
	k.Name = "permits.example.com"
	client, object := k.RegisterOn(page, challenge)
	got, err := p.CheckPage(page, challenge, client, object, nil)
	if refused(t, "good", got, err, nil); got.Public != k.Record("").Public || got.Firmware != "5.7.4" {
		t.Errorf("%+v", got)
	}
	got, err = p.CheckPage(page, challenge, client, object, [][]byte{k.Credential})
	refused(t, "registered already", got, err, attest.ErrRegistered)
	got, err = p.CheckPage("https://other.example.com", challenge, client, object, nil)
	refused(t, "another page", got, err, webauthn.ErrPage)
	got, err = p.CheckPage(page, []byte("another"), client, object, nil)
	refused(t, "another challenge", got, err, webauthn.ErrText)
	got, err = p.CheckPage(page, challenge, softkey.ClientData("webauthn.get", page, challenge), object, nil)
	refused(t, "a signature", got, err, webauthn.ErrKind)
	got, err = p.CheckPage(page, challenge, append(client[:len(client)-1:len(client)-1], `,"x":1}`...), object, nil)
	refused(t, "changed on its way", got, err, attest.ErrProof)
	got, err = attest.Default().CheckPage(page, challenge, client, object, nil)
	refused(t, "a key of software", got, err, attest.ErrUnlisted)
	k.Name = approval.Names[0]
	_, object = k.RegisterOn(page, challenge)
	got, err = p.CheckPage(page, challenge, client, object, nil)
	refused(t, "under another name", got, err, approval.ErrName)
	k.Name, k.Outputs = "permits.example.com", nil
	client, object = k.RegisterOn(page, challenge)
	got, err = p.CheckPage(page, challenge, client, object, nil)
	refused(t, "it would sign without PIN", got, err, attest.ErrUnprotected)
}
