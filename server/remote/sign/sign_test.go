package sign_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

var (
	must  = vectors.Must[text.Signed]
	state = text.SettingsStateNumber{MainKey: vectors.Fingerprint("main key"), List: 3, State: 4711}
)

func TestSignAndOpen(t *testing.T) {
	k := vectors.Must(sign.NewKey())
	pair := vectors.Must(k.Public())
	s := must(k.Sign(state))
	got, err := sign.Open[text.SettingsStateNumber](pair, s)
	if err != nil || got != state {
		t.Fatal(got, err)
	}

	other := vectors.Key("other")
	sum := sha256.Sum256(s.Text)
	for name, change := range map[string]func(*text.Signed){
		"a changed text": func(s *text.Signed) { s.Text = append([]byte(nil), s.Text...); s.Text[len(s.Text)-1] ^= 1 },
		"only the ML-DSA signature of another key":  func(s *text.Signed) { s.PQ = must(other.Sign(state)).PQ },
		"only the classic signature of another key": func(s *text.Signed) { s.Classic = must(other.Sign(state)).Classic },
		"no ML-DSA signature":                       func(s *text.Signed) { s.PQ = [3309]byte{} },
		"no classic signature":                      func(s *text.Signed) { s.Classic = nil },
		"signatures of another text":                func(s *text.Signed) { x := must(k.Sign(text.KeyMain{Keys: pair})); s.PQ, s.Classic = x.PQ, x.Classic },
		"an ML-DSA signature with a context": func(s *text.Signed) {
			s.PQ = [3309]byte(vectors.Must(k.PQ.Sign(nil, s.Text, &mldsa.Options{Context: "x"})))
		},
		"a classic signature over SHA-256 of the SHA-256": func(s *text.Signed) {
			twice := sha256.Sum256(sum[:])
			s.Classic = vectors.Must(k.Classic.Sign(rand.Reader, twice[:], crypto.SHA256))
		},
	} {
		x := s
		change(&x)
		if _, err := sign.Open[text.SettingsStateNumber](pair, x); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// A valid signature never counts for another purpose.
	if _, err := sign.Open[text.PaperTest](pair, s); err == nil {
		t.Error("read as another text")
	}
	if _, err := k.Sign(text.SettingsStateNumber{}); err == nil {
		t.Error("signed a text without its main key")
	}
}

func TestPublicKeys(t *testing.T) {
	good := vectors.Pair("good")
	pq, classic, err := sign.Parse(good)
	if err != nil || !pq.Equal(vectors.Key("good").PQ.Public()) || !classic.Equal(vectors.Key("good").Classic.Public()) {
		t.Fatal(err)
	}
	with := func(c []byte) text.Pair {
		p := good
		p.Classic = text.P256Key{}
		copy(p.Classic[:], c)
		return p
	}
	point := good
	point.Classic[90] ^= 1
	// An RSA key whose form has exactly 91 bytes, too.
	rsaKey := vectors.Must(x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 490), big.NewInt(1)), E: 65537}))
	if len(rsaKey) != 91 {
		t.Fatal("the test itself is wrong: ", len(rsaKey))
	}
	for name, p := range map[string]text.Pair{"empty": {}, "not on the curve": point, "RSA": with(rsaKey), "Ed25519": with(vectors.Must(x509.MarshalPKIXPublicKey(ed25519.PublicKey(make([]byte, 32)))))} {
		if _, _, err := sign.Parse(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := sign.Open[text.SettingsStateNumber](p, must(vectors.Key("good").Sign(state))); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// Go's own reader takes both of these for good keys.
	k, small := vectors.Key("good"), vectors.Must(ecdsa.GenerateKey(elliptic.P224(), rand.Reader))
	k.Classic = small
	long := append(vectors.Must(x509.MarshalPKIXPublicKey(small.Public())), "\x04\x09something"...)
	long[1] += 11
	refused := func(name string, by sign.Key, classic []byte) {
		if _, err := x509.ParsePKIXPublicKey(classic); err != nil || len(classic) != 91 {
			t.Fatal("the test itself is wrong: ", len(classic), err)
		}
		if _, _, err := sign.Parse(with(classic)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := sign.Open[text.SettingsStateNumber](with(classic), must(by.Sign(state))); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	refused("P-224 with something behind it", k, long)
	for unused := range 5 { // the same key and signatures, but another keys hash
		c, n := good.Classic, uint(unused+1)
		c[25] = byte(n)
		new(big.Int).Lsh(new(big.Int).SetBytes(good.Classic[26:]), n).FillBytes(c[26:])
		refused(fmt.Sprint("another spelling ", n), vectors.Key("good"), c[:])
	}

	k.Classic = vectors.Must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	if _, err := k.Public(); err == nil {
		t.Error("P-384 as the classic half")
	}
	if !reflect.DeepEqual(vectors.Must(vectors.Key("good").Public()), good) {
		t.Error("the pair isn't always the same")
	}
}

func FuzzOpen(f *testing.F) {
	k := vectors.Key("signer")
	pair := vectors.Pair("signer")
	s := must(k.Sign(state))
	f.Add(s.Text, s.PQ[:], s.Classic, pair.Classic[:])
	f.Fuzz(func(t *testing.T, b, pq, classic, key []byte) {
		p, x := pair, text.Signed{Text: b, Classic: classic}
		copy(x.PQ[:], pq)
		copy(p.Classic[:], key)
		if got, err := sign.Open[text.SettingsStateNumber](p, x); err == nil && got != state {
			t.Fatal("opened something that nobody signed")
		}
	})
}
