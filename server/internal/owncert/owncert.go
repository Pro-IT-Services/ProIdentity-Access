// Package owncert is HTTPS without a web proxy and without a domain: the server makes a certificate itself, once. No browser and no system
// knows it, so people compare its code, and the app remembers it from then on.
package owncert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// File is where the key and its certificate lie: beside the storage key, so a backup of that folder has both, and a restored server is the same.
func File(storageKey string) string { return filepath.Join(filepath.Dir(storageKey), "https.pem") }

// Open reads the certificate, and makes it if there is none yet. Any other trouble is an error: a new one would look like another server.
func Open(file string) (tls.Certificate, error) {
	text, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		if text, err = create(); err == nil {
			err = write(file, text)
		}
		if errors.Is(err, fs.ErrExist) { // the server and "https-code" at the same time
			text, err = os.ReadFile(file)
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	c, err := tls.X509KeyPair(text, text)
	if err != nil {
		return c, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// create writes no address into it: they change, and nobody compares them.
func create() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: "ProIdentity Access"}, DNSNames: []string{"proidentity-access.invalid"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(30, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		return nil, err
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	var b bytes.Buffer
	pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: secret})
	pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return b.Bytes(), err
}

// write leaves a whole file or none, and never takes the place of one that somebody else has just made.
func write(file string, text []byte) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".https-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(text)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), file)
}

// Code is what people compare: 80 bits of the certificate's checksum. The app has the same function (internal/managed/owncert.go).
func Code(der []byte) string {
	sum := sha256.Sum256(der)
	c := base32.StdEncoding.EncodeToString(sum[:10])
	return c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
}
