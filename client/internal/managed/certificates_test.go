//go:build windows || darwin

package managed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Only the certificates of the system decide which server is the right one. From Go 1.27
// on, a file named in SSL_CERT_FILE would take their place: other programs set it for
// themselves, and with it anybody could give the app another server.
func TestCertificatesComeFromTheSystem(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if os.Getenv("SSL_CERT_FILE") == "" {
		// The program reads the certificates once, so this needs a new one.
		file := filepath.Join(t.TempDir(), "test.pem")
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		again.Env = append(os.Environ(), "SSL_CERT_FILE="+file)
		if out, err := again.CombinedOutput(); err != nil {
			t.Errorf("with SSL_CERT_FILE: %s", out)
		}
	}
	var unknown x509.UnknownAuthorityError
	if _, err := newHTTPClient().Get(srv.URL); !errors.As(err, &unknown) {
		t.Errorf("a server with an unknown certificate: %v", err)
	}
}

// From Go 1.27 on, a certificate with an IPv4 address in its long IPv6 form can't be
// read, and no setting changes that. The release notes tell administrators to have it
// issued again. If Go reads the long form again, that isn't needed any more.
func TestCertificateWithIPv4AddressInLongForm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := net.IPv4(127, 0, 0, 1)
	for form, ip := range map[string]net.IP{"normal": address.To4(), "long": address.To16()} {
		// Go itself would write the short form, so the names are put together here.
		names, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: ip}})
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber:    big.NewInt(1),
			Subject:         pkix.Name{CommonName: "test"},
			NotBefore:       time.Now().Add(-time.Hour),
			NotAfter:        time.Now().Add(time.Hour),
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		// httptest reads the certificates in TLS itself, and would stop here.
		srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
		}}
		srv.StartTLS()
		_, err = NewClient(srv.URL, "").GetInfo()
		srv.Close()

		// A certificate that was read is refused for another reason: nobody trusts it.
		var unknown x509.UnknownAuthorityError
		if form == "normal" && !errors.As(err, &unknown) {
			t.Errorf("%s form: %v", form, err)
		}
		if form == "long" && (!IsUnavailable(err) || !strings.Contains(err.Error(), "IPv4-mapped IPv6 address")) {
			t.Errorf("%s form: %v", form, err)
		}
	}
}
