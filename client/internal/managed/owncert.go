package managed

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
)

// OwnCertificate is one that a server without a domain has made itself. No system knows it, so the person compares its code once. From then on
// the app takes exactly this one at this IP address. At a domain only the certificates of the system count.
type OwnCertificate struct {
	Host string `json:"host"` // as in a URL
	Code string `json:"code"`
}

// OwnCertificateError: nothing was sent to the server. The window reads this text (lib/ownCertificate.ts) and asks the person.
type OwnCertificateError struct {
	OwnCertificate
	Other bool // than the one that the person has confirmed
	err   error
}

func (e *OwnCertificateError) Error() string {
	return fmt.Sprintf("own-certificate %s %s %t", e.Host, e.Code, e.Other)
}

func (e *OwnCertificateError) Unwrap() error { return e.err }

// ownCode has 80 bits of the certificate's checksum. The server has the same function (internal/owncert).
func ownCode(der []byte) string {
	sum := sha256.Sum256(der)
	c := base32.StdEncoding.EncodeToString(sum[:10])
	return c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
}

// confirmed holds an *http.Transport for each host whose certificate the person has confirmed.
var confirmed sync.Map

// Trust takes this certificate from now on.
func (c OwnCertificate) Trust() {
	t := httpTransport.Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		if code := ownCode(s.PeerCertificates[0].Raw); code != c.Code {
			return &OwnCertificateError{OwnCertificate{c.Host, code}, true, nil}
		}
		return nil
	}}
	confirmed.Store(c.Host, t)
}

// Transport is the only way to the management server.
var Transport http.RoundTripper = transport{}

type transport struct{}

func (transport) RoundTrip(r *http.Request) (*http.Response, error) {
	t, known := confirmed.Load(r.URL.Host)
	if known {
		res, err := t.(*http.Transport).RoundTrip(r)
		if other := (*OwnCertificateError)(nil); !errors.As(err, &other) {
			return res, err
		} // perhaps the server has one by now that the system knows
		if r.GetBody != nil {
			r = r.Clone(r.Context())
			r.Body, _ = r.GetBody()
		}
	}
	res, err := httpTransport.RoundTrip(r)
	if bad := (*tls.CertificateVerificationError)(nil); errors.As(err, &bad) && net.ParseIP(r.URL.Hostname()) != nil {
		err = &OwnCertificateError{OwnCertificate{r.URL.Host, ownCode(bad.UnverifiedCertificates[0].Raw)}, known, err}
	}
	return res, err
}
