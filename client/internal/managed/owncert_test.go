package managed

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func asksFor(t *testing.T, err error, other bool) OwnCertificate {
	t.Helper()
	var own *OwnCertificateError
	if !errors.As(err, &own) || own.Other != other {
		t.Fatalf("%v", err)
	}
	return own.OwnCertificate
}

func TestOwnCertificate(t *testing.T) {
	t.Cleanup(confirmed.Clear)
	heard := ""
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 99)
		n, _ := r.Body.Read(b)
		heard += string(b[:n])
	})
	s := httptest.NewTLSServer(serve)
	defer s.Close()
	post := func(url string) error {
		res, err := newHTTPClient().Post(url, "", strings.NewReader("password"))
		if err == nil {
			res.Body.Close()
		}
		return err
	}

	c := asksFor(t, post(s.URL), false)
	if c.Code != ownCode(s.Certificate().Raw) || "https://"+c.Host != s.URL {
		t.Error(c)
	}
	// At a name nobody is asked.
	if err := post(strings.Replace(s.URL, "127.0.0.1", "localhost", 1)); err == nil || errors.As(err, new(*OwnCertificateError)) {
		t.Error("at a name:", err)
	}
	// Another one than the confirmed one hears nothing, also at the same address.
	OwnCertificate{c.Host, "AAAA-AAAA-AAAA-AAAA"}.Trust()
	if again := asksFor(t, post(s.URL), true); again != c {
		t.Error(again)
	}
	if heard != "" {
		t.Fatal("the server has got", heard)
	}
	c.Trust()
	if err := post(s.URL); err != nil || heard != "password" {
		t.Error(err, heard)
	}
	if err := post(strings.Replace(s.URL, "127.0.0.1", "[::1]", 1)); err == nil {
		t.Error("it counts at another address, too")
	}
}

// The server shows the same code: server/internal/owncert/owncert_test.go.
func TestOwnCode(t *testing.T) {
	if c := ownCode([]byte("a certificate")); c != "QGWN-OYQU-B6TJ-FIKC" {
		t.Error(c)
	}
}
