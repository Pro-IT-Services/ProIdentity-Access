package browse

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// through is a connection of the window's browser through the proxy, encrypted as the page is.
func through(t *testing.T, p *Proxy, to string) (net.Conn, error) {
	t.Helper()
	c, err := net.Dial("tcp", p.Address)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodConnect, "", nil)
	r.Host, r.URL = to, &url.URL{Opaque: to}
	r.SetBasicAuth(p.User, p.Password)
	r.Header["Proxy-Authorization"] = r.Header["Authorization"]
	_ = r.Write(c)
	head := make([]byte, len("HTTP/1.1 200 OK\r\n\r\n"))
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	certificate, _ := x509.ParseCertificate(p.Certificate)
	roots.AddCert(certificate)
	host, _, _ := net.SplitHostPort(to)
	x := tls.Client(c, &tls.Config{RootCAs: roots, ServerName: host})
	return x, x.Handshake()
}

// The browser of the window for VNC gets our page and one web socket, and nothing else of this computer or of
// the network.
func TestVNC(t *testing.T) {
	over, opened := make(chan bool, 2), make(chan bool, 2)
	files := fstest.MapFS{VNCPage: {Data: []byte("our page")}, "assets/vnc.js": {Data: []byte("script")}, "index.html": {Data: []byte("the app")}}
	p, err := NewVNC(Screen{Address: "192.0.2.20", Files: files, Words: map[string]string{"logIn": "Prihlásiť"}, Open: func() { opened <- true }, Over: func(refused bool) { over <- refused }, Dial: func(context.Context) (net.Conn, error) {
		here, there := net.Pipe()
		go func() {
			_, _ = io.WriteString(there, "RFB 003.008\n")
			_, _ = io.CopyN(there, there, 5)
			there.Close()
		}()
		return here, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ask := func(to, request string) string {
		c, err := through(t, p, to)
		if err != nil {
			return "nobody"
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, request+" HTTP/1.1\r\nHost: "+to+"\r\nConnection: close\r\n\r\n")
		b, _ := io.ReadAll(c)
		return string(b)
	}
	const here = "192.0.2.20:443"
	for request, want := range map[string]string{"GET /": "our page", "GET /assets/vnc.js": "script", "GET /words": "Prihlásiť", "GET /index.html": "404", "GET /src/remote/vnc.html": "404", "GET /assets/../index.html": "404", "POST /": "404", "GET /assets/x": "404"} {
		if got := ask(here, request); !strings.Contains(got, want) {
			t.Errorf("%s: %q", request, got)
		}
	}
	for _, elsewhere := range []string{"192.0.2.20:80", "192.0.2.21:443", "127.0.0.1:443", "example.com:443"} {
		if got := ask(elsewhere, "GET /"); got != "nobody" {
			t.Errorf("%s: %q", elsewhere, got)
		}
	}
	if r, err := http.Get("http://" + p.Address + "/"); err != nil || r.StatusCode != http.StatusProxyAuthRequired {
		t.Error("without the password of this window:", r, err)
	}

	const socket = "GET /vnc HTTP/1.1\r\nHost: " + here + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: https://192.0.2.20\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	c, err := through(t, p, here)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, socket)
	var got []byte
	b := make([]byte, 1000)
	for !bytes.Contains(got, []byte("RFB 003.008\n")) {
		n, err := c.Read(b)
		if got = append(got, b[:n]...); err != nil {
			t.Fatalf("%q %v", got, err)
		}
	}
	if !bytes.HasPrefix(got, []byte("HTTP/1.1 101")) {
		t.Errorf("%q", got)
	}
	if again := ask(here, "GET /vnc"); !strings.HasPrefix(again, "HTTP/1.1 410") {
		t.Errorf("a second connection: %q", again)
	}
	if got := ask(here, "POST /open"); !strings.HasPrefix(got, "HTTP/1.1 200") || len(opened) != 1 {
		t.Errorf("nobody hears that VNC is open: %q", got)
	}
	if got := ask(here, "POST /refused"); !strings.HasPrefix(got, "HTTP/1.1 200") {
		t.Errorf("%q", got)
	}
	_, _ = c.Write([]byte{0x82, 0x85, 0, 0, 0, 0, 'h', 'e', 'l', 'l', 'o'}) // a frame with five bytes
	if !<-over {
		t.Error("nobody hears that the login was refused")
	}
}
