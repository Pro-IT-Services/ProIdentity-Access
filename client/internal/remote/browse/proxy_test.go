package browse

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/reach"
	"proidentity/remote/text"
)

// network is what stands behind the device in between: only addresses in it answer.
type network struct {
	target access.Target
	real   map[string]string
	mu     sync.Mutex
	went   []string
}

func (n *network) dial(encrypted bool, address string) (net.Conn, error) {
	w, err := reach.Page(n.target, encrypted, address)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, address)
	}
	n.mu.Lock()
	n.went = append(n.went, address)
	n.mu.Unlock()
	c, err := net.Dial("tcp", n.real[address])
	if err != nil || !encrypted {
		return c, err
	}
	x := tls.Client(c, reach.TLS(w))
	return x, x.Handshake()
}
func (n *network) Dial(_ context.Context, _, address string) (net.Conn, error) {
	return n.dial(false, address)
}
func (n *network) DialTLS(_ context.Context, _, address string) (net.Conn, error) {
	return n.dial(true, address)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func oldTLS() *tls.Config {
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switch"}, NotAfter: time.Now().Add(-time.Hour)}
	return &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
		Certificates: []tls.Certificate{{Certificate: [][]byte{must(x509.CreateCertificate(rand.Reader, c, c, k.Public(), k))}, PrivateKey: k}}}
}

var words = map[string]string{"through": "through SRV-01", "recorded": "Recorded", "recordedHint": "", "end": "End", "back": "Back", "reload": "Reload", "closeTab": "Close", "dismiss": "Close",
	"watched": "{names} is watching", "watchedMany": "{n} people are watching: {names}", "leads": "This link leads away from SWITCH-3", "noAnswer": "Nothing answers there", "saved": "{file} is saved", "notSaved": "{file} isn't saved", "badName": "Nothing was saved", "crashed": "crashed", "plain": "This page isn't encrypted"}

// newNetwork has one device, a switch at 192.0.2.7.
func newNetwork(t *testing.T, h http.Handler, encrypted bool) *network {
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	web, port := text.FoundWeb{Port: 80}, "80"
	if encrypted {
		s.TLS = oldTLS()
		sum := text.Hash(sha256.Sum256(s.TLS.Certificates[0].Certificate[0]))
		web, port = text.FoundWeb{Port: 443, Certificate: &sum, Old: true}, "443"
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return &network{target: access.Target{AccessTarget: text.AccessTarget{Address: "192.0.2.7"}, Found: &text.Found{Address: "192.0.2.7", Web: []text.FoundWeb{web}}}, real: map[string]string{"192.0.2.7:" + port: s.Listener.Addr().String()}}
}

// What the window's browser does with the proxy.
func TestProxy(t *testing.T) {
	for _, encrypted := range []bool{true, false} {
		t.Run(fmt.Sprint("encrypted ", encrypted), func(t *testing.T) {
			m := http.NewServeMux()
			m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Www-Authenticate"] = []string{"Negotiate", "NTLM", `Basic realm="switch"`, "nTlM abc"}
				w.Header().Set("Strict-Transport-Security", "max-age=99999999")
				w.Header().Set("Permissions-Policy", "usb=*")
				w.WriteHeader(401)
				fmt.Fprintf(w, "%s %s %q %q", r.Host, r.RemoteAddr[:4], r.Header.Get("Authorization"), r.Header.Get("Proxy-Authorization")+r.Header.Get("X-Forwarded-For"))
			})
			m.HandleFunc("GET /plan.png", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Disposition", `inline; filename="plán 3.png"`)
				fmt.Fprintf(w, "asked with %q", r.Header.Get(saveHeader))
			})
			m.HandleFunc("GET /socket", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "Upgrade")
				w.Header().Set("Upgrade", "websocket")
				w.WriteHeader(101)
				c, b, _ := http.NewResponseController(w).Hijack()
				defer c.Close()
				_, _ = io.CopyN(c, b, 4)
			})
			n := newNetwork(t, m, encrypted)
			trouble := make(chan error, 9)
			p := must(NewProxy(n.target, n, words, func(err error) { trouble <- err }))
			defer p.Close()
			roots := x509.NewCertPool()
			roots.AddCert(must(x509.ParseCertificate(p.Certificate)))
			client := func(user *url.Userinfo) *http.Client {
				way := &url.URL{Scheme: "http", Host: p.Address, User: user}
				return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(way), TLSClientConfig: &tls.Config{RootCAs: roots}}}
			}
			ours, start := client(url.UserPassword(p.User, p.Password)), reach.Start(n.target)
			get := func(c *http.Client, address, login string) (int, http.Header, string) {
				t.Helper()
				q := must(http.NewRequest("GET", address, nil))
				q.Header.Set("Authorization", login)
				if encrypted {
					q.Host = "another.example" // what a page calls the device leads nowhere else
				}
				a, err := c.Do(q)
				if err != nil {
					return 0, nil, err.Error()
				}
				defer a.Body.Close()
				return a.StatusCode, a.Header, string(must(io.ReadAll(a.Body)))
			}
			status, h, body := get(ours, start, "NTLM TlRMTVNTUAAB")
			if status != 401 || !slices.Equal(h.Values("Www-Authenticate"), []string{`Basic realm="switch"`}) || h.Get("Strict-Transport-Security") != "" || !strings.HasSuffix(body, ` "" ""`) ||
				!slices.Equal(h.Values("Permissions-Policy"), []string{noPermissions}) {
				t.Errorf("%d %v %s", status, h, body)
			}
			if _, _, body := get(ours, start, "Basic abc"); !strings.HasSuffix(body, ` "Basic abc" ""`) {
				t.Error("a login of the person doesn't arrive:", body)
			}
			for _, wrong := range []*url.Userinfo{nil, url.UserPassword(p.User, "x")} {
				if status, _, body := get(client(wrong), start, ""); status != 407 && !strings.Contains(body, "Proxy Authentication Required") {
					t.Errorf("without the password: %d %s", status, body)
				}
			}
			// Saving from the menu: whatever comes is a file, and the device doesn't hear of it.
			q0 := must(http.NewRequest("GET", start+"plan.png", nil))
			for saves, want := range map[string]string{"": "inline", "1": "attachment"} {
				q0.Header.Set(saveHeader, saves)
				a := must(ours.Do(q0))
				kind, says, _ := mime.ParseMediaType(a.Header.Get("Content-Disposition"))
				if b := string(must(io.ReadAll(a.Body))); kind != want || says["filename"] != "plán 3.png" || b != `asked with ""` {
					t.Errorf("%q: %s %q %s", saves, kind, says, b)
				}
				a.Body.Close()
			}
			before := len(n.went)
			for _, away := range []string{"http://192.0.2.8/", "https://192.0.2.8/", "http://192.0.2.7:8080/", "http://127.0.0.1/", "https://localhost/", "http://192.0.2.7:443/", "https://192.0.2.7:80/", "http://" + p.Address + "/"} {
				if status, _, body := get(ours, away, ""); status != 0 {
					t.Errorf("%s: %d %s", away, status, body)
				}
			}
			if len(n.went) != before {
				t.Errorf("the way was asked for %q", n.went[before:])
			}

			c := must(net.Dial("tcp", p.Address))
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			host := must(url.Parse(start)).Host + map[bool]string{true: ":443", false: ":80"}[encrypted]
			q := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: host}, Host: host, Header: http.Header{}}
			q.SetBasicAuth(p.User, p.Password)
			q.Header["Proxy-Authorization"] = q.Header["Authorization"]
			_ = q.Write(c)
			if a := must(http.ReadResponse(bufio.NewReader(c), q)); a.StatusCode != 200 {
				t.Fatal(a.Status)
			}
			if encrypted {
				c = tls.Client(c, &tls.Config{RootCAs: roots, ServerName: "192.0.2.7"})
			}
			_, _ = io.WriteString(c, "GET /socket HTTP/1.1\r\nHost: 192.0.2.7\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			in := bufio.NewReader(c)
			if a := must(http.ReadResponse(in, nil)); a.StatusCode != 101 {
				t.Fatal(a.Status)
			}
			_, _ = io.WriteString(c, "ping")
			if b, _ := io.ReadAll(in); string(b) != "ping" {
				t.Errorf("web socket: %q", b)
			}

			if encrypted { // from now on it shows another certificate
				other := text.Hash{1}
				n.target.Found.Web[0].Certificate = &other
				p.way.CloseIdleConnections()
				if status, _, body := get(ours, start, ""); status != 502 {
					t.Errorf("%d %s", status, body)
				}
				if err := <-trouble; !errors.Is(err, reach.ErrChanged) {
					t.Error(err)
				}
			}
			if len(trouble) > 0 {
				t.Error(<-trouble)
			}
		})
	}
}
