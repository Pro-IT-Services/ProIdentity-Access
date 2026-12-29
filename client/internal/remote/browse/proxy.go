package browse

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/reach"
)

// Device is the way to the device, a reach.Session. It refuses every address that doesn't belong to it, and
// that is the one rule for all that the window's browser wants: links, redirects, scripts, names.
type Device interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	DialTLS(ctx context.Context, network, address string) (net.Conn, error)
}

// Proxy stands on this computer between the window's browser and the device. Only this window has the
// password for it. The browser sees another certificate than that of the device, which the app has checked.
type Proxy struct {
	Address        string
	User, Password string
	Certificate    []byte
	// Sends has files checked that the page gives to its device (sent.go), before anything of them goes there. nil: nobody checks them. Folder is where they wait.
	Sends  func(ctx context.Context, list []Sent) error
	Checks func() bool // whether that is so now
	Folder string

	encrypted func(host string) bool // whether there is an encrypted page at this address
	answer    func(w http.ResponseWriter, r *http.Request, scheme, host string)
	words     map[string]string
	trouble   func(error)
	server    *http.Server
	tls       *tls.Config
	way       *http.Transport
	stop      context.CancelFunc
}

// noPermissions: the browser would ask the person for some of these after a click, and nobody can answer for it.
const noPermissions = "camera=(), microphone=(), geolocation=(), display-capture=(), usb=(), hid=(), serial=(), bluetooth=()"

const perHost = 6 // connections, as a browser has. An old switch can't take many

// NewProxy begins to listen. trouble hears of errors that end the session: another certificate.
func NewProxy(t access.Target, d Device, words map[string]string, trouble func(error)) (*Proxy, error) {
	p := &Proxy{words: words, trouble: trouble, encrypted: func(host string) bool { _, err := reach.Page(t, true, host); return err == nil },
		way: &http.Transport{DialContext: d.Dial, DialTLSContext: d.DialTLS, MaxConnsPerHost: perHost, IdleConnTimeout: 30 * time.Second, DisableCompression: true}}
	p.answer = p.pass
	return p, p.listen(t.Found.Address)
}

func (p *Proxy) listen(address string) error {
	certificate, err := selfMade(address)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.Address, p.User, p.Password, p.Certificate = l.Addr().String(), rand.Text(), rand.Text(), certificate.Certificate[0]
	p.tls = &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	ctx, stop := context.WithCancel(context.Background())
	p.stop = stop
	p.server = &http.Server{Handler: http.HandlerFunc(p.outside), ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
	go p.server.Serve(l)
	return nil
}

func (p *Proxy) Close() {
	p.stop()
	_ = p.server.Close()
	if p.way != nil {
		p.way.CloseIdleConnections()
	}
}

func selfMade(address string) (c tls.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return c, err
	}
	now := time.Now()
	x := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: address}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP(address)}}
	b, err := x509.CreateCertificate(rand.Reader, x, x, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: key}, err
}

// outside is what the browser asks the proxy itself: a page without encryption, or a way to an address.
func (p *Proxy) outside(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password))
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="window"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		p.answer(w, r, r.URL.Scheme, r.URL.Host)
		return
	}
	c, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		c.Close()
		return
	}
	scheme := "http" // a web socket without encryption comes this way, too
	if p.encrypted(r.Host) {
		scheme, c = "https", tls.Server(c, p.tls)
	}
	inside := &http.Server{ErrorLog: p.server.ErrorLog, BaseContext: p.server.BaseContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) { p.answer(w, in, scheme, r.Host) })}
	_ = inside.Serve(&once{conn: c})
}

// once hands on one connection that is there already.
type once struct {
	conn net.Conn
	mu   sync.Mutex
}

func (o *once) Accept() (net.Conn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn == nil {
		return nil, net.ErrClosed
	}
	c := o.conn
	o.conn = nil
	return c, nil
}
func (o *once) Close() error   { return nil }
func (o *once) Addr() net.Addr { return &net.TCPAddr{} }

// pass asks the device. Where to is what the browser has asked the proxy for, never what a page calls it.
func (p *Proxy) pass(w http.ResponseWriter, r *http.Request, scheme, host string) {
	if parts, ok := carries(r); ok && p.Sends != nil && p.Checks() {
		over, err := p.holds(r, parts)
		if err != nil {
			refuses(w, p.words["fileRefused"])
			return
		}
		defer over()
	}
	saves := r.Header.Get(saveHeader) != ""
	r.Header.Del(saveHeader)
	(&httputil.ReverseProxy{
		Transport: p.way, FlushInterval: -1, ErrorLog: p.server.ErrorLog,
		Rewrite: func(x *httputil.ProxyRequest) {
			x.Out.URL.Scheme, x.Out.URL.Host = scheme, host
			if !harmless(x.Out.Header.Get("Authorization")) {
				x.Out.Header.Del("Authorization")
			}
		},
		ModifyResponse: func(a *http.Response) error {
			// With Negotiate and NTLM, Windows would send the page the person's own login.
			var asks []string
			for _, x := range a.Header.Values("WWW-Authenticate") {
				if harmless(x) {
					asks = append(asks, x)
				}
			}
			a.Header.Del("WWW-Authenticate")
			if asks != nil {
				a.Header["Www-Authenticate"] = asks
			}
			a.Header.Del("Strict-Transport-Security") // the window has one certificate for all ports
			a.Header.Del("Alt-Svc")
			a.Header.Set("Permissions-Policy", noPermissions)
			if saves {
				_, says, _ := mime.ParseMediaType(a.Header.Get("Content-Disposition"))
				a.Header.Set("Content-Disposition", cmp.Or(mime.FormatMediaType("attachment", says), "attachment")) // with the name, if the device gives one
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, reach.ErrElsewhere) {
				panic(http.ErrAbortHandler) // for the page it is as if nobody were there
			}
			if errors.Is(err, reach.ErrChanged) {
				p.trouble(err)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, notice, html.EscapeString(p.words["noAnswer"]))
		},
	}).ServeHTTP(w, r)
}

// saveHeader comes from the window, when somebody saves a picture or what lies behind a link. The device doesn't hear of it.
const saveHeader = "X-Proidentity-Save"

func harmless(login string) bool {
	kind, _, _ := strings.Cut(strings.TrimSpace(login), " ")
	return login == "" || strings.EqualFold(kind, "Basic") || strings.EqualFold(kind, "Digest")
}

// Places are those of Begin.Own.
func Places(t access.Target) (list []string) {
	for _, w := range t.Found.Web {
		scheme := "http"
		if w.Certificate != nil {
			scheme = "https"
		}
		for _, host := range []string{t.Address, t.Found.Address} {
			list = append(list, Place(&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, fmt.Sprint(w.Port))}))
		}
	}
	return list
}
