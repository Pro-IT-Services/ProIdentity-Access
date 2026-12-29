package way

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Requests sends HTTP/2 over one connection: "http://control/v1/app/devices". When the
// connection has ended, every request fails, and the caller makes a new link.
func Requests(c net.Conn) *http.Client {
	var once sync.Once
	t := &http.Transport{Protocols: onlyHTTP2(), HTTP2: alive(), MaxConnsPerHost: 1, // all requests share the one connection
		DialContext: func(context.Context, string, string) (_ net.Conn, err error) {
			err = errors.New("way: the connection has ended")
			once.Do(func() { err = nil })
			return c, err
		}}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Serve answers the requests of one connection until it ends. So h belongs to exactly one
// caller, the Peer of the link. That it was let in once isn't a permission: h asks again at
// every call whether this one still may.
func Serve(c net.Conn, h http.Handler) {
	o := &one{Conn: c, ended: make(chan struct{})}
	s := &http.Server{Handler: h, Protocols: onlyHTTP2(), HTTP2: alive(), ReadHeaderTimeout: 10 * time.Second}
	_ = s.Serve(o) // it always ends with an error: there is no second connection
}

func onlyHTTP2() *http.Protocols {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true) // the link below encrypts
	return p
}

// alive notices a side that has gone without a word.
func alive() *http.HTTP2Config {
	return &http.HTTP2Config{SendPingTimeout: 20 * time.Second, PingTimeout: 10 * time.Second}
}

// one is a connection and the listener that has only this one. Embedding the interface also
// keeps the method ConnectionState away from Go's server, which would take it for TLS.
type one struct {
	net.Conn
	given, closed sync.Once
	ended         chan struct{}
}

func (o *one) Accept() (c net.Conn, err error) {
	o.given.Do(func() { c = connOf{o} })
	if c == nil {
		<-o.ended
		err = net.ErrClosed
	}
	return c, err
}

func (o *one) Addr() net.Addr { return o.LocalAddr() }

func (o *one) Close() error { return nil } // of the listener

type connOf struct{ *one }

func (c connOf) Close() error {
	c.closed.Do(func() { close(c.ended) })
	return c.Conn.Close()
}
