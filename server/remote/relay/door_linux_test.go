package relay

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"proidentity/remote/local"
	"proidentity/remote/local/fakecontrol"
	"proidentity/remote/text"
)

// Whoever comes to the private port as to a web page gets to Control's few calls for agents, and to nothing else. The relay itself lets in nobody
// without a certificate, as before.
func TestDoor(t *testing.T) {
	c := fakecontrol.Start(t, fakecontrol.RelayUser)
	c.Hello()
	s := server(t, c)
	c.Say(keyOf(s))
	fd, port := openPort(t, "tcp")
	c.Say(local.Message{Do: "listen", Sockets: []local.Socket{port}}, fd)
	s.Address = port.Addr.String()

	// Control's side: it reads first who comes, and then speaks HTTPS with its own certificate.
	l, err := local.ListenAny("unix", local.DoorPath(c.Run))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/program" {
			_, _ = w.Write(make([]byte, 40<<20))
			return
		}
		fmt.Fprint(w, r.RemoteAddr, " asks for ", r.URL.Path)
	}))
	web.EnableHTTP2 = true
	web.Listener = doorListener{l}
	web.StartTLS()
	defer web.Close()

	shown := func(cfg *tls.Config) (name string, err error) {
		cfg.InsecureSkipVerify = true
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", s.Address, cfg)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
			return "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 12)
		_, err = io.ReadFull(conn, b)
		return string(b), err
	}
	from := &net.Dialer{Timeout: 5 * time.Second}
	get := func() (string, error) {
		h := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: from.DialContext, ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
			VerifyConnection: func(x tls.ConnectionState) error {
				if !x.PeerCertificates[0].Equal(web.Certificate()) {
					return errors.New("a certificate of the relay")
				}
				return nil
			}}}}
		r, err := h.Get("https://" + s.Address + "/api")
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		return string(b), err
	}
	if got, err := get(); err != nil || got != "127.0.0.1:0 asks for /api" {
		t.Errorf("a web page: %q, %v", got, err)
	}
	if err := reaches(t, s, port.Addr); err != nil {
		t.Error("one with a certificate:", err)
	}
	// Whoever asks for no web page is somebody for the relay itself, and without a certificate he gets no answer to anything.
	if got, err := shown(&tls.Config{}); err == nil {
		t.Errorf("without a certificate: %q", got)
	}
	// Also with the certificate of somebody who was let in nobody gets further here than to those calls.
	app, _ := s.App("PC-1")
	if got, err := shown(&tls.Config{NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{{Certificate: [][]byte{app.PQ}, PrivateKey: app.Key.PQ}}}); err != nil || got != "HTTP/1.1 200" {
		t.Errorf("a web page with a certificate: %q, %v", got, err)
	}

	// Many at once take no place from the others.
	var open []net.Conn
	for range maxDoorEach {
		conn, err := tls.Dial("tcp", s.Address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(len(open), err)
		}
		open = append(open, conn)
	}
	if _, err := get(); err == nil {
		t.Error("one address has more than its places")
	}
	if err := reaches(t, s, port.Addr); err != nil {
		t.Error("while others ask for web pages:", err)
	}
	for _, c := range open {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := get(); err != nil {
		t.Error("the places aren't free again:", err)
	}

	// Some in the network take all places and stay. Somebody who came before them loads a program over a slow line.
	slow, err := tls.Dial("tcp", s.Address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	fmt.Fprint(slow, "GET /program HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	loaded := make(chan int64, 1)
	go func() {
		n := int64(0)
		for {
			i, err := io.CopyN(io.Discard, slow, 1<<20)
			if n += i; err != nil {
				loaded <- n
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	open = nil
	for i := range maxDoor {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i/maxDoorEach))}}
		conn, err := tls.DialWithDialer(d, "tcp", s.Address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(i, err)
		}
		defer conn.Close()
		open = append(open, conn)
	}
	from.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 1, 99)}
	for range 3 {
		if _, err := get(); err != nil {
			t.Error("while others hold all places, somebody new isn't answered:", err)
		}
	}
	from.LocalAddr = nil
	stays := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		return errors.Is(err, os.ErrDeadlineExceeded)
	}
	if stays(open[0]) || !stays(open[maxDoor-1]) {
		t.Error("another one has gone than the one who has taken nothing for longest")
	}
	if n := <-loaded; n < 40<<20 {
		t.Errorf("they have ended somebody's download after %d bytes", n)
	}
	for _, c := range open {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	for range maxNew { // some of these are refused, because the ones above count, too
		_, _ = get()
	}
	if _, err := get(); err == nil {
		t.Error("one address asks as often as it likes")
	}
	if err := reaches(t, s, port.Addr); err != nil {
		t.Error("after many others have asked for web pages:", err)
	}
	for range maxNew {
		_, _ = get()
	}
	conn, err := net.Dial("tcp", s.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second)) // it says nothing, and the relay doesn't even wait for that
	if n, err := conn.Read(make([]byte, 1)); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("whoever goes on asking is read all the same:", err)
	}
	c.Say(local.Message{Do: "idle"})
	if _, err := get(); err == nil {
		t.Error("switched off, it still answers")
	}
}

// Who makes room at the local place: whoever takes nothing any more, then one of the sender who has most places, then who has taken nothing for longest.
func TestWhoGoes(t *testing.T) {
	now := time.Now()
	for want, visits := range map[string][]struct {
		name, from string
		ago        time.Duration
	}{
		"takes nothing":      {{"loads", "10.0.0.1", time.Second}, {"loads, too", "10.0.0.1", 2 * time.Second}, {"takes nothing", "10.0.0.2", time.Minute}},
		"one of many":        {{"loads slowly", "10.0.0.1", 9 * time.Second}, {"one of many", "fd00::1", time.Second}, {"another one", "fd00::2", 0}},
		"longest of the two": {{"longest of the two", "10.0.0.1", 2 * time.Second}, {"the other one", "10.0.0.2", time.Second}},
	} {
		r, names := &relay{conns: map[net.Conn]*visit{}}, map[net.Conn]string{}
		for _, x := range visits {
			c, _ := net.Pipe()
			v := &visit{door: sender(netip.MustParseAddr(x.from))}
			v.moved.Store(now.Add(-x.ago).UnixNano())
			r.conns[c], names[c] = v, x.name
		}
		all, places := r.places()
		if got := names[r.goes(all, places, now.UnixNano())]; got != want {
			t.Errorf("%q goes, not %q", got, want)
		}
	}
}

type doorListener struct{ net.Listener }

func (l doorListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	id, err := local.ReadHeader(c)
	return doorConn{c, id}, err
}

type doorConn struct {
	net.Conn
	from text.ID
}

func (c doorConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16(c.from).Unmap(), 0))
}
