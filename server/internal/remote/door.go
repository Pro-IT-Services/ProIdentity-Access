//go:build linux

package remote

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/owncert"
	"proidentity/internal/requestip"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The local place (papers/local.go): the calls for agents that everybody reaches on 443, for whoever comes to the private port without a
// certificate. The relay passes his bytes on (relay/door_linux.go), so the same senders are let in as there: only near ones, and only while
// remote management is on. The web address of the server, its proxy and the panel have nothing to do with it.

// agentCalls are those calls. All of them count the questions of each sender.
func (c *Control) agentCalls(r chi.Router) {
	counted := func(what string, f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !c.limits.stranger(what, requestip.ClientIP(r), 300, time.Minute) { // a whole branch office may come from one address
				refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many questions"))
				return
			}
			f(w, r)
		}
	}
	r.Post("/remote/agent/ask", func(w http.ResponseWriter, r *http.Request) { c.ask(w, r, nil) })
	r.Get("/remote/agent/server", counted("server", c.agentServer))
	r.Get("/remote/agent/install", counted("install", c.agentInstall))
	r.Get("/remote/agent/program", c.agentProgram)
	r.Get("/remote/agent/release", counted("release", c.agentRelease))
	r.Post("/remote/agent/steps", c.steps)
}

// takeTime is how long somebody at the local place may take nothing of an answer. A whole program takes longer over a slow line, so each piece of it has
// this time anew. Tests are faster.
var takeTime = 30 * time.Second

type inPieces struct{ http.ResponseWriter }

func (p inPieces) Write(b []byte) (int, error) {
	_ = http.NewResponseController(p.ResponseWriter).SetWriteDeadline(time.Now().Add(takeTime))
	return p.ResponseWriter.Write(b)
}

// openDoor waits there, with this server's own certificate. Without it everything goes on over the web address.
func (c *Control) openDoor(run, certificate string) (*http.Server, error) {
	own, err := owncert.Open(certificate)
	if err != nil {
		return nil, err
	}
	l, err := local.ListenAny("unix", local.DoorPath(run))
	if err != nil {
		return nil, err
	}
	sum := text.Hash(sha256.Sum256(own.Certificate[0]))
	r := chi.NewRouter()
	r.Use(func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(inPieces{w}, r) })
	}, afterwards)
	r.Route("/api/v1", func(r chi.Router) {
		c.agentCalls(r)
		r.Get("/remote/agent/here", func(w http.ResponseWriter, r *http.Request) { c.here(w, r, sum) })
	})
	d := &door{l, make(chan net.Conn), make(chan struct{})}
	s := &http.Server{Handler: byItself(r), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{own}},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, HTTP2: &http.HTTP2Config{WriteByteTimeout: takeTime}, ErrorLog: log.New(nothing{}, "", 0)}
	c.work.Go("door", func() { c.acceptDoor(d) })
	c.work.Go("local place", func() { _ = s.ServeTLS(d, "", "") })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.door = true
	return s, nil
}

// byItself takes away what only a web proxy says. Nobody comes through one here, so whoever writes such a header, also at the address of the proxy that
// this server trusts on 443, would only choose his own address for the limits.
func byItself(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP"} {
			r.Header.Del(name)
		}
		h.ServeHTTP(w, r)
	})
}

type nothing struct{} // strangers can't fill the log

func (nothing) Write(b []byte) (int, error) { return len(b), nil }

// door is a listener for those that the relay brings.
type door struct {
	*net.UnixListener
	came  chan net.Conn
	ended chan struct{}
}

func (d *door) Accept() (net.Conn, error) {
	select {
	case conn := <-d.came:
		return conn, nil
	case <-d.ended:
		return nil, net.ErrClosed
	}
}

// acceptDoor takes only connections of the relay, which says first from which address each one comes.
func (c *Control) acceptDoor(d *door) {
	defer close(d.ended)
	for {
		conn, err := d.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		user, err := local.User(conn)
		c.mu.Lock()
		ours := err == nil && c.relay.user >= 0 && user == c.relay.user
		c.mu.Unlock()
		if !ours {
			conn.Close()
			continue
		}
		c.work.Go("visitor", func() {
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			from, err := local.ReadHeader(conn)
			if err != nil || conn.SetReadDeadline(time.Time{}) != nil {
				conn.Close()
				return
			}
			select {
			case d.came <- &comes{conn, net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16(from).Unmap(), 0))}:
			case <-d.ended:
				conn.Close()
			}
		})
	}
}

type comes struct {
	net.Conn
	from net.Addr
}

func (c *comes) RemoteAddr() net.Addr { return c.from }

// here says who this server is, and proves it for this very connection: nobody in between has the key of its certificate. Whoever doesn't know
// the code of its main key hears that it is off.
func (c *Control) here(w http.ResponseWriter, r *http.Request, certificate text.Hash) {
	k := c.working()
	if !c.limits.stranger("here", requestip.ClientIP(r), 60, time.Minute) {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many questions"))
		return
	}
	if k != nil {
		if h, ok := papers.AsksHere(r.URL.Query(), k.server.MainKey); ok {
			h.MainKey, h.Time, h.Result = k.MainKey, uint64(time.Now().Unix()), "ok"
			signed, err := k.settings.Sign(text.AnswerHere{AnswerHead: h, Certificate: certificate})
			if err == nil {
				c.mu.Lock()
				permit := c.permit.Signed
				c.mu.Unlock()
				reply(w, papers.Here{AgentServer: papers.AgentServer{Server: k.server, Permit: permit}, Proof: signed})
				return
			}
			log.Printf("ERROR: remote management: %v", err)
		}
	}
	refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
}

// local are the addresses of the private port for installers: first the chosen ones in the local network, then those in the VPNs. None, if
// nobody would answer there now. The caller holds c.mu.
func (c *Control) local() []string {
	if !c.door || !c.on() || !c.relayStands() {
		return nil
	}
	var list []string
	for _, a := range c.setup.Listen {
		list = append(list, netip.AddrPortFrom(a, c.setup.Port).String())
	}
	var at []string
	for _, a := range papers.ForInstaller(append(list, c.relayAddresses()...)) {
		at = append(at, a.String())
	}
	return at
}

// leads says where an installer or a line leads that somebody makes at this address: to it, with the local addresses beside it. Without a permit
// for its domain only to those. The caller holds c.mu.
func (c *Control) leads(address string) (to string, at []netip.AddrPort, localOnly bool, err error) {
	at, err = papers.ForInstaller(c.local()), c.mayGoTo(address)
	if r, ok := errors.AsType[*refusal](err); ok && r.code == papers.CodeNeedsPermit && len(at) > 0 {
		return "https://" + at[0].String(), at, true, nil
	}
	return address, at, false, err
}
