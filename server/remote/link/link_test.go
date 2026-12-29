package link

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/text"
)

func TestConnection(t *testing.T) {
	client, server := ca.config(app), ca.config(relay)
	c, s := connected(t, client, server)
	if c.Peer != relay || s.Peer != app {
		t.Fatalf("identities: %v, %v", c.Peer, s.Peer)
	}
	if c.Keys != vectors.Must(server.Key.Public()) || s.Keys != vectors.Must(client.Key.Public()) {
		t.Error("not the other side's keys")
	}
	for _, x := range [][2]*Conn{{c, s}, {s, c}} {
		go x[0].Write([]byte("data"))
		if b := make([]byte, 4); vectors.Must(io.ReadFull(x[1], b)) != 4 || string(b) != "data" {
			t.Fatalf("got %q", b)
		}
	}
	// net/http takes a connection with this method for TLS and leaves HTTP/2 out. And whoever
	// has it could take the keys of Channel a second time.
	if _, ok := any(c).(interface{ ConnectionState() tls.ConnectionState }); ok {
		t.Error("shows its TLS state")
	}
	s.Close()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("goes on after the other side has closed it")
	}
	if _, err := s.Write([]byte("x")); err == nil {
		t.Error("goes on after it was closed")
	}
}

// Everything that has to be refused, once by our client and once by our server.
func TestRefused(t *testing.T) {
	other := newAuthority("other authority")
	ours := ca.config(app)
	ec := func(c elliptic.Curve) *ecdsa.PrivateKey { return vectors.Must(ecdsa.GenerateKey(c, rand.Reader)) }
	pq := func(p mldsa.Parameters) *mldsa.PrivateKey { return vectors.Must(mldsa.GenerateKey(p)) }

	type test struct {
		name string
		want string // part of the reason
		// change turns a correct other side into a wrong one
		change func(t *testing.T, e *evil)
	}
	tests := []test{
		{"nothing wrong", "", func(t *testing.T, e *evil) {}},

		{"wrong role", "expected|not allowed", func(t *testing.T, e *evil) { e.become(ca, Identity{Relay, agent.ID}) }},
		{"wrong identity", "expected|not allowed", func(t *testing.T, e *evil) { e.become(ca, Identity{Agent, vectors.ID("other agent")}) }},
		{"both certificates of another authority", "unknown authority", func(t *testing.T, e *evil) { e.become(other, agent) }},
		{"two certificates, the second is the authority's", "exactly one", func(t *testing.T, e *evil) { e.pq = append(e.pq, ca.PQ) }},
		{"two certificates, the second names somebody else", "exactly one", func(t *testing.T, e *evil) { e.pq = append(e.pq, ca.config(relay).PQ) }},
		{"classic certificate for TLS", "certificate uses ECDSA", func(t *testing.T, e *evil) { e.pq, e.pqKey = [][]byte{e.classic}, e.classicKey }},
		{"classic key signed by the ML-DSA authority", "certificate uses ECDSA", func(t *testing.T, e *evil) {
			k := ec(elliptic.P256())
			e.pq, e.pqKey = [][]byte{ca.signPQ(leaf(agent), k.Public())}, k
		}},
		{"ML-DSA-44", "certificate uses ML-DSA", func(t *testing.T, e *evil) {
			k := pq(mldsa.MLDSA44())
			e.pq, e.pqKey = [][]byte{ca.signPQ(leaf(agent), k.Public())}, k
		}},
		{"ML-DSA-65 signed by the classic authority", "certificate uses ML-DSA", func(t *testing.T, e *evil) {
			e.pq = [][]byte{ca.signClassic(leaf(agent), e.pqKey.Public())}
		}},
		{"the ML-DSA authority itself", "something else", func(t *testing.T, e *evil) { e.pq, e.pqKey = [][]byte{ca.PQ}, ca.Key.PQ }},

		{"only X25519", "handshake|key exchange|curve", func(t *testing.T, e *evil) {
			e.tls = func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }
		}},
		{"only P-256 with ML-KEM", "handshake|key exchange|curve", func(t *testing.T, e *evil) {
			e.tls = func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768} }
		}},
		{"only TLS 1.2", "version", func(t *testing.T, e *evil) {
			k := ec(elliptic.P256()) // Go has no ML-DSA in TLS 1.2
			e.pq, e.pqKey = [][]byte{ca.signClassic(leaf(agent), k.Public())}, k
			e.tls = func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
		}},

		{"data instead of a second proof", "second proof", func(t *testing.T, e *evil) {
			e.send = func(c *tls.Conn, _, _ []byte) { c.Write([]byte("GET / HTTP/1.1\r\n\r\n")) }
		}},
		{"end instead of a second proof", "second proof: EOF", func(t *testing.T, e *evil) { e.send = func(c *tls.Conn, _, _ []byte) { c.CloseWrite() } }},
		{"empty certificate in the second proof", "wrong length", func(t *testing.T, e *evil) { e.classic = nil }},
		{"certificate of more than 4,096 bytes in the second proof", "wrong length", func(t *testing.T, e *evil) { e.classic = make([]byte, 4097) }},
		{"second proof from an earlier connection", "wrong signature", func(t *testing.T, e *evil) {
			if err := e.against(t, ours); err != nil {
				t.Fatal(err)
			}
			old := e.right
			e.send = func(c *tls.Conn, _, _ []byte) { c.Write(old) }
		}},
		{"our own proof sent back", "second proof names", func(t *testing.T, e *evil) {
			if err := e.against(t, ours); err != nil { // a client hears ours only after its own
				t.Fatal(err)
			}
			old := e.heard
			e.send = func(c *tls.Conn, _, heard []byte) {
				if !e.server {
					heard = old
				}
				c.Write(heard)
			}
		}},
		{"second proof of another role", "second proof names", func(t *testing.T, e *evil) { e.classicOf(ca, Identity{Relay, agent.ID}) }},
		{"second proof of another device", "second proof names", func(t *testing.T, e *evil) { e.classicOf(ca, Identity{Agent, vectors.ID("other agent")}) }},
		{"second proof of another authority", "unknown authority", func(t *testing.T, e *evil) { e.classicOf(other, agent) }},
		{"second certificate stolen without its key", "wrong signature", func(t *testing.T, e *evil) { e.classicKey = ec(elliptic.P256()) }},
		{"ML-DSA certificate again as the second one", "certificate uses ML-DSA|wrong length", func(t *testing.T, e *evil) { e.classic = e.pq[0] }},
		{"P-384 as the classic key", "certificate uses ECDSA", func(t *testing.T, e *evil) {
			k := ec(elliptic.P384())
			e.classic, e.classicKey = ca.signClassic(leaf(agent), k.Public()), k
		}},
		{"Ed25519 as the classic key", "certificate uses Ed25519", func(t *testing.T, e *evil) {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			e.classic, e.classicKey = ca.signClassic(leaf(agent), k.Public()), k
		}},
		{"second certificate signed with SHA-384", "certificate uses ECDSA signed with ECDSA-SHA384", func(t *testing.T, e *evil) {
			c := leaf(agent)
			c.SignatureAlgorithm = x509.ECDSAWithSHA384
			e.classic = ca.signClassic(c, e.classicKey.Public())
		}},

		// The signature must cover every one of these.
		{"proof for the wrong side", "wrong signature", func(t *testing.T, e *evil) {
			e.proof = func(p *text.LinkProof) { p.Side = map[string]string{"client": "server", "server": "client"}[p.Side] }
		}},
		{"proof over another role", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Role = "relay" } }},
		{"proof over another identity", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Identity[0] ^= 1 } }},
		{"proof over another own certificate", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Own[0] ^= 1 } }},
		{"proof over another certificate of ours", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Other[0] ^= 1 } }},
		{"proof with the certificates exchanged", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Own, p.Other = p.Other, p.Own } }},
		{"proof over another connection's value", "wrong signature", func(t *testing.T, e *evil) { e.proof = func(p *text.LinkProof) { p.Unique[0] ^= 1 } }},
	}

	// What stands in a certificate, for both halves.
	for _, x := range []struct {
		name, want string
		id         Identity
		change     func(*x509.Certificate)
	}{
		{"nothing wrong, agent", "", agent, func(c *x509.Certificate) {}},
		{"nothing wrong, app", "", app, func(c *x509.Certificate) {}},
		{"run out", "expired", agent, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }},
		{"not valid yet", "not yet valid", agent, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
		{"no identity", "one identity", agent, func(c *x509.Certificate) { c.ExtraExtensions = nil }},
		{"two identities", "one identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(agent.String()), uri(relay.String())) }},
		{"also a DNS name", "one identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(agent.String()), dns("example.com")) }},
		{"only a DNS name", "one identity", agent, func(c *x509.Certificate) { withNames(c, true, dns(agent.String())) }},
		{"also a name that Go leaves out", "one identity", agent, func(c *x509.Certificate) {
			withNames(c, true, uri(agent.String()), asn1.RawValue{Class: 2, Tag: 8, Bytes: []byte{0x2a, 0x03}})
		}},
		{"identity that isn't meant as an address", "critical extension", agent, func(c *x509.Certificate) {
			withNames(c, true, asn1.RawValue{Class: asn1.ClassApplication, Tag: 6, Bytes: []byte(agent.String())})
		}},
		{"identity not marked as critical", "one identity", agent, func(c *x509.Certificate) { withNames(c, false, uri(agent.String())) }},
		{"identity with something behind it", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(agent.String()+"/")) }},
		{"identity in capitals", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(scheme+"agent/"+strings.ToUpper(agent.ID.String()))) }},
		{"identity one digit short", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(agent.String()[:len(agent.String())-1])) }},
		{"identity of another kind", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri("spiffe://agent/"+agent.ID.String())) }},
		{"identity without the kind", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri("agent/"+agent.ID.String())) }},
		{"identity that is a name", "no identity", agent, func(c *x509.Certificate) { withNames(c, true, uri(scheme+"agent/srv-7")) }},
		{"unknown role", "unknown role", agent, func(c *x509.Certificate) { withNames(c, true, uri(scheme+"admin/"+agent.ID.String())) }},
		{"may sign certificates", "something else", agent, func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }},
		{"an authority", "something else", agent, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }},
		{"no use named", "something else", agent, func(c *x509.Certificate) { c.KeyUsage = 0 }},
		{"for web servers", "something else", agent, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }},
		{"for an unknown use", "something else", agent, func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}} }},
		{"agent with the name of a computer", "names somebody", agent, func(c *x509.Certificate) { c.Subject.CommonName = "SRV-7" }},
		{"agent with the name of a company", "names somebody", agent, func(c *x509.Certificate) { c.Subject.Organization = []string{"Example"} }},
		{"agent with the name of a computer and of a company", "names somebody", agent, func(c *x509.Certificate) {
			c.Subject = pkix.Name{CommonName: "SRV-7", Organization: []string{"Example"}}
		}},
		{"app without the name of its computer", "name of the computer", app, func(c *x509.Certificate) { c.Subject = pkix.Name{} }},
		{"app with a hidden character in this name", "name of the computer", app, func(c *x509.Certificate) { c.Subject.CommonName = "PC\u200b1" }},
		{"app with the name of a person, too", "names somebody", app, func(c *x509.Certificate) { c.Subject.Organization = []string{"Somebody Else"} }},
	} {
		tests = append(tests, test{"ML-DSA certificate: " + x.name, x.want, func(t *testing.T, e *evil) {
			e.become(ca, x.id)
			c := leaf(x.id)
			x.change(c)
			e.pq[0] = ca.signPQ(c, e.pqKey.Public())
		}}, test{"classic certificate: " + x.name, x.want, func(t *testing.T, e *evil) {
			e.become(ca, x.id)
			c := leaf(x.id)
			x.change(c)
			e.classic = ca.signClassic(c, e.classicKey.Public())
		}})
	}
	tests = append(tests, test{"the two certificates name two computers", "second proof names", func(t *testing.T, e *evil) {
		e.become(ca, app)
		c := leaf(app)
		c.Subject.CommonName = "PC-2"
		e.classic = ca.signClassic(c, e.classicKey.Public())
	}})

	for _, tc := range tests {
		for _, server := range []bool{true, false} {
			t.Run(tc.name+map[bool]string{true: ", client refuses", false: ", server refuses"}[server], func(t *testing.T) {
				e := newEvil(ca, agent, server)
				tc.change(t, e)
				err := e.against(t, ours)
				if tc.want == "" {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				if err == nil {
					t.Fatal("accepted")
				}
				if !slices.ContainsFunc(strings.Split(tc.want, "|"), func(w string) bool { return strings.Contains(err.Error(), w) }) {
					t.Fatalf("refused for another reason than %q: %v", tc.want, err)
				}
				t.Log(err)
			})
		}
	}
}

func (e *evil) become(a *authority, id Identity) {
	x := newEvil(a, id, e.server)
	e.id, e.pq, e.pqKey, e.classic, e.classicKey = x.id, x.pq, x.pqKey, x.classic, x.classicKey
	e.proof = func(p *text.LinkProof) { p.Role, p.Identity = string(id.Role), id.ID }
	if id != app { // our side still waits for the right one
		e.id = agent
	}
}

func (e *evil) classicOf(a *authority, id Identity) {
	x := newEvil(a, id, e.server)
	e.classic, e.classicKey = x.classic, x.classicKey
	e.proof = func(p *text.LinkProof) { p.Role, p.Identity = string(id.Role), id.ID }
}

// The fixed test of the rules: AES-128 stands first in Go's list, as Go would have it.
func TestAES128(t *testing.T) {
	with, without := withAES, withoutAES
	defer func() { withAES, withoutAES = with, without }()
	weak := []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
	withAES, withoutAES = weak, weak
	for _, server := range []bool{true, false} {
		e := newEvil(ca, agent, server)
		if err := e.against(t, ca.config(app)); err == nil || !strings.Contains(err.Error(), "TLS_AES_128_GCM_SHA256") {
			t.Errorf("other side is the server: %v: %v", server, err)
		}
	}
}

// Every property by itself. Our settings never let the first three get this far.
func TestWeak(t *testing.T) {
	good := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384}
	if weak(good) {
		t.Error("the right one is refused")
	}
	for name, change := range map[string]func(*tls.ConnectionState){
		"TLS 1.2":            func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"classic exchange":   func(s *tls.ConnectionState) { s.CurveID = tls.X25519 },
		"P-256 with ML-KEM":  func(s *tls.ConnectionState) { s.CurveID = tls.SecP256r1MLKEM768 },
		"an old session":     func(s *tls.ConnectionState) { s.DidResume = true },
		"AES with 128 bits":  func(s *tls.ConnectionState) { s.CipherSuite = tls.TLS_AES_128_GCM_SHA256 },
		"nothing negotiated": func(s *tls.ConnectionState) { *s = tls.ConnectionState{} },
	} {
		s := good
		if change(&s); !weak(s) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Our order chooses 256 bits, with both kinds of processors and for both sides.
func TestStrongCiphers(t *testing.T) {
	with, without := withAES, withoutAES
	defer func() { withAES, withoutAES = with, without }()
	for _, list := range [][]uint16{with, without} {
		withAES, withoutAES = list, list
		c, s := connected(t, ca.config(app), ca.config(relay))
		if a, b := c.tls.ConnectionState().CipherSuite, s.tls.ConnectionState().CipherSuite; a != list[0] || b != list[0] {
			t.Errorf("%s, %s", tls.CipherSuiteName(a), tls.CipherSuiteName(b))
		}
		if !slices.Contains(list, tls.TLS_AES_128_GCM_SHA256) {
			t.Error("AES-128 is missing for other companies' servers")
		}
	}
}

// A client that proves nothing gets nothing signed with the classic key: not a single byte.
func TestClientProvesItselfFirst(t *testing.T) {
	for name, proof := range map[string][]byte{"nothing": nil, "a wrong proof": parts([]byte("no"), []byte("proof"))} {
		a, b := pipe(t)
		done := make(chan error, 1)
		go func() { _, err := Server(context.Background(), b, ca.config(relay), only(agent)); done <- err }()
		e := newEvil(ca, agent, false)
		c := tls.Client(a, &tls.Config{Certificates: []tls.Certificate{{Certificate: e.pq, PrivateKey: e.pqKey}}, InsecureSkipVerify: true})
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		c.Write(proof)
		c.CloseWrite()
		if got, _ := io.ReadAll(c); len(got) != 0 {
			t.Errorf("after %s the server sent %d bytes", name, len(got))
		}
		if <-done == nil {
			t.Errorf("accepted with %s", name)
		}
	}
}

// Whoever isn't allowed gets no classic signature either, and allow hears the whole identity.
func TestAllowIsAskedBeforeOurProof(t *testing.T) {
	e := newEvil(ca, agent, false)
	a, b := pipe(t)
	done := make(chan struct{})
	go func() { defer close(done); e.run(b) }()
	var asked []Identity
	_, err := Server(context.Background(), a, ca.config(relay), func(id Identity) error { asked = append(asked, id); return errors.New("was removed") })
	if err == nil || !strings.Contains(err.Error(), "was removed") || len(asked) != 1 || asked[0] != agent {
		t.Error(err, asked)
	}
	<-done
	if e.heard != nil {
		t.Error("somebody who isn't allowed got a proof")
	}
}

// Certificates aren't secret. Whoever has only a copy of them must not reach allow, which
// may count connections or use up a ticket.
func TestAllowHearsOnlyProvenIdentities(t *testing.T) {
	stolen := ca.config(relay).Key
	for name, change := range map[string]func(*evil){
		"nothing wrong":               func(e *evil) {},
		"without the ML-DSA key":      func(e *evil) { e.pqKey = stolen.PQ },
		"without the classic key":     func(e *evil) { e.classicKey = stolen.Classic },
		"without a second proof":      func(e *evil) { e.send = func(c *tls.Conn, _, _ []byte) { c.CloseWrite() } },
		"with somebody else's proof":  func(e *evil) { e.classicOf(ca, relay) },
		"with a proof for the server": func(e *evil) { e.proof = func(p *text.LinkProof) { p.Side = "server" } },
	} {
		t.Run(name, func(t *testing.T) {
			e, asked := newEvil(ca, agent, false), 0
			change(e)
			a, b := pipe(t)
			done := make(chan struct{})
			go func() { defer close(done); e.run(b) }()
			c, err := Server(context.Background(), a, ca.config(relay), func(Identity) error { asked++; return nil })
			if name == "nothing wrong" {
				if err != nil || asked != 1 {
					t.Error(err, asked)
				}
				c.Close()
			} else if err == nil || asked != 0 {
				t.Errorf("asked %d times, then %v", asked, err)
			}
			<-done
		})
	}
}

func TestNobodyDecides(t *testing.T) {
	a, b := pipe(t)
	go newEvil(ca, agent, false).run(b)
	if _, err := Server(context.Background(), a, ca.config(relay), nil); err == nil || !strings.Contains(err.Error(), "nobody decides") {
		t.Error(err)
	}
}

// The app's certificate names its computer. Only the right server may see it.
func TestAppShowsItselfOnlyToTheRightServer(t *testing.T) {
	for name, x := range map[string]struct {
		change func(*evil)
		shown  int
	}{
		"right server":                      {func(e *evil) {}, 1},
		"another device":                    {func(e *evil) { e.become(ca, Identity{Agent, vectors.ID("other agent")}) }, 0},
		"another role":                      {func(e *evil) { e.become(ca, Identity{Relay, agent.ID}) }, 0},
		"another authority":                 {func(e *evil) { e.become(newAuthority("other authority"), agent) }, 0},
		"right certificate without its key": {func(e *evil) { e.pqKey = ca.config(relay).Key.PQ }, 0},
	} {
		e := newEvil(ca, agent, true)
		x.change(e)
		a, b := pipe(t)
		ch := make(chan int)
		go func() {
			c := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{{Certificate: e.pq, PrivateKey: e.pqKey}}, ClientAuth: tls.RequireAnyClientCert})
			c.Handshake()
			b.Close()
			ch <- len(c.ConnectionState().PeerCertificates)
		}()
		if _, err := Client(context.Background(), a, ca.config(app), agent); err == nil {
			t.Errorf("%s: accepted without a second proof", name)
		}
		if n := <-ch; n != x.shown {
			t.Errorf("%s: saw %d certificates of the app", name, n)
		}
	}
}

// A hacked server can issue an identity again for keys of its own. Only the keys show it.
func TestSameIdentityWithOtherKeys(t *testing.T) {
	first, again := ca.config(agent), ca.config(agent)
	a, _ := connected(t, ca.config(app), first)
	b, _ := connected(t, ca.config(app), again)
	if a.Peer != b.Peer || a.Keys.PQ == b.Keys.PQ || a.Keys.Classic == b.Keys.Classic {
		t.Error("nobody can tell the two agents apart")
	}
}

// 15 seconds without a proof, in the time that Go measures.
func TestFifteenSeconds(t *testing.T) {
	for _, server := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			e, silent := newEvil(ca, agent, server), false
			e.send = func(*tls.Conn, []byte, []byte) { silent = true }
			a, b := net.Pipe()
			go e.run(b)
			start, ours := time.Now(), inBubble(ca.config(app))
			var err error
			if server {
				_, err = Client(context.Background(), a, ours, agent)
			} else {
				_, err = Server(context.Background(), a, ours, only(agent))
			}
			d := time.Since(start)
			synctest.Wait()
			if err == nil || d != 15*time.Second || !silent {
				t.Errorf("other side is the server: %v: %v after %v, came to the proof: %v", server, err, d, silent)
			}
		})
	}
	// Somebody who doesn't even begin.
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		start := time.Now()
		_, err := Server(context.Background(), a, ca.config(app), only(agent))
		if d := time.Since(start); err == nil || d != 15*time.Second {
			t.Errorf("%v after %v", err, d)
		}
	})
}

// The computer sleeps while the connection is made. Go's time doesn't notice that.
func TestFifteenSecondsWithSleep(t *testing.T) {
	for _, x := range []struct {
		slept time.Duration
		ok    bool
	}{{14 * time.Second, true}, {16 * time.Second, false}} {
		for _, server := range []bool{true, false} {
			e := newEvil(ca, agent, server)
			e.send = func(c *tls.Conn, right, _ []byte) { sleep(t, x.slept); c.Write(right) }
			if err := e.against(t, ca.config(app)); (err == nil) != x.ok {
				t.Errorf("slept %v: %v", x.slept, err)
			}
			skew.Store(0)
		}
	}
}

func TestStoppedByCaller(t *testing.T) {
	a, _ := pipe(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := Server(ctx, a, ca.config(relay), only(app)); err == nil {
		t.Error("goes on")
	}
}

func TestNoTrust(t *testing.T) {
	for name, change := range map[string]func(*Config){"none": func(c *Config) { c.Trust = Trust{} }, "no ML-DSA": func(c *Config) { c.Trust.pq = nil }, "no classic": func(c *Config) { c.Trust.classic = nil }} {
		ours := ca.config(app)
		change(&ours)
		if err := newEvil(ca, agent, true).against(t, ours); err == nil || !strings.Contains(err.Error(), "no trusted keys") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What somebody without a certificate learns: a role and a random ID, no name.
func TestStranger(t *testing.T) {
	a, b := pipe(t)
	ch := make(chan error, 1)
	go func() { _, err := Server(context.Background(), b, ca.config(relay), only(app)); ch <- err }()
	c := tls.Client(a, &tls.Config{InsecureSkipVerify: true})
	c.Handshake()
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Errorf("got %d bytes", len(got))
	}
	if <-ch == nil {
		t.Error("accepted without a certificate")
	}
	for _, x := range c.ConnectionState().PeerCertificates {
		if len(x.Subject.Names) != 0 || x.Issuer.String() != "CN="+vectors.ID("server").String() || len(x.URIs) != 1 || x.URIs[0].String() != relay.String() || len(x.DNSNames)+len(x.IPAddresses)+len(x.EmailAddresses) != 0 {
			t.Errorf("learns %v from %v, %v", x.Subject, x.Issuer, x.URIs)
		}
	}
}

// An old session must not be continued, even if the other side offers it.
func TestNoResumption(t *testing.T) {
	cache, client := tls.NewLRUClientSessionCache(8), ca.config(app)
	for i := range 3 { // a client that would like to resume
		a, b := pipe(t)
		ch := make(chan error, 1)
		go func() { _, err := Server(context.Background(), b, ca.config(relay), only(app)); ch <- err }()
		c := tls.Client(a, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{client.PQ}, PrivateKey: client.Key.PQ}}, InsecureSkipVerify: true, ClientSessionCache: cache, ServerName: "x"})
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		if c.ConnectionState().DidResume {
			t.Fatal("resumed at connection", i)
		}
		c.CloseWrite()
		io.Copy(io.Discard, c) // a ticket would arrive here
		if _, ok := cache.Get("x"); ok {
			t.Fatal("the server gave a ticket")
		}
		if <-ch == nil {
			t.Fatal("accepted without a second proof")
		}
	}
}

// The end of each of the four certificates ends the connection, on both sides, also when
// the computer sleeps, and also when nothing is sent.
func TestEndsWithCertificate(t *testing.T) {
	short := func(c Config, half int) Config {
		x := leaf(c.Self)
		x.NotAfter = time.Now().Add(10 * time.Minute)
		if half == 0 {
			c.PQ = ca.signPQ(x, c.Key.PQ.Public())
		} else {
			c.Classic = ca.signClassic(x, c.Key.Classic.Public())
		}
		return c
	}
	for which := range 4 {
		client, server := ca.config(app), ca.config(agent)
		if which < 2 {
			client = short(client, which)
		} else {
			server = short(server, which-2)
		}
		t.Run([]string{"client's ML-DSA", "client's classic", "server's ML-DSA", "server's classic"}[which], func(t *testing.T) {
			for _, reader := range []int{0, 1} {
				skew.Store(0)
				c, s := connected(t, client, server)
				from, to := []*Conn{s, c}[reader], []*Conn{c, s}[reader]
				_, sealed, err := from.Channel()
				if err != nil {
					t.Fatal(err)
				}
				_, opened, err := to.Channel()
				if err != nil {
					t.Fatal(err)
				}
				early, late := vectors.Must(sealed.Seal(Ping, nil)), vectors.Must(sealed.Seal(Ping, nil))
				sleep(t, 9*time.Minute)
				from.Write([]byte("ab"))
				b := make([]byte, 1)
				if _, err := to.Read(b); err != nil {
					t.Fatal("ended too early:", err)
				}
				if _, _, err := opened.Open(early); err != nil {
					t.Fatal("ended too early:", err)
				}
				sleep(t, time.Minute+time.Second)
				if n, err := to.Read(b); err == nil || n != 0 { // "b" has long been there
					t.Error("read after the end")
				}
				if _, err := from.Write([]byte("c")); err == nil {
					t.Error("written after the end")
				}
				if _, _, err := opened.Open(late); err == nil {
					t.Error("a datagram after the end")
				}
				if _, err := sealed.Seal(Ping, nil); err == nil {
					t.Error("sealed a datagram after the end")
				}
			}
		})
	}
}

func TestQuietConnectionEnds(t *testing.T) {
	for name, wait := range map[string]func(){
		"awake": func() {
			time.Sleep(30*24*time.Hour + time.Minute)
			skew.Store(int64(30*24*time.Hour + time.Minute))
			time.Sleep(time.Minute)
		},
		"asleep": func() { skew.Store(int64(31 * 24 * time.Hour)); time.Sleep(time.Minute) },
	} {
		synctest.Test(t, func(t *testing.T) {
			defer skew.Store(0)
			a, b := net.Pipe()
			c, s := connectOver(a, b, inBubble(ca.config(agent)), inBubble(ca.config(relay)), relay, only(agent))
			if c.err != nil || s.err != nil {
				t.Fatal(c.err, s.err)
			}
			got := make(chan error, 1)
			go func() { _, err := c.c.Read(make([]byte, 1)); got <- err }()
			time.Sleep(time.Hour)
			if len(got) != 0 {
				t.Errorf("%s: ended too early", name)
			}
			wait()
			synctest.Wait()
			if len(got) != 1 {
				t.Errorf("%s: still open", name)
			}
			c.c.Close()
			s.c.Close()
		})
	}
}

// throughRelay connects app and agent to a relay and then with each other inside. tamper
// may put itself between the two inner halves.
func throughRelay(t *testing.T, client, server, middle Config, tamper func(toApp, toAgent net.Conn)) (side, side) {
	appOut, relayApp := connected(t, client, middle)
	agentOut, relayAgent := connected(t, server, middle)
	go tamper(relayApp, relayAgent)
	return connectOver(appOut, agentOut, client, server, server.Self, only(client.Self))
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The app talks to the agent through a relay that does its job and writes everything down.
func TestThroughRelay(t *testing.T) {
	client, server := ca.config(app), ca.config(agent)
	var mu sync.Mutex
	var seen bytes.Buffer
	note := writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return seen.Write(p) })
	c, s := throughRelay(t, client, server, ca.config(relay), func(toApp, toAgent net.Conn) {
		go io.Copy(io.MultiWriter(toAgent, note), toApp)
		io.Copy(io.MultiWriter(toApp, note), toAgent)
	})
	if c.err != nil || s.err != nil {
		t.Fatal(c.err, s.err)
	}
	from, _, err := c.c.Channel()
	to, _, err2 := s.c.Channel()
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	secret := []byte("the password is not for the relay")
	if err := from.Send(Ping, secret); err != nil {
		t.Fatal(err)
	}
	if kind, b, err := to.Receive(); err != nil || kind != Ping || !bytes.Equal(b, secret) {
		t.Fatalf("got %v %q, %v", kind, b, err)
	}
	mu.Lock()
	defer mu.Unlock()
	for what, x := range map[string]string{"the text": string(secret), "the agent's identity": agent.ID.String(), "the app's identity": app.ID.String(), "the computer's name": "PC-ČITÁREŇ"} {
		if bytes.Contains(seen.Bytes(), []byte(x)) {
			t.Errorf("the relay can read %s", what)
		}
	}
	if seen.Len() < 20000 {
		t.Error("the test itself is wrong: the relay saw nothing")
	}
}

// A relay that tries to sit in the middle of the inner connection.
func TestRelayInTheMiddle(t *testing.T) {
	client, server, middle := ca.config(app), ca.config(agent), ca.config(relay)
	// It ends both inner connections itself. The certificates decide how far it gets.
	mitm := func(asAgent, asApp Config) func(net.Conn, net.Conn) {
		return func(toApp, toAgent net.Conn) {
			own := func(c Config) []tls.Certificate {
				return []tls.Certificate{{Certificate: [][]byte{c.PQ}, PrivateKey: c.Key.PQ}}
			}
			a := tls.Server(toApp, &tls.Config{Certificates: own(asAgent), ClientAuth: tls.RequireAnyClientCert})
			b := tls.Client(toAgent, &tls.Config{Certificates: own(asApp), InsecureSkipVerify: true})
			var wg sync.WaitGroup
			wg.Go(func() { a.Handshake() })
			wg.Go(func() { b.Handshake() })
			wg.Wait()
			go func() { io.Copy(a, b); a.Close() }() // carries the classic proofs over unchanged
			io.Copy(b, a)
			b.Close()
		}
	}
	for name, m := range map[string]func(net.Conn, net.Conn){
		"with its own certificate": mitm(middle, middle),
		// As if ML-DSA were broken: it holds both real certificates with their keys.
		"with both ML-DSA keys, passing the classic proofs on": mitm(server, client),
	} {
		t.Run(name, func(t *testing.T) {
			c, s := throughRelay(t, client, server, middle, m)
			t.Log("app:  ", c.err)
			t.Log("agent:", s.err)
			if c.err == nil || s.err == nil {
				t.Fatal("somebody accepted the relay in the middle")
			}
		})
	}
}
