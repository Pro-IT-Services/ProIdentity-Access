package link

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"proidentity/remote/clock"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// skew is how long the computer has slept, for the tests.
var skew atomic.Int64

func init() {
	running = func() time.Duration { return clock.Now() + time.Duration(skew.Load()) }
}

func sleep(t *testing.T, d time.Duration) {
	skew.Add(int64(d))
	t.Cleanup(func() { skew.Store(0) })
}

// authority is a certificate authority that also signs what it never should.
type authority struct {
	Authority
	Trust
	pq, classic *x509.Certificate
}

func newAuthority(name string) *authority {
	a := &authority{Authority: vectors.Must(NewAuthority(vectors.ID("server"), vectors.Key(name), began))}
	a.Trust = vectors.Must(NewTrust(a.PQ, a.Classic))
	a.pq, a.classic = vectors.Must(x509.ParseCertificate(a.PQ)), vectors.Must(x509.ParseCertificate(a.Classic))
	return a
}

var (
	ca    = newAuthority("authority")
	app   = Identity{App, vectors.ID("app")}
	agent = Identity{Agent, vectors.ID("agent")}
	relay = Identity{Relay, vectors.ID("relay")}
)

// config is a correct side.
func (a *authority) config(id Identity) Config {
	k, computer := vectors.Must(sign.NewKey()), ""
	if id.Role == App {
		computer = "PC-ČITÁREŇ"
	}
	pq, classic, err := a.Issue(id, computer, vectors.Must(k.Public()), began)
	if err != nil {
		panic(err)
	}
	return Config{Self: id, PQ: pq, Classic: classic, Key: k, Trust: a.Trust}
}

// inBubble is for tests with synctest, whose time begins in the year 2000.
func inBubble(c Config) Config {
	c.Now = func() time.Time { return began }
	return c
}

var began = time.Now()

func only(want ...Identity) func(Identity) error {
	return func(got Identity) error {
		for _, w := range want {
			if got == w {
				return nil
			}
		}
		return errors.New("not allowed: " + got.String())
	}
}

// pipe is a pair of connected sockets on this computer.
func pipe(t testing.TB) (net.Conn, net.Conn) {
	l := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	defer l.Close()
	a := vectors.Must(net.Dial("tcp", l.Addr().String()))
	b := vectors.Must(l.Accept())
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

type side struct {
	c   *Conn
	err error
}

func connectOver(a, b net.Conn, client, server Config, want Identity, allow func(Identity) error) (side, side) {
	ch := make(chan side, 1)
	go func() { c, err := Server(context.Background(), b, server, allow); ch <- side{c, err} }()
	c, err := Client(context.Background(), a, client, want)
	return side{c, err}, <-ch
}

// connected is a good connection, client and server.
func connected(t testing.TB, client, server Config) (*Conn, *Conn) {
	t.Helper()
	a, b := pipe(t)
	c, s := connectOver(a, b, client, server, server.Self, only(client.Self))
	if c.err != nil || s.err != nil {
		t.Fatal(c.err, s.err)
	}
	t.Cleanup(func() { c.c.Close(); s.c.Close() })
	return c.c, s.c
}

// leaf is what Issue makes, before it is signed. Tests spoil it.
func leaf(id Identity) *x509.Certificate {
	t := &x509.Certificate{NotBefore: began.Add(-time.Hour), NotAfter: began.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if id.Role == App {
		t.Subject = pkix.Name{CommonName: "PC-ČITÁREŇ"}
	}
	return withNames(t, true, uri(id.String()))
}

func uri(s string) asn1.RawValue { return asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(s)} }
func dns(s string) asn1.RawValue { return asn1.RawValue{Class: 2, Tag: 2, Bytes: []byte(s)} }

func withNames(t *x509.Certificate, critical bool, names ...asn1.RawValue) *x509.Certificate {
	t.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: critical, Value: vectors.Must(asn1.Marshal(names))}}
	return t
}

func (a *authority) signPQ(t *x509.Certificate, pub crypto.PublicKey) []byte {
	return vectors.Must(create(t, a.pq, pub, a.Key.PQ))
}

func (a *authority) signClassic(t *x509.Certificate, pub crypto.PublicKey) []byte {
	return vectors.Must(create(t, a.classic, pub, a.Key.Classic))
}

// evil is another program on the other side, written apart from the code under test. It
// checks nothing, and each of its steps can be spoiled.
type evil struct {
	id         Identity
	server     bool
	pq         [][]byte // chain
	pqKey      crypto.Signer
	classic    []byte
	classicKey crypto.Signer
	tls        func(*tls.Config)
	proof      func(*text.LinkProof)
	send       func(c *tls.Conn, right, heard []byte) // instead of the right bytes
	right      []byte                                 // what the last connection sent and heard
	heard      []byte
}

func newEvil(a *authority, id Identity, server bool) *evil {
	c := a.config(id)
	return &evil{id: id, server: server, pq: [][]byte{c.PQ}, pqKey: c.Key.PQ, classic: c.Classic, classicKey: c.Key.Classic}
}

func parts(p ...[]byte) (b []byte) {
	for _, x := range p {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(x))), x...)
	}
	return b
}

func hearProof(c io.Reader) []byte {
	var out []byte
	for range 2 {
		n := make([]byte, 2)
		if _, err := io.ReadFull(c, n); err != nil {
			return nil
		}
		b := make([]byte, binary.BigEndian.Uint16(n))
		if _, err := io.ReadFull(c, b); err != nil {
			return nil
		}
		out = append(append(out, n...), b...)
	}
	return out
}

func (e *evil) run(raw net.Conn) {
	defer raw.Close()
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: e.pq, PrivateKey: e.pqKey}}, InsecureSkipVerify: true, ClientAuth: tls.RequireAnyClientCert}
	if e.tls != nil {
		e.tls(conf)
	}
	c := tls.Client(raw, conf)
	if e.server {
		c = tls.Server(raw, conf)
	}
	if c.Handshake() != nil {
		return
	}
	e.right, e.heard = nil, nil
	if e.server {
		e.heard = hearProof(c)
	}
	s := c.ConnectionState()
	p := text.LinkProof{Side: map[bool]string{false: "client", true: "server"}[e.server], Role: string(e.id.Role), Identity: e.id.ID,
		Own: sha256.Sum256(e.pq[0]), Other: sha256.Sum256(s.PeerCertificates[0].Raw),
		Unique: text.Random(vectors.Must(s.ExportKeyingMaterial("EXPORTER-proidentity-access-link-v1", nil, 32)))}
	if e.proof != nil {
		e.proof(&p)
	}
	sum := sha256.Sum256(vectors.Must(text.Bytes(p)))
	sig, err := e.classicKey.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil { // Ed25519 knows no digest
		sig = vectors.Must(e.classicKey.Sign(rand.Reader, sum[:], crypto.Hash(0)))
	}
	e.right = parts(e.classic, sig)
	if e.send != nil {
		e.send(c, e.right, e.heard)
	} else {
		c.Write(e.right)
	}
	if !e.server {
		e.heard = hearProof(c)
	}
	io.Copy(io.Discard, c) // until our side ends it, so that nothing gets lost on the way
}

// against lets our side, a correct one, meet the evil one.
func (e *evil) against(t *testing.T, ours Config) error {
	t.Helper()
	a, b := pipe(t)
	done := make(chan struct{})
	go func() { defer close(done); e.run(b) }()
	var c *Conn
	var err error
	if e.server {
		c, err = Client(context.Background(), a, ours, e.id)
	} else {
		c, err = Server(context.Background(), a, ours, only(e.id))
	}
	if c != nil {
		c.Close()
	}
	if (c == nil) == (err == nil) {
		t.Error("a connection and an error, or neither")
	}
	<-done
	return err
}
