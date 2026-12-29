// Package link makes the three connections of remote management: to the relay, through the
// relay to Control, and through the relay from the app to the agent. All of them are the
// same: TLS 1.3 with X25519MLKEM768 and ML-DSA-65 certificates, and right after it a second
// proof with a classic certificate. An attacker has to break both kinds to pass as somebody.
package link

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"proidentity/remote/clock"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

type Config struct {
	Self        Identity
	PQ, Classic []byte // own certificates
	Key         sign.Key
	Trust       Trust
	Now         func() time.Time // the agent's trusted time; nil = the computer's clock
}

const (
	proofLabel   = "EXPORTER-proidentity-access-link-v1"
	maxProofPart = 4096 // a P-256 certificate has about 500 bytes
	handshake    = 15 * time.Second
)

// running is replaced in tests, which can't sleep.
var running = clock.Now

// Conn is ready for data: both proofs of the other side are valid. It ends at the latest
// with the first of the four certificates it was opened with.
type Conn struct {
	plain          // everything but Read, Write and Close
	Peer  Identity // whom both certificates of the other side name
	// Keys are the ones with which the other side has proven itself. Whoever knows them from
	// elsewhere, from a ticket, an entry or the app's memory, must compare them: a hacked
	// server can have Peer issued a second time, for keys of its own.
	Keys   text.Pair
	server bool
	// Not for callers: whoever has it could take the keys of Channel a second time.
	tls    *tls.Conn
	taken  atomic.Bool // the keys of Channel
	end    time.Duration
	closed atomic.Bool
	timer  *time.Timer
}

type plain = net.Conn

// Client connects to exactly one identity.
func Client(ctx context.Context, c net.Conn, cfg Config, want Identity) (*Conn, error) {
	return cfg.link(ctx, c, false, func(got Identity) error {
		if got != want {
			return fmt.Errorf("this is %v, expected %v", got, want)
		}
		return nil
	})
}

// Server accepts a connection. allow decides about the other side's identity: for the
// relay and Control "known, not removed, this role may do this", for the agent "the app
// named in the ticket". It is asked once, after the other side has proven both of its keys
// and before our own proof is sent.
func Server(ctx context.Context, c net.Conn, cfg Config, allow func(Identity) error) (*Conn, error) {
	return cfg.link(ctx, c, true, allow)
}

func (cfg *Config) link(ctx context.Context, raw net.Conn, server bool, allow func(Identity) error) (_ *Conn, err error) {
	start := running()
	ctx, cancel := context.WithTimeout(ctx, handshake)
	defer cancel()
	// Closing is the only thing that stops every Read and Write below, whatever raw is.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	defer func() {
		if err != nil {
			raw.Close()
			err = fmt.Errorf("link: %w", err)
		}
	}()
	if cfg.Trust.pq == nil || cfg.Trust.classic == nil {
		return nil, errors.New("no trusted keys") // nil would mean the system's authorities
	}
	if allow == nil {
		return nil, errors.New("nobody decides who is allowed")
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}

	var peer holder
	t := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		Certificates:           []tls.Certificate{{Certificate: [][]byte{cfg.PQ}, PrivateKey: cfg.Key.PQ}},
		SessionTicketsDisabled: true, // and Go has no early data outside QUIC
		// Go's own check is about DNS names. Ours below runs on both sides, always, and
		// replaces it completely.
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
		VerifyConnection: func(s tls.ConnectionState) (err error) {
			if len(s.PeerCertificates) != 1 {
				return errors.New("exactly one certificate is expected")
			}
			if peer, err = check(s.PeerCertificates[0], cfg.Trust.pq, isMLDSA65, now()); err != nil {
				return err
			}
			if server {
				return nil // Go hasn't checked the client's signature yet, so this may be a copy
			}
			// Before our certificate leaves: an app's names its computer.
			return allow(peer.Identity)
		},
		Time: now,
	}
	c := tls.Client(raw, t)
	if server {
		c = tls.Server(raw, t)
	}
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	s := c.ConnectionState()
	if weak(s) {
		return nil, fmt.Errorf("connection is weaker than required: %s, %v, %s, resumed %v",
			tls.VersionName(s.Version), s.CurveID, tls.CipherSuiteName(s.CipherSuite), s.DidResume)
	}
	unique, err := s.ExportKeyingMaterial(proofLabel, nil, 32)
	if err != nil {
		return nil, err
	}

	theirs := s.PeerCertificates[0]
	own := proof(server, cfg.Self, cfg.PQ, theirs.Raw, unique)
	// The client's proof comes first, so a stranger gets nothing signed by our classic key.
	if !server {
		if err := sendProof(c, cfg, own); err != nil {
			return nil, err
		}
	}
	der, sig, err := readProof(c)
	if err != nil {
		return nil, fmt.Errorf("second proof: %w", err)
	}
	classic, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("second proof: %w", err)
	}
	second, err := check(classic, cfg.Trust.classic, isP256, now())
	if err != nil {
		return nil, fmt.Errorf("second proof: %w", err)
	}
	if second != peer {
		return nil, fmt.Errorf("second proof names %v %q, the first %v %q", second.Identity, second.computer, peer.Identity, peer.computer)
	}
	if !verifyProof(classic, sig, proof(!server, peer.Identity, theirs.Raw, cfg.PQ, unique)) {
		return nil, errors.New("second proof: wrong signature")
	}
	if server {
		if err := allow(peer.Identity); err != nil {
			return nil, err
		}
		if err := sendProof(c, cfg, own); err != nil {
			return nil, err
		}
	}

	conn := &Conn{plain: c, Peer: peer.Identity, server: server, tls: c}
	if conn.Keys, err = sign.PairOf(theirs.PublicKey.(*mldsa.PublicKey), classic.PublicKey); err != nil {
		return nil, err
	}
	if conn.end, err = cfg.end(now(), theirs, classic); err != nil {
		return nil, err
	}
	// Go's time stands still while the computer sleeps, so the 15 seconds are measured twice.
	if !stop() || running()-start > handshake {
		return nil, errors.New("stopped, or not finished after 15 seconds")
	}
	conn.timer = time.AfterFunc(time.Hour, conn.watch)
	conn.watch() // sets the real time
	return conn, nil
}

// weak looks at the finished connection. Our settings already enforce the first three, but a
// change in Go or in this file must not weaken a connection without anybody noticing.
func weak(s tls.ConnectionState) bool {
	return s.Version != tls.VersionTLS13 || s.CurveID != tls.X25519MLKEM768 || s.DidResume || !strongCipher(s.CipherSuite)
}

// proof is what a classic key signs: who I am, on which side I stand, both TLS
// certificates, and a value that exists only in this one connection. It can't be used
// again, sent back, or carried over by somebody in the middle.
func proof(server bool, who Identity, own, other, unique []byte) text.LinkProof {
	side := "client"
	if server {
		side = "server"
	}
	return text.LinkProof{Side: side, Role: string(who.Role), Identity: who.ID,
		Own: sha256.Sum256(own), Other: sha256.Sum256(other), Unique: text.Random(unique)}
}

func sendProof(w io.Writer, cfg *Config, p text.LinkProof) error {
	sum, err := text.Sum(p)
	if err != nil {
		return err
	}
	sig, err := cfg.Key.Classic.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return err
	}
	var b []byte
	for _, part := range [][]byte{cfg.Classic, sig} {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(part))), part...)
	}
	_, err = w.Write(b)
	return err
}

func readProof(r io.Reader) (cert, sig []byte, err error) {
	part := func() ([]byte, error) {
		var n [2]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint16(n[:])
		if size == 0 || size > maxProofPart {
			return nil, errors.New("wrong length")
		}
		b := make([]byte, size)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	if cert, err = part(); err == nil {
		sig, err = part()
	}
	return cert, sig, err
}

func verifyProof(classic *x509.Certificate, sig []byte, p text.LinkProof) bool {
	sum, err := text.Sum(p)
	return err == nil && ecdsa.VerifyASN1(classic.PublicKey.(*ecdsa.PublicKey), sum[:], sig)
}

// end is the moment, in running time, when the first certificate of either side runs out.
func (cfg *Config) end(now time.Time, theirs ...*x509.Certificate) (time.Duration, error) {
	for _, der := range [][]byte{cfg.PQ, cfg.Classic} {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return 0, err
		}
		theirs = append(theirs, c)
	}
	left := theirs[0].NotAfter.Sub(now)
	for _, c := range theirs {
		left = min(left, c.NotAfter.Sub(now))
	}
	return running() + left, nil
}

var errEnded = errors.New("link: the connection has ended")

func (c *Conn) ended() bool { return c.closed.Load() || running() >= c.end }

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.plain.Read(b)
	if c.ended() {
		c.Close()
		return 0, errEnded
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	if c.ended() {
		c.Close()
		return 0, errEnded
	}
	return c.plain.Write(b)
}

func (c *Conn) Close() error {
	c.closed.Store(true)
	c.timer.Stop()
	return c.plain.Close()
}

// watch closes a connection on which nothing happens. Go's timers stand still while the
// computer sleeps, so it looks at least once a minute.
func (c *Conn) watch() {
	if c.ended() {
		c.Close()
		return
	}
	c.timer.Reset(min(c.end-running(), time.Minute))
}
