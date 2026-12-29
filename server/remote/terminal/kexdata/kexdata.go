// Package kexdata is the part of the app that decides whether an SSH key
// exchange, reported by an agent that may be hacked, really took place with the
// approved machine. It calculates the session number (RFC 4253, section 7.2)
// itself and never uses one it was sent.
//
// Why the calculation and not only the host key's signature: whoever controls a
// machine also has its private host key and can sign the session number of
// ANOTHER server with it. Only the calculation shows that the approved host key
// is part of the number.
package kexdata

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Data is the first key exchange of a connection as the agent saw it. Nothing
// in it is trusted.
type Data struct {
	ClientVersion []byte // without line end
	ServerVersion []byte
	ClientInit    []byte // whole SSH_MSG_KEXINIT payload
	ServerInit    []byte
	// Packets are the key exchange messages between KEXINIT and NEWKEYS, both
	// directions, in the order in which they went over the line.
	Packets [][]byte
	// Secret is the shared secret without its length: the bytes of the mpint,
	// or of the string for mlkem768x25519-sha256. Whoever has it can read this SSH
	// connection, so it is never logged or stored.
	Secret []byte
}

// Result is what the app calculated itself.
type Result struct {
	SessionID []byte
	HostKey   ssh.PublicKey
	KexAlgo   string
	HostAlgo  string
}

// The form of the messages of one key exchange method.
type form int

const (
	formStrings form = iota // 30/31 with strings (ECDH, X25519, ML-KEM)
	formDH                  // 30/31 with mpints
	formGEX                 // 34, 31, 32, 33
)

type method struct {
	hash         crypto.Hash
	form         form
	secretString bool // K goes into the hash as a string, not as an mpint
}

// methods lists what the app accepts. Methods with SHA-1 are missing on purpose:
// collisions in SHA-1 can be bought, and a collision between a transcript with
// the approved host key and one with another server's would defeat everything
// here.
var methods = map[string]method{
	"mlkem768x25519-sha256":                {crypto.SHA256, formStrings, true},
	"curve25519-sha256":                    {crypto.SHA256, formStrings, false},
	"curve25519-sha256@libssh.org":         {crypto.SHA256, formStrings, false},
	"ecdh-sha2-nistp256":                   {crypto.SHA256, formStrings, false},
	"ecdh-sha2-nistp384":                   {crypto.SHA384, formStrings, false},
	"ecdh-sha2-nistp521":                   {crypto.SHA512, formStrings, false},
	"diffie-hellman-group14-sha256":        {crypto.SHA256, formDH, false},
	"diffie-hellman-group16-sha512":        {crypto.SHA512, formDH, false},
	"diffie-hellman-group-exchange-sha256": {crypto.SHA256, formGEX, false},
}

// hostAlgos maps the accepted host key algorithms to the signature format. No
// certificates (the approved key itself is compared) and no RSA with SHA-1.
var hostAlgos = map[string]string{
	ssh.KeyAlgoED25519:   ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256:  ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384:  ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521:  ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256: ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512: ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoMLDSA44:   ssh.KeyAlgoMLDSA44,
	ssh.KeyAlgoMLDSA65:   ssh.KeyAlgoMLDSA65,
	ssh.KeyAlgoMLDSA87:   ssh.KeyAlgoMLDSA87,
	// Post-quantum and classic together, in OpenSSH since 10.6.
	ssh.KeyAlgoMLDSA44Ed25519: ssh.KeyAlgoMLDSA44Ed25519,
}

// Accepted reports whether a kind of host key can be used at all.
func Accepted(keyType string) bool {
	return keyType == ssh.KeyAlgoRSA || hostAlgos[keyType] == keyType
}

const (
	msgKexInit   = 20
	maxInit      = 32 << 10
	maxPackets   = 4
	maxPacket    = 16 << 10
	maxSecret    = 2 << 10
	CookieLength = 16
)

// Verify checks the exchange and returns the session number. approved holds the
// proven host keys of the approved machine in wire form. cookie is the random
// value the app gave to the agent for this one connection; it must stand in the
// client's KEXINIT, so an exchange from before this request can't be passed on.
func Verify(d *Data, approved [][]byte, cookie []byte) (*Result, error) {
	if err := checkVersion(d.ClientVersion, "SSH-2.0-"); err != nil {
		return nil, fmt.Errorf("client version: %w", err)
	}
	if err := checkVersion(d.ServerVersion, "SSH-2.0-", "SSH-1.99-"); err != nil {
		return nil, fmt.Errorf("server version: %w", err)
	}
	client, err := parseInit(d.ClientInit)
	if err != nil {
		return nil, fmt.Errorf("client key exchange offer: %w", err)
	}
	server, err := parseInit(d.ServerInit)
	if err != nil {
		return nil, fmt.Errorf("server key exchange offer: %w", err)
	}
	if len(cookie) != CookieLength || !bytes.Equal(client.cookie, cookie) {
		return nil, errors.New("the exchange was not made for this request (random value missing)")
	}

	kexAlgo, ok := agree(client.lists[0], server.lists[0])
	if !ok {
		return nil, errors.New("no common key exchange method")
	}
	m, ok := methods[kexAlgo]
	if !ok {
		return nil, fmt.Errorf("key exchange method %q is not accepted", kexAlgo)
	}
	hostAlgo, ok := agree(client.lists[1], server.lists[1])
	if !ok {
		return nil, errors.New("no common host key algorithm")
	}
	sigFormat, ok := hostAlgos[hostAlgo]
	if !ok {
		return nil, fmt.Errorf("host key algorithm %q is not accepted", hostAlgo)
	}

	x, err := parseExchange(m.form, d.Packets)
	if err != nil {
		return nil, fmt.Errorf("key exchange messages: %w", err)
	}
	if !slices.ContainsFunc(approved, func(k []byte) bool { return bytes.Equal(k, x.hostKey) }) {
		return nil, errors.New("the host key is not one of the approved machine")
	}
	if err := checkSecret(m, d.Secret); err != nil {
		return nil, err
	}

	// Every field goes in with its own length, written here and not taken from
	// the agent. So bytes can't be moved from one field to the next.
	h := m.hash.New()
	for _, s := range [][]byte{d.ClientVersion, d.ServerVersion, d.ClientInit, d.ServerInit, x.hostKey} {
		writeString(h, s)
	}
	h.Write(x.middle)
	writeString(h, d.Secret)
	id := h.Sum(nil)

	key, err := ssh.ParsePublicKey(x.hostKey)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(x.signature, sig); err != nil || len(sig.Rest) > 0 {
		return nil, errors.New("host key signature is malformed")
	}
	if sig.Format != sigFormat {
		return nil, fmt.Errorf("host key signature has format %q, agreed was %q", sig.Format, sigFormat)
	}
	if err := key.Verify(id, sig); err != nil {
		return nil, fmt.Errorf("host key signature over the calculated session number: %w", err)
	}
	return &Result{SessionID: id, HostKey: key, KexAlgo: kexAlgo, HostAlgo: hostAlgo}, nil
}

func checkVersion(v []byte, prefixes ...string) error {
	if len(v) > 253 {
		return errors.New("too long")
	}
	if !slices.ContainsFunc(prefixes, func(p string) bool { return bytes.HasPrefix(v, []byte(p)) }) {
		return errors.New("wrong start")
	}
	for _, b := range v {
		if b < 0x20 || b == 0x7f {
			return errors.New("control character")
		}
	}
	return nil
}

type initMsg struct {
	cookie []byte
	lists  [10][]string
}

// parseInit is strict: exactly one message, nothing behind it.
func parseInit(p []byte) (*initMsg, error) {
	if len(p) > maxInit {
		return nil, errors.New("too long")
	}
	if len(p) < 1+CookieLength || p[0] != msgKexInit {
		return nil, errors.New("not a KEXINIT")
	}
	m := &initMsg{cookie: p[1 : 1+CookieLength]}
	r := reader{p[1+CookieLength:]}
	for i := range m.lists {
		s, ok := r.string()
		if !ok {
			return nil, errors.New("cut off")
		}
		if len(s) > 0 {
			m.lists[i] = strings.Split(string(s), ",")
		}
	}
	// first_kex_packet_follows: we never send one, and a server doesn't need
	// it. Refused, because it would add a message that belongs to no exchange.
	if len(r.b) != 5 {
		return nil, errors.New("wrong length")
	}
	if r.b[0] != 0 {
		return nil, errors.New("guessed key exchange packets are not accepted")
	}
	if !bytes.Equal(r.b[1:], []byte{0, 0, 0, 0}) {
		return nil, errors.New("reserved field is set")
	}
	return m, nil
}

// agree is the rule of RFC 4253, section 7.1: the client's first method that the
// server has too. The markers for extensions are no methods.
func agree(client, server []string) (string, bool) {
	for _, c := range client {
		if strings.HasPrefix(c, "ext-info-") || strings.HasPrefix(c, "kex-strict-") {
			continue
		}
		if slices.Contains(server, c) {
			return c, true
		}
	}
	return "", false
}

type exchange struct {
	hostKey, signature []byte
	middle             []byte // what stands between host key and K in the hash
}

func parseExchange(f form, packets [][]byte) (*exchange, error) {
	if len(packets) > maxPackets {
		return nil, errors.New("too many")
	}
	for _, p := range packets {
		if len(p) > maxPacket {
			return nil, errors.New("too long")
		}
	}
	types := make([]byte, 0, maxPackets)
	for _, p := range packets {
		if len(p) == 0 {
			return nil, errors.New("empty")
		}
		types = append(types, p[0])
	}
	want := []byte{30, 31}
	if f == formGEX {
		want = []byte{34, 31, 32, 33}
	}
	if !bytes.Equal(types, want) {
		return nil, fmt.Errorf("types %v, expected %v", types, want)
	}

	x := new(exchange)
	var mid []byte
	if f == formGEX {
		req := packets[0][1:]
		if len(req) != 12 {
			return nil, errors.New("wrong group request")
		}
		if binary.BigEndian.Uint32(req) < 2048 {
			return nil, errors.New("group with fewer than 2048 bits asked for")
		}
		mid = append(mid, req...)
		r := reader{packets[1][1:]}
		p, ok1 := r.mpint()
		g, ok2 := r.mpint()
		if !ok1 || !ok2 || len(r.b) > 0 {
			return nil, errors.New("wrong group")
		}
		if len(bytes.TrimLeft(p, "\x00")) < 2048/8 {
			return nil, errors.New("group has fewer than 2048 bits")
		}
		mid = appendString(appendString(mid, p), g)
		packets = packets[2:]
	}

	get := (*reader).string
	if f != formStrings {
		get = (*reader).mpint
	}
	r := reader{packets[0][1:]}
	clientPub, ok := get(&r)
	if !ok || len(r.b) > 0 {
		return nil, errors.New("wrong client message")
	}
	r = reader{packets[1][1:]}
	var ok1, ok2, ok3 bool
	x.hostKey, ok1 = r.string()
	serverPub, ok2 := get(&r)
	x.signature, ok3 = r.string()
	if !ok1 || !ok2 || !ok3 || len(r.b) > 0 {
		return nil, errors.New("wrong server message")
	}
	x.middle = appendString(appendString(mid, clientPub), serverPub)
	return x, nil
}

func checkSecret(m method, k []byte) error {
	if m.secretString {
		if len(k) != m.hash.Size() {
			return errors.New("shared secret has a wrong length")
		}
		return nil
	}
	if len(k) == 0 || len(k) > maxSecret || !canonicalMpint(k) {
		return errors.New("shared secret is not a positive number in its shortest form")
	}
	return nil
}

func canonicalMpint(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if b[0]&0x80 != 0 {
		return false // negative
	}
	return b[0] != 0 || (len(b) > 1 && b[1]&0x80 != 0)
}

type reader struct{ b []byte }

func (r *reader) string() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		return nil, false
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, true
}

func (r *reader) mpint() ([]byte, bool) {
	s, ok := r.string()
	return s, ok && len(s) > 0 && canonicalMpint(s)
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func writeString(w interface{ Write([]byte) (int, error) }, s []byte) {
	w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s))))
	w.Write(s)
}
