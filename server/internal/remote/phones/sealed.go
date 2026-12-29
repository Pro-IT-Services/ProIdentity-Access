package phones

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"proidentity/remote/papers"
)

// ProIdentity's format "Extra protection" (section 7 of its API documentation). An answer that isn't
// sealed is never a success, and nothing is ever sent unsealed.

const (
	version   = 1
	sealed    = "application/proidentity-sealed"
	tolerance = 5 * time.Minute
	maxAnswer = 1 << 20
)

//go:embed roots.json
var rootsFile []byte

// Root is a pair of keys that signs ProIdentity's keys. Both signatures have to be right.
type Root struct {
	Ed25519 papers.Bytes `json:"ed25519"`
	MLDSA87 papers.Bytes `json:"mldsa87"`
}

func (r Root) id() string {
	sum := sha256.Sum256(append(bytes.Clone(r.Ed25519), r.MLDSA87...))
	return b64.EncodeToString(sum[:8])
}

func (r Root) check(statement, classic, pq []byte) error {
	message := append([]byte("proidentity-sealed-key-v1\x00"), statement...)
	k, err := mldsa.NewPublicKey(mldsa.MLDSA87(), r.MLDSA87)
	if err != nil || len(r.Ed25519) != ed25519.PublicKeySize {
		return errors.New("phones: a root key is damaged")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.Ed25519), message, classic) || mldsa.Verify(k, message, pq, nil) != nil {
		return errors.New("phones: a key that ProIdentity hasn't signed")
	}
	return nil
}

// serverKey is what requests are encrypted for.
type serverKey struct {
	id     [8]byte
	public hpke.PublicKey
	until  time.Time // then a new one is loaded
}

type Client struct {
	base   string
	roots  []Root
	apiKey string
	web    *http.Client

	mu  sync.Mutex
	key *serverKey
}

// present is a checked key of ProIdentity, a new one after a day.
func (c *Client) present(ctx context.Context, anew bool) (*serverKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key != nil && !anew && time.Now().Before(c.key.until) {
		return c.key, nil
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v2/sealed-keys", nil)
	if err != nil {
		return nil, err
	}
	r, err := c.web.Do(q)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	var list struct {
		Keys []struct {
			Statement papers.Bytes `json:"statement"`
			Root      string       `json:"root"`
			Ed25519   papers.Bytes `json:"ed25519"`
			MLDSA87   papers.Bytes `json:"mldsa87"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxAnswer)).Decode(&list); err != nil {
		return nil, fmt.Errorf("phones: ProIdentity's keys: %w", err)
	}
	err = errors.New("phones: ProIdentity shows no key")
	for _, k := range list.Keys { // the present one comes first
		for _, root := range c.roots {
			if root.id() != k.Root {
				continue
			}
			var found *serverKey
			if err = root.check(k.Statement, k.Ed25519, k.MLDSA87); err == nil {
				found, err = readKey(k.Statement, time.Now())
			}
			if err == nil {
				c.key = found
				return found, nil
			}
		}
	}
	return nil, err
}

func readKey(statement []byte, now time.Time) (*serverKey, error) {
	var s struct {
		V      int          `json:"v"`
		Use    string       `json:"use"`
		ID     papers.Bytes `json:"key_id"`
		Public papers.Bytes `json:"public_key"`
		From   int64        `json:"not_before"`
		Until  int64        `json:"not_after"`
	}
	if err := json.Unmarshal(statement, &s); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(s.Public)
	from, until := time.Unix(s.From, 0), time.Unix(s.Until, 0)
	if s.V != version || s.Use != "proidentity-sealed" || !bytes.Equal(s.ID, sum[:8]) || now.Before(from.Add(-tolerance)) || now.After(until.Add(tolerance)) {
		return nil, errors.New("phones: a key of ProIdentity that doesn't count now")
	}
	k, err := hpke.MLKEM1024P384().NewPublicKey(s.Public)
	return &serverKey{[8]byte(sum[:8]), k, until.Add(-24 * time.Hour)}, err
}

type requestHead struct {
	ID      string            `json:"id"`
	Time    int64             `json:"time"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
}

type answerHead struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
}

func info(what string, key [8]byte) []byte {
	return append(append([]byte("proidentity-sealed-v1 "+what), 0, version), key[:]...)
}

func pack(head any, body []byte) ([]byte, error) {
	h, err := json.Marshal(head)
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(len(h))), h...), body...), err
}

func unpack(b []byte, head any) (body []byte, err error) {
	if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
		return nil, ErrUnsealed
	}
	n := 4 + binary.BigEndian.Uint32(b)
	return b[n:], json.Unmarshal(b[4:n], head)
}

// answerKey is the key of an answer. Only the two sides of the request can calculate it.
func answerKey(secret, enc, nonce []byte) (cipher.AEAD, []byte, error) {
	prk, e1 := hkdf.Extract(sha512.New384, secret, append(bytes.Clone(enc), nonce...))
	key, e2 := hkdf.Expand(sha512.New384, prk, "key", 32)
	n, e3 := hkdf.Expand(sha512.New384, prk, "nonce", 12)
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	a, err := cipher.NewGCM(b)
	return a, n, err
}

// call sends one request and reads the answer into out.
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for try := 0; ; try++ {
		key, err := c.present(ctx, try > 0)
		if err != nil {
			return err
		}
		err = c.send(ctx, key, method, path, body, out)
		if r, ok := errors.AsType[*Refused](err); ok && r.Code == "sealed_key_unknown" && try == 0 {
			continue // it has a new key: load and check that one, and seal again, once
		}
		return err
	}
}

func (c *Client) send(ctx context.Context, key *serverKey, method, path string, body []byte, out any) error {
	head := requestHead{Time: time.Now().Unix(), Method: method, Path: path, Headers: map[string]string{"x-api-key": c.apiKey}}
	if body != nil {
		head.Headers["content-type"] = "application/json"
	}
	id := make([]byte, 16)
	rand.Read(id)
	head.ID = b64.EncodeToString(id)
	plain, err := pack(head, body)
	if err != nil {
		return err
	}
	enc, s, err := hpke.NewSender(key.public, hpke.HKDFSHA384(), hpke.AES256GCM(), info("request", key.id))
	if err != nil {
		return err
	}
	box, err := s.Seal(nil, plain)
	if err != nil {
		return err
	}
	b := append(append(append([]byte{version}, key.id[:]...), enc...), box...)
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v2/sealed", bytes.NewReader(b))
	if err != nil {
		return err
	}
	q.Header.Set("Content-Type", sealed)
	r, err := c.web.Do(q)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if b, err = io.ReadAll(io.LimitReader(r.Body, maxAnswer)); err != nil {
		return err
	}
	if r.StatusCode >= 400 { // it can be forged on the way, so it is only an error
		return refused(r.StatusCode, r.Header.Get("Retry-After"), b)
	}
	if r.Header.Get("Content-Type") != sealed || len(b) < 1+32 || b[0] != version {
		return ErrUnsealed
	}
	secret, err := s.Export("proidentity-sealed-v1 response", 32)
	if err != nil {
		return err
	}
	a, nonce, err := answerKey(secret, enc, b[1:33])
	if err != nil {
		return err
	}
	if plain, err = a.Open(nil, nonce, b[33:], nil); err != nil {
		return ErrUnsealed
	}
	var inner answerHead
	if body, err = unpack(plain, &inner); err != nil {
		return ErrUnsealed
	}
	if inner.Status < 200 || inner.Status > 299 {
		return refused(inner.Status, inner.Headers["retry-after"], body)
	}
	return json.Unmarshal(body, out)
}

func refused(status int, wait string, body []byte) error {
	r := &Refused{}
	_ = json.Unmarshal(body, r)
	r.Status = status
	if n, err := strconv.Atoi(wait); err == nil && n > 0 {
		r.Wait = min(time.Duration(n)*time.Second, 10*time.Minute)
	}
	return r
}
