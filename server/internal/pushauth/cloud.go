package pushauth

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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProIdentity's format "Extra protection" (section 7 of docs/proidentity-api.md): a second encryption inside HTTPS.
// An answer that isn't encrypted is never a success, and a request that failed is never sent again without it.

const (
	version   = 1
	sealed    = "application/proidentity-sealed"
	tolerance = 5 * time.Minute
	// maxAnswer bounds what a reply may make this server hold.
	maxAnswer = 1 << 20
	// farthest is how wrong this server's clock may be. ProIdentity's own time is taken instead.
	farthest = time.Hour
)

var (
	// ErrNoAnswer means that nothing usable came back: ProIdentity can't be reached,
	// or didn't answer in time. Whether it got the request is not known.
	ErrNoAnswer = errors.New("no answer from ProIdentity")
	// ErrUnsealed means that what came back isn't encrypted by ProIdentity, so it counts for nothing.
	ErrUnsealed = fmt.Errorf("%w: what came back isn't from ProIdentity", ErrNoAnswer)
	// ErrClock means that ProIdentity's keys don't count at the time that this server's clock shows.
	ErrClock = fmt.Errorf("%w: its keys don't count at the time of this server's clock", ErrNoAnswer)
)

var b64 = base64.RawURLEncoding

// Bytes stand in JSON as ProIdentity writes them.
type Bytes []byte

func (b Bytes) MarshalText() ([]byte, error) { return b64.AppendEncode(nil, b), nil }

func (b *Bytes) UnmarshalText(s []byte) (err error) {
	*b, err = b64.AppendDecode(nil, s)
	return err
}

//go:embed roots.json
var rootsFile []byte

// Root is a pair of keys that signs ProIdentity's keys. Both signatures have to be right.
type Root struct {
	Ed25519 Bytes `json:"ed25519"`
	MLDSA87 Bytes `json:"mldsa87"`
}

func (r Root) id() string {
	sum := sha256.Sum256(append(bytes.Clone(r.Ed25519), r.MLDSA87...))
	return b64.EncodeToString(sum[:8])
}

func (r Root) check(statement, classic, pq []byte) error {
	message := append([]byte("proidentity-sealed-key-v1\x00"), statement...)
	k, err := mldsa.NewPublicKey(mldsa.MLDSA87(), r.MLDSA87)
	if err != nil || len(r.Ed25519) != ed25519.PublicKeySize {
		return errors.New("a root key of ProIdentity is damaged in this program")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.Ed25519), message, classic) || mldsa.Verify(k, message, pq, nil) != nil {
		return fmt.Errorf("%w: a key without ProIdentity's signature", ErrUnsealed)
	}
	return nil
}

// Cloud is ProIdentity, for everything on this server that asks it.
type Cloud struct {
	base       string
	roots      []Root
	web        *http.Client
	enrolments enrolTurns
	// Changed gets something when ProIdentity takes requests with a key in another way than this server sends
	// them. Somebody then has to find out how (Check).
	Changed chan struct{}

	turn  chan struct{} // guards key, also while a new one is loaded
	key   *serverKey
	clock atomic.Int64 // seconds by which ProIdentity's clock is ahead of ours, once that has brought an answer
}

// NewCloud is for the stand-in, too, which has root keys of its own.
func NewCloud(base string, roots []Root) *Cloud {
	return &Cloud{base: base, roots: roots, Changed: make(chan struct{}, 1), turn: make(chan struct{}, 1), web: &http.Client{
		Timeout: 15 * time.Second,
		// The API doesn't redirect, and the key must not follow one elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

var clouds sync.Map // by address

// Here is the ProIdentity that this server talks to, the same one for all parts of it. Only the environment can
// name another address (for the development service and for tests), never a setting, as whoever answers there
// decides who gets signed in. It must be https, except on this machine.
func Here() *Cloud {
	base := "https://verify.proidentity.cloud"
	if raw := strings.TrimRight(strings.TrimSpace(os.Getenv("PROIDENTITY_PUSH_BASE_URL")), "/"); raw != "" {
		u, err := url.Parse(raw)
		if err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
			base = raw
		} else {
			log.Printf("warn: PROIDENTITY_PUSH_BASE_URL ignored: it must be an https address")
		}
	}
	if c, ok := clouds.Load(base); ok {
		return c.(*Cloud)
	}
	roots, err := pinnedRoots()
	if err != nil {
		log.Printf("ERROR: ProIdentity's root keys: %v", err) // without them nothing encrypted counts
	}
	c, _ := clouds.LoadOrStore(base, NewCloud(base, roots))
	return c.(*Cloud)
}

// serverKey is what requests are encrypted for.
type serverKey struct {
	id           [8]byte
	public       hpke.PublicKey
	renew, until time.Time
}

// present is a checked key of ProIdentity, not the refused one. After a day it loads a new one, and nobody waits for that while the
// present one is still valid.
func (c *Cloud) present(ctx context.Context, refused *serverKey) (*serverKey, error) {
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrNoAnswer, ctx.Err())
	}
	now := time.Now()
	if c.key != nil && c.key != refused && now.Before(c.key.until) {
		if now.After(c.key.renew) {
			c.key.renew = now.Add(time.Minute) // if it can't be had, that is the next try
			go c.renew()
		}
		return c.key, nil
	}
	k, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	c.key = k
	return k, nil
}

func (c *Cloud) renew() {
	k, err := c.load(context.Background()) // c.web ends it
	if err != nil {
		log.Printf("ProIdentity: no new key yet, so the present one stays: %v", err)
		return
	}
	c.turn <- struct{}{}
	defer func() { <-c.turn }()
	if c.key == nil || k.until.After(c.key.until) {
		c.key = k
	}
}

func (c *Cloud) load(ctx context.Context) (*serverKey, error) {
	status, _, b, err := c.send(ctx, http.MethodGet, "/api/v2/sealed-keys", nil, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d for its keys", ErrNoAnswer, status)
	}
	var list struct {
		Keys []struct {
			Statement Bytes  `json:"statement"`
			Root      string `json:"root"`
			Ed25519   Bytes  `json:"ed25519"`
			MLDSA87   Bytes  `json:"mldsa87"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%w: its keys can't be read", ErrUnsealed)
	}
	err = fmt.Errorf("%w: no key that we could check", ErrUnsealed)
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
				return found, nil
			}
		}
	}
	return nil, err
}

func readKey(statement []byte, now time.Time) (*serverKey, error) {
	var s struct {
		V      int    `json:"v"`
		Use    string `json:"use"`
		ID     Bytes  `json:"key_id"`
		Public Bytes  `json:"public_key"`
		From   int64  `json:"not_before"`
		Until  int64  `json:"not_after"`
	}
	if err := json.Unmarshal(statement, &s); err != nil {
		return nil, fmt.Errorf("%w: a key that can't be read", ErrUnsealed)
	}
	sum := sha256.Sum256(s.Public)
	from, until := time.Unix(s.From, 0), time.Unix(s.Until, 0)
	if s.V != version || s.Use != "proidentity-sealed" || !bytes.Equal(s.ID, sum[:8]) {
		return nil, fmt.Errorf("%w: a key for something else", ErrUnsealed)
	}
	if now.Before(from.Add(-tolerance)) || now.After(until.Add(tolerance)) {
		return nil, ErrClock
	}
	k, err := hpke.MLKEM1024P384().NewPublicKey(s.Public)
	return &serverKey{[8]byte(sum[:8]), k, until.Add(-24 * time.Hour), until}, err
}

// Signer is a key pair of this server, and the ID that ProIdentity shows for it. With one, a stolen API key alone
// is useless.
type Signer struct {
	ID   string `json:"id,omitempty"`
	Seed string `json:"seed,omitempty"`
}

// NewSigner makes a pair that nobody knows yet.
func NewSigner() Signer {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	return Signer{Seed: b64.EncodeToString(seed)}
}

func (s Signer) private() ed25519.PrivateKey {
	seed, err := b64.DecodeString(s.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil
	}
	return ed25519.NewKeyFromSeed(seed)
}

// Public is the half for ProIdentity's panel, "" without a pair.
func (s Signer) Public() string {
	k := s.private()
	if k == nil {
		return ""
	}
	return b64.EncodeToString(k.Public().(ed25519.PublicKey))
}

type proof struct {
	Key string `json:"key"`
	Sig string `json:"sig"`
}

// prove signs one request (section 7.5).
func (s Signer) prove(h requestHead, body []byte) *proof {
	k := s.private()
	if k == nil || s.ID == "" {
		return nil
	}
	key, content := sha256.Sum256([]byte(h.Headers["x-api-key"])), sha256.Sum256(body)
	text := strings.Join([]string{"proidentity-proof-v1", h.ID, strconv.FormatInt(h.Time, 10), h.Method, h.Path,
		b64.EncodeToString(key[:]), b64.EncodeToString(content[:])}, "\x00")
	return &proof{s.ID, b64.EncodeToString(ed25519.Sign(k, []byte(text)))}
}

type requestHead struct {
	ID      string            `json:"id"`
	Time    int64             `json:"time"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Proof   *proof            `json:"proof,omitempty"`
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

// answer is what ProIdentity has said to one request.
type answer struct {
	status int
	wait   string // Retry-After
	body   []byte
}

// plain is the old way: API v1, only with HTTPS around it.
func (c *Cloud) plain(ctx context.Context, apiKey, method, path string, body []byte) (a answer, err error) {
	head := http.Header{"X-Api-Key": {apiKey}}
	if body != nil {
		head.Set("Content-Type", "application/json")
	}
	status, got, b, err := c.send(ctx, method, "/api/v1"+path, head, body)
	return answer{status, got.Get("Retry-After"), b}, err
}

// sealed is API v2 with the second encryption, and signed if there is a signer. A refusal that isn't encrypted is
// an *APIError here already. Client.open says what it counts for.
func (c *Cloud) sealed(ctx context.Context, apiKey string, s Signer, method, path string, body []byte) (a answer, err error) {
	var refused *serverKey
	clock, corrected := time.Duration(c.clock.Load())*time.Second, false
	for {
		key, err := c.present(ctx, refused)
		if err != nil {
			return a, err
		}
		a, err = c.sealFor(ctx, key, clock, apiKey, s, method, "/api/v2"+path, body)
		no, ok := AsAPIError(err)
		switch {
		case ok && no.Code == "sealed_key_unknown" && refused == nil:
			refused = key // it has a new one: load and check that, and seal again, once
			continue
		case ok && no.Code == "sealed_clock" && !corrected:
			clock, corrected = time.Until(time.Unix(no.ServerTime, 0)).Round(time.Second), true
			if clock.Abs() <= farthest {
				continue
			}
		case err == nil && corrected:
			c.clock.Store(int64(clock / time.Second))
			log.Printf("warn: this server's clock differs by %v from ProIdentity's", clock)
		}
		return a, err
	}
}

func (c *Cloud) sealFor(ctx context.Context, key *serverKey, clock time.Duration, apiKey string, signer Signer, method, path string, body []byte) (a answer, err error) {
	id := make([]byte, 16)
	rand.Read(id)
	head := requestHead{ID: b64.EncodeToString(id), Time: time.Now().Add(clock).Unix(), Method: method, Path: path, Headers: map[string]string{"x-api-key": apiKey}}
	if body != nil {
		head.Headers["content-type"] = "application/json"
	}
	head.Proof = signer.prove(head, body)
	plain, err := pack(head, body)
	if err != nil {
		return a, err
	}
	enc, s, err := hpke.NewSender(key.public, hpke.HKDFSHA384(), hpke.AES256GCM(), info("request", key.id))
	if err != nil {
		return a, err
	}
	box, err := s.Seal(nil, plain)
	if err != nil {
		return a, err
	}
	b := append(append(append([]byte{version}, key.id[:]...), enc...), box...)
	status, got, b, err := c.send(ctx, http.MethodPost, "/api/v2/sealed", http.Header{"Content-Type": {sealed}}, b)
	if err != nil {
		return a, err
	}
	if status >= 400 {
		return a, refusal(answer{status, got.Get("Retry-After"), b})
	}
	if got.Get("Content-Type") != sealed || len(b) < 1+32 || b[0] != version {
		return a, ErrUnsealed
	}
	secret, err := s.Export("proidentity-sealed-v1 response", 32)
	if err != nil {
		return a, err
	}
	aead, nonce, err := answerKey(secret, enc, b[1:33])
	if err != nil {
		return a, err
	}
	if plain, err = aead.Open(nil, nonce, b[33:], nil); err != nil {
		return a, ErrUnsealed
	}
	var inner answerHead
	if a.body, err = unpack(plain, &inner); err != nil {
		return a, ErrUnsealed
	}
	a.status, a.wait = inner.Status, inner.Headers["retry-after"]
	return a, nil
}

// send is one HTTP request. An error means that nobody knows whether it has arrived.
func (c *Cloud) send(ctx context.Context, method, path string, head http.Header, body []byte) (int, http.Header, []byte, error) {
	q, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if head != nil {
		q.Header = head
	}
	r, err := c.web.Do(q)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, maxAnswer))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	return r.StatusCode, r.Header, b, nil
}
