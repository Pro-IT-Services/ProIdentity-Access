// Package standin plays ProIdentity's API v2 with phones made of software, only for tests and test
// machines (serve). It is written from docs/proidentity-api.md, apart from the client.
package standin

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/internal/remote/phones"
	"proidentity/remote/approval"
	"proidentity/remote/text"
)

const (
	Organisation = "11111111-1111-4111-8111-111111111111"
	ClientID     = "22222222-2222-4222-8222-222222222222"
)

var b64 = base64.RawURLEncoding

// Service is ProIdentity as it should be. A test may change what it does.
type Service struct {
	URL    string
	Roots  []phones.Root
	Key    string   // the API key of our server
	Rights []string // of this key

	// Spoil changes an answer on its way back: status and body.
	Spoil func(w http.ResponseWriter, body []byte)
	// Refuse answers a call with an error of ProIdentity. Status 0: not this one.
	Refuse func(method, path string) (status int, code string, wait time.Duration)
	Asked  []map[string]any // what was asked for

	private hpke.PrivateKey
	statement,
	signed1, signed2 []byte
	mu       sync.Mutex
	people   map[string]string   // emails to user IDs
	phones   map[string][]*Phone // by user ID
	requests map[string]*request
	seen     map[string]bool
}

// Phone answers when the test calls Answer.
type Phone struct {
	Key     *ecdsa.PrivateKey
	User    string
	Revoked bool   // at ProIdentity
	Via     string // how it came into the account, if not as the first phone
}

// File is what a server with the tag lab reads to ask the stand-in instead of ProIdentity (serve).
type File struct {
	URL   string        `json:"url"`
	Roots []phones.Root `json:"roots"`
}

type request struct {
	user    string
	title   string
	fields  json.RawMessage
	value   string // the challenge
	until   time.Time
	status  string
	payload []byte
	signs   []map[string]string
}

func (r *request) now() string {
	if r.status == "pending" && time.Now().After(r.until) {
		return "expired"
	}
	return r.status
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// New is one inside a test.
func New(t testing.TB) *Service {
	s := Make()
	web := httptest.NewServer(s)
	s.URL = web.URL
	t.Cleanup(web.Close)
	return s
}

// Make is one that answers nowhere yet.
func Make() *Service {
	s := &Service{Key: "pi_live_stand-in", Rights: []string{"push_login", "signed_approvals", "approval_keys"}, people: map[string]string{}, phones: map[string][]*Phone{},
		requests: map[string]*request{}, seen: map[string]bool{}}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pq := must(mldsa.GenerateKey(mldsa.MLDSA87()))
	s.Roots = []phones.Root{{Ed25519: []byte(public), MLDSA87: pq.PublicKey().Bytes()}}
	s.private = must(hpke.MLKEM1024P384().GenerateKey())
	key := s.private.PublicKey().Bytes()
	id := sha256.Sum256(key)
	s.statement = fmt.Appendf(nil, `{"v":1,"use":"proidentity-sealed","key_id":%q,"public_key":%q,"not_before":%d,"not_after":%d}`,
		b64.EncodeToString(id[:8]), b64.EncodeToString(key), time.Now().Unix(), time.Now().Add(30*24*time.Hour).Unix())
	message := append([]byte("proidentity-sealed-key-v1\x00"), s.statement...)
	s.signed1, s.signed2 = ed25519.Sign(private, message), must(pq.Sign(rand.Reader, message, &mldsa.Options{}))
	return s
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v2/sealed-keys":
		s.keys(w, r)
	case "POST /api/v2/sealed":
		s.sealed(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Service) Client() *phones.Client { return phones.NewAt(s.URL, s.Roots, s.Key) }

// Person is a member of the organisation, whom our server knows by the email address.
func (s *Service) Person(user, email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.people[email] = user
}

// Phone gives somebody a phone, or one more.
func (s *Service) Phone(user string) *Phone {
	p := &Phone{Key: must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), User: user}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phones[user] = append(s.phones[user], p)
	return p
}

func (p *Phone) der() []byte { return must(x509.MarshalPKIXPublicKey(p.Key.Public())) }

func (p *Phone) id() string {
	sum := sha256.Sum256(p.der())
	return b64.EncodeToString(sum[:])
}

// Code is what the app shows under Settings, Approval keys.
func (p *Phone) Code() string { return text.ShortCode(sha256.Sum256(p.der())) }

// Listed is the phone as the access list names it.
func (p *Phone) Listed() text.AccessPhone {
	return text.AccessPhone{User: p.User, Organisation: Organisation, Key: text.P256Key(p.der())}
}

// Open is the request that waits on a phone, with what the person reads there.
func (s *Service) Open(user string) (id, title string, fields []approval.Field) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.requests {
		if r.user == user && r.now() == "pending" {
			_ = json.Unmarshal(r.fields, &fields)
			return i, r.title, fields
		}
	}
	return "", "", nil
}

// Answer is the person's "approved" or "denied". The phone signs what it has shown.
func (s *Service) Answer(id string, p *Phone, decision string) {
	s.AnswerWith(id, p, s.Text(id, p, decision), decision)
}

// Text is what the phone signs for that.
func (s *Service) Text(id string, p *Phone, decision string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests[id]
	return fmt.Sprintf(`{"v":1,"decision":%q,"request_id":%q,"organisation_id":%q,"client_id":%q,"user_id":%q,"key_id":%q,"challenge":%q,"title":%q,"fields":%s,"created_at":1797960000,"expires_at":1797960120,"user_verification":"biometric"}`,
		decision, id, Organisation, ClientID, p.User, p.id(), r.value, r.title, r.fields)
}

// AnswerWith has the phone sign any text, for tests of what doesn't count.
func (s *Service) AnswerWith(id string, p *Phone, signed, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests[id]
	digest := sha256.Sum256(append([]byte("proidentity-approval-v1\x00"), signed...))
	r.signs = []map[string]string{{"key_id": p.id(), "alg": "ES256", "signature": b64.EncodeToString(must(ecdsa.SignASN1(rand.Reader, p.Key, digest[:])))}}
	r.payload, r.status = []byte(signed), status
}

// Revoke is what somebody does at ProIdentity with a lost phone.
func (s *Service) Revoke(p *Phone) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.Revoked = true
}

// Expire is the end of a request that nobody has answered.
func (s *Service) Expire(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[id].status = "expired"
}

func (s *Service) keys(w http.ResponseWriter, _ *http.Request) {
	id := sha256.Sum256(append(bytes.Clone(s.Roots[0].Ed25519), s.Roots[0].MLDSA87...))
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"statement": b64.EncodeToString(s.statement), "root": b64.EncodeToString(id[:8]),
		"ed25519": b64.EncodeToString(s.signed1), "mldsa87": b64.EncodeToString(s.signed2)}}})
}

func (s *Service) sealed(w http.ResponseWriter, q *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(q.Body, 12<<20))
	const enc = 1665
	id := sha256.Sum256(s.private.PublicKey().Bytes())
	if len(b) < 9+enc || b[0] != 1 || !bytes.Equal(b[1:9], id[:8]) || q.Header.Get("X-Api-Key") != "" || q.Header.Get("Authorization") != "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"code":"sealed_invalid","message":""}`)
		return
	}
	r, err := hpke.NewRecipient(b[9:9+enc], s.private, hpke.HKDFSHA384(), hpke.AES256GCM(), append([]byte("proidentity-sealed-v1 request\x00\x01"), id[:8]...))
	var plain []byte
	if err == nil {
		plain, err = r.Open(nil, b[9+enc:])
	}
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	n := 4 + binary.BigEndian.Uint32(plain)
	var head struct {
		ID, Method, Path string
		Time             int64
		Headers          map[string]string
	}
	d := json.NewDecoder(bytes.NewReader(plain[4:n]))
	d.DisallowUnknownFields()
	headers := map[string]string{"content-type": "application/json"}
	status, answer := 400, []byte(`{"code":"sealed_invalid","message":""}`)
	if d.Decode(&head) == nil {
		var wait time.Duration
		if s.Refuse != nil {
			var code string
			if status, code, wait = s.Refuse(head.Method, head.Path); status != 0 {
				headers["retry-after"], answer = strconv.Itoa(int(wait.Seconds())), fmt.Appendf(nil, `{"code":%q,"message":""}`, code)
			}
		}
		if s.Refuse == nil || status == 0 {
			status, answer = s.api(head.Method, head.Path, head.ID, head.Time, head.Headers["x-api-key"], plain[n:])
		}
	}
	inner := must(json.Marshal(map[string]any{"status": status, "headers": headers}))
	plain = append(append(binary.BigEndian.AppendUint32(nil, uint32(len(inner))), inner...), answer...)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	prk := must(hkdf.Extract(sha512.New384, must(r.Export("proidentity-sealed-v1 response", 32)), append(bytes.Clone(b[9:9+enc]), nonce...)))
	a := must(cipher.NewGCM(must(aes.NewCipher(must(hkdf.Expand(sha512.New384, prk, "key", 32))))))
	out := append(append([]byte{1}, nonce...), a.Seal(nil, must(hkdf.Expand(sha512.New384, prk, "nonce", 12)), plain, nil)...)
	w.Header().Set("Content-Type", "application/proidentity-sealed")
	if s.Spoil != nil {
		s.Spoil(w, out)
		return
	}
	_, _ = w.Write(out)
}

func (s *Service) api(method, path, id string, at int64, key string, body []byte) (int, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	no := func(status int, code string) (int, []byte) {
		return status, fmt.Appendf(nil, `{"code":%q,"message":""}`, code)
	}
	switch {
	case key != s.Key:
		return no(401, "unauthorized")
	case s.seen[id] || time.Since(time.Unix(at, 0)).Abs() > 5*time.Minute:
		return no(400, "sealed_invalid")
	}
	s.seen[id] = true
	if user, ok := strings.CutPrefix(path, "/api/v2/sp/users/"); ok && method == "GET" {
		if !slices.Contains(s.Rights, "approval_keys") {
			return no(403, "capability_missing")
		}
		user = strings.TrimSuffix(user, "/approval-keys")
		if len(s.phones[user]) == 0 {
			return no(404, "not_found")
		}
		keys := []any{}
		for _, p := range s.phones[user] {
			status := "active"
			if p.Revoked {
				status = "revoked"
			}
			keys = append(keys, map[string]any{"key_id": p.id(), "alg": "ES256", "public_key": b64.EncodeToString(p.der()), "status": status, "hardware": true, "registered_via": cmp.Or(p.Via, "first_setup")})
		}
		return 200, must(json.Marshal(map[string]any{"user_id": user, "keys_version": 1, "keys": keys}))
	}
	if !slices.Contains(s.Rights, "signed_approvals") {
		return no(403, "capability_missing")
	}
	if i, ok := strings.CutPrefix(path, "/api/v2/sp/auth-requests/"); ok && method == "GET" {
		r := s.requests[i]
		if r == nil {
			return no(404, "not_found")
		}
		out := map[string]any{"request_id": i, "status": r.now()}
		if r.payload != nil {
			out["signed_approval"] = map[string]any{"version": 1, "payload": b64.EncodeToString(r.payload), "signatures": r.signs}
		}
		return 200, must(json.Marshal(out))
	}
	if path != "/api/v2/sp/auth-requests" || method != "POST" {
		return no(404, "not_found")
	}
	var q struct {
		User   string `json:"user_id"`
		Email  string `json:"user_email"`
		Title  string `json:"context_title"`
		Life   int    `json:"expires_in"`
		Signed struct {
			Version   int             `json:"version"`
			Challenge string          `json:"challenge"`
			Fields    json.RawMessage `json:"fields"`
			KeyIDs    []string        `json:"key_ids"`
		} `json:"signed_approval"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil || q.Life < 60 || q.Life > 300 || q.Signed.Version != 1 || (q.User == "") == (q.Email == "") || q.Signed.KeyIDs != nil && len(q.Signed.KeyIDs) == 0 {
		return no(400, "validation_failed")
	}
	if q.Email != "" {
		q.User = s.people[q.Email]
	}
	if len(s.phones[q.User]) == 0 {
		return no(404, "not_found")
	}
	if !slices.ContainsFunc(s.phones[q.User], func(p *Phone) bool {
		return !p.Revoked && (q.Signed.KeyIDs == nil || slices.Contains(q.Signed.KeyIDs, p.id()))
	}) {
		return no(409, "signed_approval_unsupported")
	}
	open := 0
	for _, r := range s.requests {
		if r.user == q.User && r.now() == "pending" {
			open++
		}
	}
	if open >= 5 {
		return no(429, "too_many_open_requests")
	}
	var all map[string]any
	_ = json.Unmarshal(body, &all)
	s.Asked = append(s.Asked, all)
	i := must(newID())
	s.requests[i] = &request{user: q.User, title: q.Title, fields: q.Signed.Fields, value: q.Signed.Challenge, until: time.Now().Add(time.Duration(q.Life) * time.Second), status: "pending"}
	return 202, fmt.Appendf(nil, `{"request_id":%q,"status":"pending","expires_at":1,"user_id":%q,"organisation_id":%q,"client_id":%q}`, i, q.User, Organisation, ClientID)
}

func newID() (string, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), err
}
