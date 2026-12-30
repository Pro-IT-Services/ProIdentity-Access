// Package standin plays ProIdentity with phones made of software, only for tests and test machines (serve): API v2 with
// and without the second encryption, and API v1. It is written from docs/proidentity-api.md, apart from the client.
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

	"proidentity/internal/pushauth"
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
	Roots  []pushauth.Root
	Key    string   // the API key of our server
	Rights []string // of this key

	// Protection of the key, as somebody chooses it in ProIdentity's panel (section 4.6). Without any of these it is "Extra".
	Standard    string            // not "Extra". The documentation doesn't say how encrypted requests are refused then: one of the words below
	OnlyExtra   bool              // "Extra, and nothing else"
	OnlyV2      bool              // "Accept only API v2"
	Signers     map[string]string // the customer's own keys for signed requests: ID and public key
	Strict      bool              // a proof is refused if there are no such keys. The documentation doesn't say that either
	Wrong       string            // the code for a wrong proof, nor this one. Empty: the same as for none
	WrongStatus int               // of that. 0: 401
	Address     string            // "Allowed addresses" has others than this one, which our server comes from

	Clock time.Duration // how much ProIdentity's clock is ahead
	// Before gets every HTTP request first, and says whether it has answered it.
	Before func(w http.ResponseWriter, r *http.Request) bool
	// Spoil changes an answer on its way back: status and body.
	Spoil func(w http.ResponseWriter, body []byte)
	// Refuse answers a call with an error of ProIdentity. Status 0: not this one.
	Refuse                func(method, path string) (status int, code string, wait time.Duration)
	Asked                 []map[string]any  // what was asked for
	Notes                 []map[string]any  // the notifications
	Codes                 map[string]string // by email address: what the linked authenticator shows
	Plain, Sealed, Signed []string          // the requests that came: without the second encryption, with it, and those of them with a right proof

	root1   ed25519.PrivateKey
	root2   *mldsa.PrivateKey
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
	URL   string          `json:"url"`
	Roots []pushauth.Root `json:"roots"`
}

// How a key without "Extra" refuses encrypted requests.
const (
	Inside  = "inside"  // in an encrypted answer
	Outside = "outside" // in one that everybody can read
	NoWay   = "no way"  // there is no such address
	Takes   = "takes"   // it takes them all the same
)

type request struct {
	user    string
	signed  bool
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
	s := &Service{Key: "pi_live_stand-in", Rights: []string{"push_login", "signed_approvals", "approval_keys"}, Codes: map[string]string{}, people: map[string]string{}, phones: map[string][]*Phone{},
		requests: map[string]*request{}, seen: map[string]bool{}}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pq := must(mldsa.GenerateKey(mldsa.MLDSA87()))
	s.Roots = []pushauth.Root{{Ed25519: []byte(public), MLDSA87: pq.PublicKey().Bytes()}}
	s.root1, s.root2 = private, pq
	s.NewKey(0)
	return s
}

// NewKey is what ProIdentity does every day. Later: how long after now it begins to count.
func (s *Service) NewKey(later time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.private = must(hpke.MLKEM1024P384().GenerateKey())
	key := s.private.PublicKey().Bytes()
	id := sha256.Sum256(key)
	s.statement = fmt.Appendf(nil, `{"v":1,"use":"proidentity-sealed","key_id":%q,"public_key":%q,"not_before":%d,"not_after":%d}`,
		b64.EncodeToString(id[:8]), b64.EncodeToString(key), time.Now().Add(later).Unix(), time.Now().Add(later+48*time.Hour).Unix())
	message := append([]byte("proidentity-sealed-key-v1\x00"), s.statement...)
	s.signed1, s.signed2 = ed25519.Sign(s.root1, message), must(s.root2.Sign(rand.Reader, message, &mldsa.Options{}))
}

// Change is for tests in which something else asks at the same time.
func (s *Service) Change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	before, standard := s.Before, s.Standard
	s.mu.Unlock()
	if before != nil && before(w, r) {
		return
	}
	v1, old := strings.CutPrefix(r.URL.Path, "/api/v1")
	v2, new := strings.CutPrefix(r.URL.Path, "/api/v2")
	switch {
	case r.Method+v2 == "GET/sealed-keys":
		s.keys(w, r)
	case r.Method+v2 == "POST/sealed" && standard != NoWay:
		s.sealed(w, r)
	case old && strings.HasPrefix(v1, "/sp/"):
		s.plain(w, r, true, v1)
	case new && strings.HasPrefix(v2, "/sp/"):
		s.plain(w, r, false, v2)
	default:
		http.NotFound(w, r)
	}
}

func refusal(status int, code string) (int, []byte) {
	return status, fmt.Appendf(nil, `{"code":%q,"message":""}`, code)
}

// plain is a request without the second encryption.
func (s *Service) plain(w http.ResponseWriter, r *http.Request, v1 bool, path string) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 12<<20))
	s.mu.Lock()
	s.Plain = append(s.Plain, r.Method+" "+r.URL.Path)
	strict, signed, only := s.OnlyExtra, len(s.Signers) > 0, s.OnlyV2
	known := r.Header.Get("X-API-Key") == s.Key
	s.mu.Unlock()
	var status int
	var answer []byte
	var wait time.Duration
	switch {
	case !known:
		status, answer = refusal(401, "unauthorized")
	case v1 && (only || strict || signed):
		status, answer = refusal(403, "api_v2_required")
	case strict:
		status, answer = refusal(403, "sealed_required")
	case signed:
		status, answer = refusal(401, "client_proof_required")
	default:
		status, answer, wait = s.api(r.Method, path, r.Header.Get("X-API-Key"), body)
	}
	w.Header().Set("Content-Type", "application/json")
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())))
	}
	w.WriteHeader(status)
	_, _ = w.Write(answer)
}

// Cloud is this service for the client, as one that nobody has asked anything yet.
func (s *Service) Cloud() *pushauth.Cloud { return pushauth.NewCloud(s.URL, s.Roots) }

func (s *Service) Client() *phones.Client {
	return phones.New(s.Cloud().Client(pushauth.Account{APIKey: s.Key}))
}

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

// Answer is the person's "approved" or "denied". The phone signs what it has shown, if it is to. Without that p may be nil.
func (s *Service) Answer(id string, p *Phone, decision string) {
	s.mu.Lock()
	r := s.requests[id]
	if !r.signed {
		r.status = decision
	}
	s.mu.Unlock()
	if !r.signed {
		return
	}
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
	s.mu.Lock()
	defer s.mu.Unlock()
	id := sha256.Sum256(append(bytes.Clone(s.Roots[0].Ed25519), s.Roots[0].MLDSA87...))
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"statement": b64.EncodeToString(s.statement), "root": b64.EncodeToString(id[:8]),
		"ed25519": b64.EncodeToString(s.signed1), "mldsa87": b64.EncodeToString(s.signed2)}}})
}

// proven checks the proof of the sender (section 7.5).
func (s *Service) proven(id string, at int64, method, path, key string, body []byte, proof map[string]string) bool {
	public, err := b64.DecodeString(s.Signers[proof["key"]])
	sig, e := b64.DecodeString(proof["sig"])
	if err != nil || e != nil || len(public) != ed25519.PublicKeySize {
		return false
	}
	k, b := sha256.Sum256([]byte(key)), sha256.Sum256(body)
	return ed25519.Verify(public, fmt.Appendf(nil, "proidentity-proof-v1\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s", id, at, method, path, b64.EncodeToString(k[:]), b64.EncodeToString(b[:])), sig)
}

func (s *Service) sealed(w http.ResponseWriter, q *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(q.Body, 12<<20))
	const enc = 1665
	s.mu.Lock()
	private, spoil := s.private, s.Spoil
	s.mu.Unlock()
	open := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"code":%q,"message":"","server_time":%d}`, code, time.Now().Add(s.Clock).Unix())
	}
	id := sha256.Sum256(private.PublicKey().Bytes())
	switch {
	case len(b) < 9+enc || b[0] != 1 || q.Header.Get("X-Api-Key") != "" || q.Header.Get("Authorization") != "":
		open(400, "sealed_invalid")
		return
	case !bytes.Equal(b[1:9], id[:8]):
		open(409, "sealed_key_unknown")
		return
	}
	r, err := hpke.NewRecipient(b[9:9+enc], private, hpke.HKDFSHA384(), hpke.AES256GCM(), append([]byte("proidentity-sealed-v1 request\x00\x01"), id[:8]...))
	var plain []byte
	if err == nil {
		plain, err = r.Open(nil, b[9+enc:])
	}
	if err != nil {
		open(400, "sealed_invalid")
		return
	}
	n := 4 + binary.BigEndian.Uint32(plain)
	var head struct {
		ID, Method, Path string
		Time             int64
		Headers          map[string]string
		Proof            map[string]string
	}
	d := json.NewDecoder(bytes.NewReader(plain[4:n]))
	d.DisallowUnknownFields()
	path, body, key := "", plain[n:], ""
	if d.Decode(&head) == nil {
		path, _ = strings.CutPrefix(head.Path, "/api/v2")
		key = head.Headers["x-api-key"]
	}
	s.mu.Lock()
	again, late := s.seen[head.ID], time.Since(time.Unix(head.Time, 0).Add(-s.Clock)).Abs() > 5*time.Minute
	proven, signed := s.proven(head.ID, head.Time, head.Method, head.Path, key, body, head.Proof), len(s.Signers) > 0
	standard, strict, wrong := s.Standard, s.Strict, "client_proof_required"
	if head.Proof != nil {
		wrong = cmp.Or(s.Wrong, wrong)
	}
	if !again && !late && strings.HasPrefix(path, "/sp/") {
		s.seen[head.ID], s.Sealed = true, append(s.Sealed, head.Method+" "+path)
		if proven {
			s.Signed = append(s.Signed, head.Method+" "+path)
		}
	}
	s.mu.Unlock()
	var status int
	var answer []byte
	var wait time.Duration
	switch {
	case again || !strings.HasPrefix(path, "/sp/"):
		open(400, "sealed_invalid")
		return
	case late:
		open(409, "sealed_clock")
		return
	case standard == Outside:
		open(403, "sealed_not_enabled")
		return
	case standard == Inside:
		status, answer = refusal(403, "sealed_not_enabled")
	case signed && !proven, !signed && strict && head.Proof != nil:
		if status = 401; head.Proof != nil && s.WrongStatus != 0 {
			status = s.WrongStatus
		}
		status, answer = refusal(status, wrong)
	default:
		status, answer, wait = s.api(head.Method, path, key, body)
	}
	headers := map[string]string{"content-type": "application/json"}
	if wait > 0 {
		headers["retry-after"] = strconv.Itoa(int(wait.Seconds()))
	}
	inner := must(json.Marshal(map[string]any{"status": status, "headers": headers}))
	plain = append(append(binary.BigEndian.AppendUint32(nil, uint32(len(inner))), inner...), answer...)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	prk := must(hkdf.Extract(sha512.New384, must(r.Export("proidentity-sealed-v1 response", 32)), append(bytes.Clone(b[9:9+enc]), nonce...)))
	a := must(cipher.NewGCM(must(aes.NewCipher(must(hkdf.Expand(sha512.New384, prk, "key", 32))))))
	out := append(append([]byte{1}, nonce...), a.Seal(nil, must(hkdf.Expand(sha512.New384, prk, "nonce", 12)), plain, nil)...)
	w.Header().Set("Content-Type", "application/proidentity-sealed")
	if spoil != nil {
		spoil(w, out)
		return
	}
	_, _ = w.Write(out)
}

// api is what ProIdentity does, whichever way the request has come. The path begins behind the version.
func (s *Service) api(method, path, key string, body []byte) (int, []byte, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Refuse != nil {
		if status, code, wait := s.Refuse(method, path); status != 0 {
			status, answer := refusal(status, code)
			return status, answer, wait
		}
	}
	status, answer := s.do(method, path, key, body)
	return status, answer, 0
}

func (s *Service) do(method, path, key string, body []byte) (int, []byte) {
	no := refusal
	lacks := func(right string) bool { return !slices.Contains(s.Rights, right) }
	switch {
	case key != s.Key:
		return no(401, "unauthorized")
	case s.Address != "":
		return 403, fmt.Appendf(nil, `{"code":"address_not_allowed","message":"requests from %s aren't allowed"}`, s.Address)
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	email, _ := m["user_email"].(string)
	switch {
	case strings.HasPrefix(path, "/sp/notifications"):
		if lacks("notifications") {
			return no(403, "capability_missing")
		}
		if method != "POST" {
			return no(404, "not_found")
		}
		s.Notes = append(s.Notes, m)
		return 201, fmt.Appendf(nil, `{"id":%q,"recipients":1,"unknown":[]}`, must(newID()))
	case strings.HasPrefix(path, "/sp/totp/") || path == "/sp/verify-totp":
		if lacks("push_login") {
			return no(403, "capability_missing")
		}
		if s.people[email] == "" {
			return no(404, "not_found")
		}
		if path == "/sp/verify-totp" {
			right := s.Codes[email] != "" && s.Codes[email] == m["code"]
			return 200, fmt.Appendf(nil, `{"verified":%t,"user_email":%q}`, right, email)
		}
		return 201, []byte(`{"otpauth_url":"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ","qr_png_base64":"iVBORw0KGgo=","qr_data_url":"data:image/png;base64,iVBORw0KGgo="}`)
	}
	if user, ok := strings.CutPrefix(path, "/sp/users/"); ok && method == "GET" {
		if lacks("approval_keys") {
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
	needs := "push_login"
	if m["signed_approval"] != nil {
		needs = "signed_approvals"
	}
	if i, ok := strings.CutPrefix(path, "/sp/auth-requests/"); ok && method == "GET" {
		r := s.requests[i]
		if r != nil && r.signed {
			needs = "signed_approvals"
		}
		if lacks(needs) {
			return no(403, "capability_missing")
		}
		if r == nil {
			return no(404, "not_found")
		}
		out := map[string]any{"request_id": i, "status": r.now()}
		if r.payload != nil {
			out["signed_approval"] = map[string]any{"version": 1, "payload": b64.EncodeToString(r.payload), "signatures": r.signs}
		}
		return 200, must(json.Marshal(out))
	}
	if path != "/sp/auth-requests" || method != "POST" {
		return no(404, "not_found")
	}
	if lacks(needs) {
		return no(403, "capability_missing")
	}
	if m["signed_approval"] == nil { // an ordinary one: known members only, and nobody signs anything
		for k := range m {
			if !slices.Contains([]string{"user_email", "user_id", "context_title", "context_detail", "client_ip", "display_name", "expires_in"}, k) {
				return no(400, "bad_request")
			}
		}
		user := s.people[email]
		if user == "" {
			return no(404, "not_found")
		}
		s.Asked = append(s.Asked, m)
		i, title := must(newID()), fmt.Sprint(m["context_title"])
		s.requests[i] = &request{user: user, title: title, fields: must(json.Marshal([]map[string]any{{"label": "Detail", "value": m["context_detail"]}})), until: time.Now().Add(2 * time.Minute), status: "pending"}
		return 202, fmt.Appendf(nil, `{"request_id":%q,"status":"pending","expires_at":%d,"user_id":%q,"organisation_id":%q,"client_id":%q}`, i, time.Now().Add(2*time.Minute).Unix(), user, Organisation, ClientID)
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
	s.Asked = append(s.Asked, m)
	i := must(newID())
	s.requests[i] = &request{user: q.User, signed: true, title: q.Title, fields: q.Signed.Fields, value: q.Signed.Challenge, until: time.Now().Add(time.Duration(q.Life) * time.Second), status: "pending"}
	return 202, fmt.Appendf(nil, `{"request_id":%q,"status":"pending","expires_at":1,"user_id":%q,"organisation_id":%q,"client_id":%q}`, i, q.User, Organisation, ClientID)
}

func newID() (string, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), err
}
