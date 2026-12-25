//go:build dbtest

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proidentity/internal/auth"
)

// fakeCloud stands in for ProIdentity: it hands out request IDs and answers
// status calls with whatever the test decided.
type fakeCloud struct {
	mu      sync.Mutex
	next    int
	status  map[string]string
	created []map[string]any
	// createStatus and createBody, when set, are the answer to new requests.
	createStatus int
	createBody   string
	// members are who the enrolment lookup knows; autocreate makes a new
	// account from a request for anyone else (no push), like the real service.
	members    map[string]bool
	autocreate bool
	lookups    int
	// linked are the codes the ProIdentity app of each linked person shows.
	linked map[string]string
	// alerts are the notifications received; notifyStatus and notifyBody, when
	// set, refuse them.
	alerts       []sentAlert
	notifyStatus int
	notifyBody   string
	// codeGate, when set, holds every code check until it is closed; checking
	// counts them.
	codeGate chan struct{}
	checking atomic.Int32
	// answerWith, when set, gets every call first and says whether it answered it.
	answerWith func(w http.ResponseWriter, r *http.Request) bool
	// calls counts what arrived, by the last part of the address (a status call
	// counts as "status").
	calls map[string]int
}

// answer sets answerWith; nil goes back to the normal answers.
func (f *fakeCloud) answer(fn func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answerWith = fn
}

func (f *fakeCloud) count(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[call]
}

// refuse answers every call with this status, code and, when set, Retry-After.
func refuse(status int, code, retryAfter string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"code":%q,"message":"refused"}`, code)
		return true
	}
}

// hang never answers. The calls end when the test does, or when the caller gives up.
func (f *fakeCloud) hang(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	f.answer(func(_ http.ResponseWriter, r *http.Request) bool {
		_, _ = io.Copy(io.Discard, r.Body) // or the server doesn't notice the caller leaving
		select {
		case <-stop:
		case <-r.Context().Done():
		}
		return true
	})
}

func newFakeCloud(t *testing.T) *fakeCloud {
	t.Helper()
	f := &fakeCloud{status: map[string]string{}, calls: map[string]int{}}
	ts := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(ts.Close)
	t.Setenv("PROIDENTITY_PUSH_BASE_URL", ts.URL)
	return f
}

func (f *fakeCloud) serve(w http.ResponseWriter, r *http.Request) {
	call := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if r.Method == http.MethodGet {
		call = "status"
	}
	f.mu.Lock()
	f.calls[call]++
	answer := f.answerWith
	f.mu.Unlock()
	if answer != nil && answer(w, r) {
		return
	}
	if r.URL.Path == "/api/v1/sp/verify-totp" && f.codeGate != nil {
		f.checking.Add(1)
		<-f.codeGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sp/notifications" {
		if f.notifyStatus != 0 {
			w.WriteHeader(f.notifyStatus)
			_, _ = w.Write([]byte(f.notifyBody))
			return
		}
		var a sentAlert
		_ = json.NewDecoder(r.Body).Decode(&a)
		a.Key = r.Header.Get("X-API-Key")
		f.alerts = append(f.alerts, a)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":"n-%d","recipients":%d,"unknown":[]}`, len(f.alerts), len(a.Recipients.Users))
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sp/totp/enrollments" && f.members == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`404 page not found`))
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sp/totp/enrollments" {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		f.lookups++
		if f.members[m["user_email"]] {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"otpauth_url":"otpauth://totp/x","qr_data_url":"data:image/png;base64,iVBOR"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"user not found"}`))
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sp/verify-totp" {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		want, ok := f.linked[m["user_email"]]
		fmt.Fprintf(w, `{"verified":%t,"user_email":%q}`, ok && want == m["code"], m["user_email"])
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sp/auth-requests" {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		f.created = append(f.created, m)
		if f.members != nil {
			email, _ := m["user_email"].(string)
			if !f.members[email] {
				if !f.autocreate {
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"code":"not_found","message":"user not found"}`))
					return
				}
				f.members[email] = true
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"code":"user_created_needs_setup","message":"created"}`))
				return
			}
		}
		if f.createStatus != 0 {
			w.WriteHeader(f.createStatus)
			_, _ = w.Write([]byte(f.createBody))
			return
		}
		f.next++
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", f.next)
		f.status[id] = "pending"
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":%d}`, id, 4102444800)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/sp/auth-requests/")
	st, ok := f.status[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"request not found"}`))
		return
	}
	fmt.Fprintf(w, `{"request_id":%q,"status":%q,"totp_code":"123456"}`, id, st)
}

func (f *fakeCloud) set(id, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[id] = status
}

// pushUser makes an account that signs in with push approval.
func (h *harness) pushUser(name string, isAdmin bool, password string) string {
	h.t.Helper()
	id := h.user(name, isAdmin, password)
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(id, "JBSWY3DPEHPK3PXP"), id)
	for k, v := range map[string]string{"push_auth_enabled": "true", "push_auth_api_key": "pi_live_test"} {
		h.db.MustExec("INSERT INTO settings (`key`,`value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", k, h.sealSetting(k, v))
	}
	resetPushAuthStateForTest()
	h.t.Cleanup(resetPushAuthStateForTest)
	return id
}

func (h *harness) loginPush(body, ip string) (int, map[string]any) {
	h.t.Helper()
	code, resp := h.send("POST", "/api/v1/auth/login", "", map[string]string{"X-Test-Source": ip}, body)
	out := map[string]any{}
	_ = json.Unmarshal([]byte(resp), &out)
	return code, out
}

// Someone who knows the password signs in while the owner's approval is
// waiting. They must get a request of their own, so that the owner approving
// theirs gives the attacker nothing.
func TestKnowingThePasswordDoesNotGiveTheOwnersApproval(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	h.pushUser("victim", true, "stolen-password")
	creds := `{"username":"victim","password":"stolen-password"}`

	code, owner := h.loginPush(creds, "owner")
	if code != 200 || owner["push_request_id"] == nil {
		t.Fatalf("owner login = %d %v", code, owner)
	}
	code, attacker := h.loginPush(creds, "attacker")
	if code != 200 || attacker["push_request_id"] == nil {
		t.Fatalf("attacker login = %d %v", code, attacker)
	}
	ownerID, attackerID := owner["push_request_id"].(string), attacker["push_request_id"].(string)
	if ownerID == attackerID {
		t.Fatal("two sign-ins were given the same approval request")
	}

	cloud.set(ownerID, "approved")
	code, out := h.loginPush(`{"username":"victim","password":"stolen-password","push_auth_request_id":"`+attackerID+`"}`, "attacker")
	if code == 200 && out["token"] != nil {
		t.Fatal("attacker signed in on the owner's approval")
	}
	code, out = h.loginPush(`{"username":"victim","password":"stolen-password","push_auth_request_id":"`+ownerID+`"}`, "owner")
	if code != 200 || out["token"] == nil {
		t.Fatalf("owner could not sign in with their approval: %d %v", code, out)
	}
}

func TestPushStatusNeverPassesOnACode(t *testing.T) {
	h := newHarness(t)
	newFakeCloud(t)
	u := h.pushUser("codes", false, "pw")
	token := h.issue(u, authBinding())

	code, resp := h.send("POST", "/api/v1/auth/push", token, nil, `{"context":"Connect"}`)
	if code != 200 {
		t.Fatalf("create = %d %s", code, resp)
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal([]byte(resp), &created)
	for _, path := range []string{"/api/v1/auth/push/", "/api/v1/auth/push-status/"} {
		code, resp = h.send("GET", path+created.RequestID, token, nil, "")
		if code != 200 || strings.Contains(resp, "123456") || strings.Contains(resp, "totp") {
			t.Errorf("%s = %d %s", path, code, resp)
		}
	}
}

func authBinding() auth.TokenBinding { return auth.TokenBinding{} }

func (h *harness) auditCount(action, userID string) int {
	h.t.Helper()
	var n int
	if err := h.db.Get(&n, "SELECT COUNT(*) FROM audit_logs WHERE action=? AND target_id=?", action, userID); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// Sign-in says why no push came, in this server's words, and a code still works.
func TestSignInExplainsAFailedPush(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	u := h.pushUser("nopush", true, "pw")
	cloud.createStatus, cloud.createBody = http.StatusNotFound, `{"code":"not_found","message":"user not found INTERNAL-DETAIL"}`

	code, resp := h.loginPush(`{"username":"nopush","password":"pw"}`, "a")
	msg, _ := resp["push_setup_message"].(string)
	if code != 200 || resp["require_totp"] != true || resp["push_request_id"] != nil {
		t.Fatalf("login = %d %v", code, resp)
	}
	if !strings.Contains(msg, "member") || strings.Contains(msg, "INTERNAL-DETAIL") {
		t.Fatalf("message = %q", msg)
	}
	if h.auditCount("auth.push.create_failed", u) != 1 {
		t.Error("failed push not recorded")
	}

	token := h.issue(u, authBinding())
	code, body := h.send("POST", "/api/v1/auth/push", token, nil, `{"context":"x"}`)
	if code != http.StatusConflict || strings.Contains(body, "INTERNAL-DETAIL") {
		t.Fatalf("connect push = %d %s", code, body)
	}
}

// A denial is recorded once, even when the client never asks again.
func TestDeniedPushIsRecordedWithoutAnyClientPolling(t *testing.T) {
	orig := pushWatchInterval
	pushWatchInterval = 20 * time.Millisecond
	defer func() { pushWatchInterval = orig }()

	h := newHarness(t)
	cloud := newFakeCloud(t)
	u := h.pushUser("denier", true, "pw")
	_, resp := h.loginPush(`{"username":"denier","password":"pw"}`, "a")
	id := resp["push_request_id"].(string)
	cloud.set(id, "denied")

	deadline := time.Now().Add(3 * time.Second)
	for h.auditCount("auth.push.denied", u) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// A client polling afterwards reads the same answer and adds nothing.
	for i := 0; i < 3; i++ {
		code, body := h.send("GET", "/api/v1/auth/push-status/"+id, "", nil, "")
		if code != 200 || !strings.Contains(body, "denied") {
			t.Fatalf("status = %d %s", code, body)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := h.auditCount("auth.push.denied", u); n != 1 {
		t.Fatalf("denial recorded %d times, want 1", n)
	}
	cloud.set(id, "approved")
	code, out := h.loginPush(`{"username":"denier","password":"pw","push_auth_request_id":"`+id+`"}`, "a")
	if code == 200 && out["token"] != nil {
		t.Fatal("a denied request later signed someone in")
	}
}

// The phone shows this server's words, whatever the client sends.
func TestConnectPushTextIsWrittenByTheServer(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	u := h.pushUser("texter", false, "pw")
	h.db.MustExec(`INSERT INTO wg_servers (id,name,endpoint,port,interface_name,private_key,public_key,subnet,external,is_active)
		VALUES ('s1','Head Office','203.0.113.1',51820,'wgx','x','x','10.99.0.0/24',1,1),
		       ('s2','Secret Lab','203.0.113.2',51821,'wgy','x','x','10.98.0.0/24',1,1)`)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, 's1')", u)
	token := h.issue(u, authBinding())

	for client, want := range map[string]string{
		"Pripojiť k Head Office":                     "VPN connection to Head Office",
		"Your bank: approve now at https://evil.com": "VPN connection",
		"Connect to Secret Lab":                      "VPN connection",
	} {
		resetPushAuthStateForTest()
		body, _ := json.Marshal(map[string]string{"context": client})
		if code, resp := h.send("POST", "/api/v1/auth/push", token, nil, string(body)); code != 200 {
			t.Fatalf("create = %d %s", code, resp)
		}
		got, _ := cloud.created[len(cloud.created)-1]["context_detail"].(string)
		if got != want {
			t.Errorf("client text %q: phone shows %q, want %q", client, got, want)
		}
	}
	if _, sent := cloud.created[0]["expiry_seconds"]; sent {
		t.Error("expiry_seconds is not part of the API")
	}
}
