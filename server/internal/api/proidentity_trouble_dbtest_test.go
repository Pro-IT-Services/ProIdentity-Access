//go:build dbtest

package api

// What happens when ProIdentity refuses, is slow or doesn't answer, and when a
// person denies requests.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/internal/auth"
)

const linkedCode = "246810"

// linkedUser is someone whose authenticator is in the ProIdentity app.
func (h *harness) linkedUser(cloud *fakeCloud, name string, isAdmin bool, password string) string {
	h.t.Helper()
	id := h.pushUser(name, isAdmin, password)
	h.db.MustExec("UPDATE users SET totp_method='proidentity', totp_secret=NULL WHERE id=?", id)
	cloud.mu.Lock()
	defer cloud.mu.Unlock()
	if cloud.linked == nil {
		cloud.linked = map[string]string{}
	}
	cloud.linked[name+"@example.test"] = linkedCode
	return id
}

// reply sends a request and returns the whole answer. ip is where it comes from.
func (h *harness) reply(method, path, userID, ip string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.RemoteAddr = ip + ":5000"
	if userID != "" {
		r.Header.Set("Authorization", "Bearer "+h.issue(userID, auth.TokenBinding{Version: h.tokenVersion(userID)}))
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w
}

// logged returns what is written to the log until the test ends.
func logged(t *testing.T) func() string {
	t.Helper()
	var mu sync.Mutex
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	t.Cleanup(func() { log.SetOutput(old) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// C1. Everywhere a code from the ProIdentity app is asked for: when ProIdentity
// can't check it, the person hears that and not "wrong code", it is no failed
// attempt, and the right code works as soon as ProIdentity does.
func TestACodeThatCouldNotBeCheckedIsNotAWrongOne(t *testing.T) {
	type try func(h *harness, user, code, ip string) *httptest.ResponseRecorder
	places := map[string]struct {
		send try
		done int // the answer to the right code
	}{
		"sign-in": {func(h *harness, _, code, ip string) *httptest.ResponseRecorder {
			return h.reply("POST", "/api/v1/auth/login", "", ip, map[string]string{"username": "linked", "password": "pw", "totp_code": code})
		}, 200},
		// Past the code there is no such server.
		"connecting": {func(h *harness, user, code, ip string) *httptest.ResponseRecorder {
			return h.reply("POST", "/api/v1/sessions", user, ip, map[string]string{"server_id": "none", "client_public_key": b64(strings.Repeat("k", 32)), "totp_code": code})
		}, 500},
		"confirming a change": {func(h *harness, user, code, ip string) *httptest.ResponseRecorder {
			return h.reply("PUT", "/api/v1/admin/settings", user, ip, guarded("100", map[string]string{"admin_totp_code": code}))
		}, 200},
		"adding a passkey": {func(h *harness, user, code, ip string) *httptest.ResponseRecorder {
			return h.reply("POST", "/api/v1/auth/passkey/register/begin", user, ip, map[string]string{"password": "pw", "totp_code": code})
		}, 200},
		"turning 2FA off": {func(h *harness, user, code, ip string) *httptest.ResponseRecorder {
			return h.reply("POST", "/api/v1/auth/totp/disable", user, ip, map[string]string{"code": code})
		}, 200},
	}
	troubles := []struct {
		name   string
		answer func(http.ResponseWriter, *http.Request) bool
		status int
		says   string
	}{
		{"too many requests", refuse(429, "rate_limited", "30"), 429, "Wait a minute"},
		{"key refused", refuse(403, "api_v2_required", ""), 503, "administrator"},
		{"service failure", refuse(500, "internal_error", ""), 503, "Try again"},
		{"no answer", func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) }, 503, "can't be reached"},
	}
	for place, p := range places {
		t.Run(place, func(t *testing.T) {
			a := newAlertSetup(t)
			h := a.h
			wa, err := auth.NewWebAuthn("vpn.example.test", "Test", "https://vpn.example.test")
			if err != nil {
				t.Fatal(err)
			}
			h.srv.wa = wa
			user := h.linkedUser(a.cloud, "linked", true, "pw")
			a.monitor(user, false, false, true)
			log := logged(t)
			ip := 0
			source := func() string { ip++; return fmt.Sprintf("192.0.2.%d", ip) }

			tries := 0
			for _, trouble := range troubles {
				a.cloud.answer(trouble.answer)
				for i := 0; i < 3; i++ { // three times the limit of wrong ones, in all
					tries++
					w := p.send(h, user, "135791", source())
					var body map[string]string
					_ = json.Unmarshal(w.Body.Bytes(), &body)
					if w.Code != trouble.status || !strings.Contains(body["error"], trouble.says) || !strings.Contains(body["error"], "couldn't be checked") {
						t.Fatalf("%s: %d %s", trouble.name, w.Code, w.Body)
					}
					// The desktop app shows "invalid code" for a text with one of these.
					if strings.Contains(body["error"], "2FA") || strings.Contains(body["error"], "totp") {
						t.Errorf("%s: the desktop app takes this for a wrong code: %q", trouble.name, body["error"])
					}
					if got := w.Header().Get("Retry-After"); (trouble.status == 429) != (got == "30") {
						t.Errorf("%s: Retry-After %q", trouble.name, got)
					}
				}
			}
			a.cloud.answer(nil)
			if n := strings.Count(log(), "proidentity code check for user "+user); n != tries {
				t.Errorf("%d of %d checks that failed are in the log", n, tries)
			}
			if strings.Contains(log(), "135791") {
				t.Error("the code is in the log")
			}
			if got := a.received(); len(got) != 0 {
				t.Errorf("alerts were sent: %s", titles(got))
			}
			if got := a.delivered(); strings.Contains(titles(got), "failed") {
				t.Errorf("alerts about failed attempts: %s", titles(got))
			}

			// A wrong code is still a wrong code.
			if w := p.send(h, user, "135791", source()); w.Code != 401 {
				t.Errorf("wrong code = %d %s", w.Code, w.Body)
			}
			if w := p.send(h, user, linkedCode, source()); w.Code != p.done {
				t.Errorf("right code = %d %s, want %d", w.Code, w.Body, p.done)
			}
		})
	}
}

// C1. The same for an approval on the phone that couldn't be read.
func TestAnApprovalThatCouldNotBeReadStaysUsable(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	user := h.pushUser("approver", true, "pw")
	days := 100 // saving the same value again would need no approval
	for _, tc := range []struct {
		name string
		ask  func() string
		use  func(id string) (int, string)
		done int
	}{
		{"sign-in", func() string {
			_, out := h.loginPush(`{"username":"approver","password":"pw"}`, "a")
			id, _ := out["push_request_id"].(string)
			return id
		}, func(id string) (int, string) {
			return h.call("POST", "/api/v1/auth/login", "", map[string]string{"username": "approver", "password": "pw", "push_auth_request_id": id})
		}, 200},
		{"connecting", func() string {
			var out struct {
				ID string `json:"request_id"`
			}
			_ = json.Unmarshal([]byte(h.expect(200, "POST", "/api/v1/auth/push", user, map[string]string{"context": "x"})), &out)
			return out.ID
		}, func(id string) (int, string) {
			return h.call("POST", "/api/v1/sessions", user, map[string]string{"server_id": "none", "client_public_key": b64(strings.Repeat("k", 32)), "push_auth_request_id": id})
		}, 500},
		{"confirming a change", func() string { return h.confirmPush(user, "security_settings") }, func(id string) (int, string) {
			days++
			return h.call("PUT", "/api/v1/admin/settings", user, guarded(strconv.Itoa(days), map[string]string{"admin_push_id": id}))
		}, 200},
	} {
		id := tc.ask()
		if id == "" {
			t.Fatalf("%s: no request", tc.name)
		}
		cloud.set(id, "approved")
		for status, want := range map[int]int{500: 503, 429: 429} {
			cloud.answer(refuse(status, "", "5"))
			for i := 0; i < loginLockThreshold; i++ {
				if code, body := tc.use(id); code != want || !strings.Contains(body, "couldn't be read") {
					t.Fatalf("%s while ProIdentity answers %d = %d %s", tc.name, status, code, body)
				}
			}
		}
		cloud.answer(nil)
		if code, body := tc.use(id); code != tc.done {
			t.Errorf("%s once it can be read = %d %s, want %d", tc.name, code, body, tc.done)
		}
		if code, _ := tc.use(id); code != 401 {
			t.Errorf("%s with the same approval again = %d, want 401", tc.name, code)
		}
	}
}

// C1. Attempts are given back when ProIdentity can't check them, but not without
// end, and never one that was checked.
func TestGivenBackAttemptsAreNoWayToGuess(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	h.linkedUser(cloud, "linked", false, "pw")
	n := 0
	guess := func() int {
		n++
		w := h.reply("POST", "/api/v1/auth/login", "", fmt.Sprintf("198.51.100.%d", n), map[string]string{"username": "linked", "password": "pw", "totp_code": "135791"})
		return w.Code
	}

	// ProIdentity checks every third guess; someone keeps it busy for the others.
	var mu sync.Mutex
	asked, checked := 0, 0
	cloud.answer(func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		asked++
		check := asked%3 == 0
		if check {
			checked++
		}
		mu.Unlock()
		if check {
			_, _ = w.Write([]byte(`{"verified":false}`))
			return true
		}
		return refuse(429, "rate_limited", "1")(w, r)
	})
	last := 0
	for i := 0; i < 60; i++ {
		last = guess()
	}
	if last != 429 || checked != loginLockThreshold {
		t.Fatalf("%d of 60 guesses were checked, want %d; the last answer was %d", checked, loginLockThreshold, last)
	}

	// Nor when none is ever checked.
	h.linkedUser(cloud, "other", false, "pw")
	cloud.answer(refuse(429, "rate_limited", "1"))
	before := cloud.count("verify-totp")
	for i := 0; i < 60; i++ {
		h.reply("POST", "/api/v1/auth/login", "", fmt.Sprintf("203.0.113.%d", i), map[string]string{"username": "other", "password": "pw", "totp_code": "135791"})
	}
	if got := cloud.count("verify-totp") - before; got > maxUncheckedAttempts+loginLockThreshold {
		t.Fatalf("%d of 60 guesses went to ProIdentity", got)
	}
}

// C1. What can't be a code is wrong without using up one of the 10 checks a
// minute that everyone here shares.
func TestOnlyCodesAreSentToProIdentity(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	h.linkedUser(cloud, "linked", false, "pw")
	for _, code := range []string{"12345", "1234567", "12345a", "abcdef"} {
		h.expect(401, "POST", "/api/v1/auth/login", "", map[string]string{"username": "linked", "password": "pw", "totp_code": code})
	}
	if n := cloud.count("verify-totp"); n != 0 {
		t.Fatalf("%d of them were sent", n)
	}
}

// C1. Someone whose authenticator is in the ProIdentity app isn't sent to it when
// ProIdentity is the problem.
func TestTheHintFitsWhereTheAuthenticatorIs(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	h.pushUser("local", false, "pw")
	h.linkedUser(cloud, "linked", false, "pw")
	message := func(name string) string {
		resetPushAuthStateForTest()
		_, out := h.loginPush(`{"username":"`+name+`","password":"pw"}`, name)
		if out["require_totp"] != true || out["push_setup_required"] != true || out["push_request_id"] != nil {
			t.Fatalf("%s: %v", name, out)
		}
		m, _ := out["push_setup_message"].(string)
		return m
	}
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"no answer":       func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) },
		"service failure": refuse(500, "internal_error", ""),
		"key refused":     refuse(403, "api_v2_required", ""),
		"too many":        refuse(429, "rate_limited", "5"),
	} {
		cloud.answer(answer)
		rateMu.Lock()
		rateBuckets = map[string]rateBucket{}
		rateMu.Unlock()
		if m := message("local"); !strings.Contains(m, "code from your authenticator") {
			t.Errorf("%s, own authenticator: %q", name, m)
		}
		if m := message("linked"); strings.Contains(m, "your authenticator") || m == "" {
			t.Errorf("%s, authenticator in the ProIdentity app: %q", name, m)
		}
	}
}

// appSignIn returns how a device signs in with its key. It is one that owner has
// signed in on before, or that nobody has.
func (h *harness) appSignIn(owner string) func(body string) map[string]any {
	h.t.Helper()
	id, seal, open := h.device(owner)
	return func(body string) map[string]any {
		_, resp := h.send("POST", "/api/v1/auth/login", "", map[string]string{"X-Device-ID": id}, seal(body))
		out := map[string]any{}
		_ = json.Unmarshal([]byte(open(resp)), &out)
		return out
	}
}

func (h *harness) webSignIn(name, password, ip string) (int, map[string]any) {
	h.t.Helper()
	w := h.reply("POST", "/api/v1/auth/login", "", ip, map[string]string{"username": name, "password": password})
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// C2. Whoever knows a password can't keep a phone ringing: after two denials
// nothing is sent, except for the person's own devices, and only for a while.
func TestDenialsStopFurtherRequestsForAWhile(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	user := h.pushUser("victim", true, "known-password")
	other := h.pushUser("neighbour", false, "pw")
	own := h.appSignIn(user)
	created := func() int { return cloud.count("auth-requests") }
	ip := 0
	ask := func() map[string]any {
		ip++
		code, out := h.webSignIn("victim", "known-password", fmt.Sprintf("203.0.113.%d", ip))
		if code != 200 {
			t.Fatalf("sign-in = %d %v", code, out)
		}
		return out
	}
	denyTwice := func() {
		for i := 0; i < 2; i++ {
			id, _ := ask()["push_request_id"].(string)
			if id == "" {
				t.Fatalf("request %d was not sent", i+1)
			}
			cloud.set(id, "denied")
			h.expect(200, "GET", "/api/v1/auth/push-status/"+id, "", nil)
			h.expect(200, "GET", "/api/v1/auth/push-status/"+id, "", nil) // counts once
		}
	}
	denyTwice()
	before := created()
	for i := 0; i < 5; i++ {
		out := ask()
		msg, _ := out["push_setup_message"].(string)
		if out["push_request_id"] != nil || out["require_totp"] != true || !strings.Contains(msg, "denied") || !strings.Contains(msg, "15 minutes") || !strings.Contains(msg, "code from your authenticator") {
			t.Fatalf("after two denials: %v", out)
		}
	}
	// The other ways to ask say the same.
	w := h.reply("POST", "/api/v1/auth/push", user, "203.0.113.200", map[string]string{"context": "x"})
	if secs, _ := strconv.Atoi(w.Header().Get("Retry-After")); w.Code != 429 || !strings.Contains(w.Body.String(), "denied") || secs < 800 || secs > 900 {
		t.Errorf("connecting = %d %s, Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	if w := h.reply("POST", "/api/v1/admin/confirm/push", user, "203.0.113.200", map[string]string{"action": "security_settings"}); w.Code != 429 {
		t.Errorf("confirming a change = %d %s", w.Code, w.Body)
	}
	if got := created(); got != before {
		t.Fatalf("%d more requests went to the phone", got-before)
	}

	// The person isn't shut out: a code, their own device, and other people.
	if out := own(`{"username":"victim","password":"known-password"}`); out["push_request_id"] == nil {
		t.Errorf("own device: %v", out)
	}
	if out := h.appSignIn("")(`{"username":"victim","password":"known-password"}`); out["push_request_id"] != nil {
		t.Error("a device that anyone could have registered counts as the person's own")
	}
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "victim", "password": "known-password", "totp_code": mustCode(t, confirmSecret)})
	h.expect(200, "POST", "/api/v1/auth/push", other, map[string]string{"context": "x"})

	// None of this made the pause longer. When it is over, requests are sent again.
	pushPendingMu.Lock()
	left := time.Until(pushDenied[user].pausedUntil)
	pushDenied[user].pausedUntil = time.Now().Add(-time.Second)
	pushPendingMu.Unlock()
	if left > pushDenialPause-time.Millisecond {
		t.Errorf("the pause has %v left, it was made longer", left)
	}
	denyTwice()
	if out := ask(); out["push_request_id"] != nil {
		t.Error("the next two denials had no effect")
	}
}

// C3. While ProIdentity doesn't answer, nobody waits for anyone else, and after a
// few tries nobody waits at all.
func TestAHangingProIdentityHoldsNobodyUp(t *testing.T) {
	old := answerLimit
	answerLimit = time.Second
	t.Cleanup(func() { answerLimit = old })
	h := newHarness(t)
	cloud := newFakeCloud(t)
	const people = 10
	for i := 0; i < people; i++ {
		h.pushUser(fmt.Sprintf("person%d", i), false, "pw")
	}
	cloud.hang(t)

	var wg sync.WaitGroup
	took := make([]time.Duration, people)
	for i := 0; i < people; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name, start := fmt.Sprintf("person%d", i), time.Now()
			ip := fmt.Sprintf("192.0.2.%d", i+20)
			code, out := h.webSignIn(name, "pw", ip)
			if code != 200 || out["require_totp"] != true || out["push_setup_message"] == nil {
				t.Errorf("%s: %d %v", name, code, out)
			}
			w := h.reply("POST", "/api/v1/auth/login", "", ip, map[string]string{"username": name, "password": "pw", "totp_code": mustCode(t, confirmSecret)})
			if w.Code != 200 {
				t.Errorf("%s with a code: %d %s", name, w.Code, w.Body)
			}
			took[i] = time.Since(start)
		}()
	}
	wg.Wait()
	for i, d := range took {
		if d > answerLimit+3*time.Second { // the rest is for checking 20 passwords
			t.Errorf("person%d waited %v", i, d)
		}
	}

	// Now it is known: the code is offered at once, and nothing is sent.
	before := cloud.count("auth-requests")
	start := time.Now()
	_, out := h.webSignIn("person0", "pw", "192.0.2.99")
	if msg, _ := out["push_setup_message"].(string); !strings.Contains(msg, "can't be reached") || !strings.Contains(msg, "code from your authenticator") {
		t.Errorf("message = %q", msg)
	}
	if d := time.Since(start); d >= answerLimit || cloud.count("auth-requests") != before {
		t.Errorf("another request was tried, for %v", d)
	}

	// After the pause a single one finds out, while the others still don't wait.
	pushPendingMu.Lock()
	pushOutageUntil = time.Now().Add(-time.Millisecond)
	pushPendingMu.Unlock()
	for i := 0; i < people; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.webSignIn(fmt.Sprintf("person%d", i), "pw", fmt.Sprintf("192.0.2.%d", i+120))
		}()
	}
	wg.Wait()
	if got := cloud.count("auth-requests") - before; got != 1 {
		t.Errorf("%d requests tried after the pause, want 1", got)
	}
	// Once it is back, everybody gets requests again.
	cloud.answer(nil)
	pushPendingMu.Lock()
	pushOutageUntil = time.Now().Add(-time.Millisecond)
	pushPendingMu.Unlock()
	for i := 0; i < 3; i++ {
		if _, out := h.webSignIn(fmt.Sprintf("person%d", i), "pw", "192.0.2.250"); out["push_request_id"] == nil {
			t.Errorf("person%d after the outage: %v", i, out)
		}
	}
}

// C3. The limits on open requests hold for requests asked for at the same moment,
// and one device asking twice gets one request.
func TestRequestsAskedForAtOnceKeepTheLimits(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	user := h.pushUser("victim", false, "pw")
	// ProIdentity takes its time, so all of them are under way together.
	slow := func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost {
			time.Sleep(500 * time.Millisecond)
		}
		return false
	}
	cloud.answer(slow)
	atOnce := func(n int, ask func(i int) map[string]any) (ids map[string]int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		ids = map[string]int{}
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id, _ := ask(i)["push_request_id"].(string)
				mu.Lock()
				ids[id]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		return ids
	}

	atOnce(10, func(int) map[string]any { _, out := h.webSignIn("victim", "pw", "192.0.2.1"); return out })
	if n := cloud.count("auth-requests"); n != maxOpenPushPerSource {
		t.Errorf("%d requests from one address at once, want %d", n, maxOpenPushPerSource)
	}
	atOnce(15, func(i int) map[string]any {
		_, out := h.webSignIn("victim", "pw", fmt.Sprintf("192.0.2.%d", i+20))
		return out
	})
	if n := cloud.count("auth-requests"); n != maxOpenPushUntrusted {
		t.Errorf("%d requests from strangers at once, want %d", n, maxOpenPushUntrusted)
	}

	own := h.appSignIn(user)
	before := cloud.count("auth-requests")
	ids := atOnce(4, func(int) map[string]any { return own(`{"username":"victim","password":"pw"}`) })
	if n := cloud.count("auth-requests") - before; n != 1 || len(ids) != 1 || ids[""] != 0 {
		t.Errorf("one device asking 4 times at once: %d requests, answers %v", n, ids)
	}
}

// C5. "Too many requests" says nothing about the person it hit: it isn't kept as
// their status, and they go again once ProIdentity allows it.
func TestTheBackgroundCheckWaitsOutTooManyRequests(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	member := h.user("already", false, "pw")
	newcomer := h.user("newcomer", false, "pw")
	cloud.members["already@example.test"], cloud.members["syncadmin@example.test"] = true, true
	var mu sync.Mutex
	refused := map[string]bool{}
	cloud.answer(func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodPost || refused[r.URL.Path] {
			return false
		}
		refused[r.URL.Path] = true // the first of each kind
		for id, name := range map[string]string{member: "already", newcomer: "newcomer"} {
			if got := h.syncStatus(id); got == pushSyncError {
				t.Errorf("%s: %q", name, got)
			}
		}
		return refuse(429, "rate_limited", "1")(w, r)
	})
	turnPushOn(h, admin)
	if got := h.syncStatus(member); got != pushSyncMember {
		t.Errorf("member: %q", got)
	}
	if got := h.syncStatus(newcomer); got != pushSyncCreated {
		t.Errorf("newcomer: %q", got)
	}
	if len(refused) != 2 {
		t.Fatalf("refused only %v", refused)
	}
}

// C5. Someone setting up their 2FA meanwhile is told to try again in a minute,
// not to ask their administrator.
func TestSettingUpDuringTooManyRequests(t *testing.T) {
	h, cloud, admin := pushSyncSetup(t)
	cloud.members["syncadmin@example.test"] = true
	turnPushOn(h, admin)
	user := h.user("waiting", false, "pw")
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", user)
	cloud.members["waiting@example.test"] = true
	enroll := func() *httptest.ResponseRecorder {
		return h.reply("POST", "/api/v1/auth/proidentity/enroll", user, "192.0.2.7", map[string]string{"password": "pw"})
	}
	cloud.answer(refuse(429, "rate_limited", "5"))
	w := enroll()
	if w.Code != 429 || w.Header().Get("Retry-After") != "5" || !strings.Contains(w.Body.String(), "Wait a minute and try again") || strings.Contains(w.Body.String(), "administrator") {
		t.Fatalf("enroll = %d %s, Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	if got := h.syncStatus(user); got != "" {
		t.Errorf("kept as %q", got)
	}
	cloud.answer(nil)
	// Everyone waits until ProIdentity takes calls again; a short wait is waited out.
	before := cloud.count("enrollments")
	if w := enroll(); w.Code != 429 || cloud.count("enrollments") != before {
		t.Errorf("right after = %d, %d more calls", w.Code, cloud.count("enrollments")-before)
	}
	time.Sleep(2500 * time.Millisecond)
	if w := enroll(); w.Code != 200 {
		t.Errorf("a few seconds later = %d %s", w.Code, w.Body)
	}

	// Not reachable at all: said so, with the status whose text the apps show.
	other := h.user("unlucky", false, "pw")
	cloud.answer(func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) })
	h.db.MustExec("UPDATE users SET setup_complete=1 WHERE id=?", other)
	w = h.reply("POST", "/api/v1/auth/proidentity/enroll", other, "192.0.2.8", map[string]string{"password": "pw"})
	if w.Code != 502 || !strings.Contains(w.Body.String(), "can't be reached") {
		t.Errorf("without ProIdentity = %d %s", w.Code, w.Body)
	}
	w = h.reply("POST", "/api/v1/auth/proidentity/confirm", other, "192.0.2.8", map[string]string{"password": "pw", "code": linkedCode})
	if w.Code != 502 || !strings.Contains(w.Body.String(), "couldn't be checked") {
		t.Errorf("confirming without ProIdentity = %d %s", w.Code, w.Body)
	}
}
