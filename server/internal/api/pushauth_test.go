package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"proidentity/internal/pushauth"
)

func resetPushAuthStateForTest() {
	pushPendingMu.Lock()
	pushPending = map[string]pendingPushAuth{}
	pushDenied = map[string]*pushDenials{}
	pushUnanswered, pushOutageUntil = 0, time.Time{}
	pushPendingMu.Unlock()
}

func addPendingPushAuth(requestID string, p pendingPushAuth, ttlSeconds int) pendingPushAuth {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	return keepPushAuth(requestID, p, ttlSeconds)
}

func TestFindReusablePendingPushAuthReturnsPendingRequest(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)

	var polls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&polls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	}))
	defer ts.Close()

	pc := pushauth.NewCloud(ts.URL, nil).Client(pushauth.Account{APIKey: "test-key"})
	pending := addPendingPushAuth("push-1", pendingPushAuth{UserID: "user-1", Purpose: "session", Context: "Connect to IPC CORP TEST", Requester: "device-a", Source: "device:device-a"}, 120)

	requestID, got, ok := findReusablePendingPushAuth(context.Background(), pc, "user-1", "session", "Connect to IPC CORP TEST", "device-a")
	if !ok {
		t.Fatal("expected reusable pending push request")
	}
	if requestID != "push-1" {
		t.Fatalf("request id = %q, want push-1", requestID)
	}
	if got.ExpiresAt != pending.ExpiresAt {
		t.Fatalf("expires = %v, want %v", got.ExpiresAt, pending.ExpiresAt)
	}
	if atomic.LoadInt32(&polls) != 1 {
		t.Fatalf("poll count = %d, want 1", polls)
	}
}

func TestFindReusablePendingPushAuthDropsDeniedRequest(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"denied"}`))
	}))
	defer ts.Close()

	pc := pushauth.NewCloud(ts.URL, nil).Client(pushauth.Account{APIKey: "test-key"})
	addPendingPushAuth("push-1", pendingPushAuth{UserID: "user-1", Purpose: "session", Context: "Connect to IPC CORP TEST", Requester: "device-a", Source: "device:device-a"}, 120)

	if requestID, _, ok := findReusablePendingPushAuth(context.Background(), pc, "user-1", "session", "Connect to IPC CORP TEST", "device-a"); ok {
		t.Fatalf("reused denied request %q", requestID)
	}
	// Kept so a polling client can read the answer, but never usable.
	if p, ok := lookupPendingPushAuth("push-1"); !ok || p.Final != "denied" {
		t.Fatalf("denied request: %+v %v", p, ok)
	}
	if approved, _ := verifyBoundPushAuth(pc, "push-1", "user-1", "session"); approved {
		t.Fatal("a denied request was accepted")
	}
}

// An approved push request is accepted once, even when two requests race to
// use it (the ProIdentity Cloud docs: "approved" counts only once).
func TestVerifyBoundPushAuthIsSingleUse(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)

	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"approved"}`))
	}))
	defer ts.Close()
	pc := pushauth.NewCloud(ts.URL, nil).Client(pushauth.Account{APIKey: "test-key"})
	addPendingPushAuth("push-ok", pendingPushAuth{UserID: "user-1", Purpose: "session", Context: "Connect", Source: "ip:1"}, 120)

	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() {
			approved, _ := verifyBoundPushAuth(pc, "push-ok", "user-1", "session")
			results <- approved
		}()
	}
	close(release)
	var accepted int32
	for i := 0; i < 2; i++ {
		if <-results {
			atomic.AddInt32(&accepted, 1)
		}
	}
	if accepted != 1 {
		t.Fatalf("approval accepted %d times, want exactly 1", accepted)
	}
	if approved, _ := verifyBoundPushAuth(pc, "push-ok", "user-1", "session"); approved {
		t.Fatal("approval accepted again after use")
	}
}

// While the person hasn't answered, the request stays usable for a retry.
func TestVerifyBoundPushAuthKeepsPendingRequest(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	}))
	defer ts.Close()
	pc := pushauth.NewCloud(ts.URL, nil).Client(pushauth.Account{APIKey: "test-key"})
	addPendingPushAuth("push-wait", pendingPushAuth{UserID: "user-1", Purpose: "login", Context: "Admin login", Source: "ip:1"}, 120)

	if approved, err := verifyBoundPushAuth(pc, "push-wait", "user-1", "login"); approved || err != nil {
		t.Fatal("pending request accepted")
	}
	if _, ok := lookupPendingPushAuth("push-wait"); !ok {
		t.Fatal("pending request dropped; the person could not finish approving")
	}
}

// One request per requester: whoever else asks, even for the same person and
// purpose, must not be handed an ID the owner is about to approve.
func TestPendingPushAuthIsNeverSharedBetweenRequesters(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)

	var polls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&polls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	}))
	defer ts.Close()
	pc := pushauth.NewCloud(ts.URL, nil).Client(pushauth.Account{APIKey: "test-key"})

	addPendingPushAuth("owner-device", pendingPushAuth{UserID: "user-1", Purpose: "login", Context: "Admin login", Requester: "device-a", Source: "device:device-a"}, 120)
	addPendingPushAuth("owner-web", pendingPushAuth{UserID: "user-1", Purpose: "login", Context: "Admin login", Source: "ip:192.0.2.1"}, 120)

	// Another device, and anyone without a device proof, get nothing, including
	// the web request made without one.
	for _, other := range []string{"device-b", ""} {
		if id, _, ok := findReusablePendingPushAuth(context.Background(), pc, "user-1", "login", "Admin login", other); ok {
			t.Errorf("requester %q was given %q", other, id)
		}
	}
	if atomic.LoadInt32(&polls) != 0 {
		t.Errorf("polled %d requests that weren't the caller's", polls)
	}
}

func TestOpenPushAuthsAreLimited(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)
	add := func(id, user, source string, trusted bool, ttl int) {
		addPendingPushAuth(id, pendingPushAuth{UserID: user, Purpose: "login", Source: source, Trusted: trusted}, ttl)
	}

	for i := 0; i < maxOpenPushPerSource; i++ {
		if tooManyOpenPushAuths("user-1", "ip:a", false) {
			t.Fatalf("limited after %d requests", i)
		}
		add(fmt.Sprintf("a-%d", i), "user-1", "ip:a", false, 120)
	}
	if !tooManyOpenPushAuths("user-1", "ip:a", false) {
		t.Error("one source is not limited")
	}
	if tooManyOpenPushAuths("user-1", "ip:b", false) {
		t.Error("one source's requests blocked another source")
	}
	if tooManyOpenPushAuths("user-2", "ip:a", false) {
		t.Error("one person's requests blocked another person")
	}

	// Many addresses can fill what strangers share, but never what the person's
	// own devices have.
	for i := 0; i < maxOpenPushUntrusted; i++ {
		add(fmt.Sprintf("c-%d", i), "user-3", fmt.Sprintf("ip:%d", i), false, 120)
	}
	if !tooManyOpenPushAuths("user-3", "ip:new", false) {
		t.Error("many sources can flood one person")
	}
	if tooManyOpenPushAuths("user-3", "device:mine", true) {
		t.Error("strangers blocked the person's own device")
	}
	for i := 0; i < maxOpenPushPerSource; i++ {
		add(fmt.Sprintf("m-%d", i), "user-3", "device:mine", true, 120)
	}
	if !tooManyOpenPushAuths("user-3", "device:mine", true) {
		t.Error("a trusted device is not limited at all")
	}

	// Expired requests don't count.
	for i := 0; i < maxOpenPushPerSource; i++ {
		add(fmt.Sprintf("old-%d", i), "user-4", "ip:a", false, -1)
	}
	if tooManyOpenPushAuths("user-4", "ip:a", false) {
		t.Error("expired requests still count")
	}
}
