package pushauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCreateAuthRequestReportsNeedsSetup(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code":    "user_created_needs_setup",
			"message": "setup required",
		})
	}))
	defer ts.Close()

	c := NewCloud(ts.URL, nil).Client(Account{APIKey: "test-key"})
	_, err := c.CreateAuthRequest(context.Background(), "user@example.com", "Example User", "Title", "Detail", "127.0.0.1")
	if err == nil || !NeedsSetup(err) {
		t.Fatalf("want a needs-setup error, got %v", err)
	}
}

// The display name goes with every real request so ProIdentity Cloud can
// create the account on first use; there is no separate provisioning call.
func TestCreateAuthRequestSendsDisplayName(t *testing.T) {
	var got map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sp/auth-requests" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "test-key" {
			t.Fatalf("missing api key header")
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(AuthRequest{RequestID: "request-1", Status: "pending", ExpiresAt: 1770000000})
	}))
	defer ts.Close()

	c := NewCloud(ts.URL, nil).Client(Account{APIKey: "test-key"})
	ar, err := c.CreateAuthRequest(context.Background(), "user@example.com", "Example User", "ProIdentity Access", "VPN connection", "127.0.0.1")
	if err != nil || ar.RequestID != "request-1" {
		t.Fatalf("CreateAuthRequest: %v %+v", err, ar)
	}
	if got["display_name"] != "Example User" || got["user_email"] != "user@example.com" {
		t.Fatalf("request body = %v", got)
	}
}

// Replies as the API reference gives them.
func TestStatusAndRefusalsAreRead(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/sp/auth-requests/ok":
			_, _ = w.Write([]byte(`{"request_id":"ok","status":"approved","totp_verified":true,"responded_at":1770000030}`))
		case "/api/v1/sp/auth-requests":
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":"rate_limited","message":"slow down"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"capability_missing","message":"no"}`))
		}
	}))
	defer ts.Close()
	c := NewCloud(ts.URL, nil).Client(Account{APIKey: "k"})

	st, err := c.PollStatus(context.Background(), "ok")
	if err != nil || st.Status != "approved" || !st.TOTPVerified || st.RespondedAt == nil {
		t.Fatalf("status: %+v %v", st, err)
	}
	_, err = c.CreateAuthRequest(context.Background(), "a@b.c", "", "t", "d", "")
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.Status != 429 || apiErr.Code != "rate_limited" || apiErr.RetryAfter != 42*time.Second {
		t.Fatalf("rate limit: %+v", apiErr)
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	for given, want := range map[time.Duration]time.Duration{0: defaultRetryAfter, time.Minute: time.Minute, 24 * time.Hour: maxRetryAfter} {
		if got, limited := RateLimited(&APIError{Status: http.StatusTooManyRequests, RetryAfter: given}); !limited || got != want {
			t.Errorf("Retry-After %v: %v %v, want %v", given, got, limited, want)
		}
	}
	if _, limited := RateLimited(&APIError{Status: http.StatusForbidden}); limited {
		t.Error("another refusal counts as too many requests")
	}
}
