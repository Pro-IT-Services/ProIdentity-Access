package pushauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// All enrolment calls of this server count together, whichever client makes them.
func TestEnrolmentCallsShareOneCounter(t *testing.T) {
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"otpauth_url":"otpauth://totp/x","qr_data_url":"data:image/png;base64,iVBOR"}`))
	}))
	defer ts.Close()
	ctx := context.Background()

	// The background check stops before the limit and leaves the rest to people.
	cloud := NewCloud(ts.URL, nil)
	background := cloud.Client(Account{APIKey: "k"})
	for i := 0; i < enrolLimit-enrolForPeople; i++ {
		if _, err := background.IsMember(ctx, "a@example.com", true); err != nil {
			t.Fatalf("background call %d: %v", i, err)
		}
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := background.IsMember(short, "a@example.com", true); err == nil {
		t.Fatal("the background check used a place kept for people")
	}
	// A new key has the same address, so the same limit.
	people := cloud.Client(Account{APIKey: "other key"})
	for i := 0; i < enrolForPeople; i++ {
		if _, err := people.Enroll(ctx, "a@example.com", "VPN", "a"); err != nil {
			t.Fatalf("person %d: %v", i, err)
		}
	}
	// With everything used up a person is told so at once, and for how long.
	start := time.Now()
	_, err := people.Enroll(ctx, "a@example.com", "VPN", "a")
	wait, limited := RateLimited(err)
	if !limited || wait <= 0 || wait > enrolWindow || time.Since(start) > time.Second {
		t.Fatalf("over the limit: %v, wait %v, after %v", err, wait, time.Since(start))
	}
	if n := calls.Load(); n != enrolLimit {
		t.Fatalf("%d calls reached ProIdentity, want %d", n, enrolLimit)
	}
}

func TestPeopleGoBeforeTheBackgroundCheck(t *testing.T) {
	turns := &enrolTurns{}
	now := time.Now()
	turns.waiting = 1
	if turns.next(now, true) == 0 {
		t.Error("the background check went before someone who waits")
	}
	if turns.next(now, false) != 0 {
		t.Error("a person was held back with nothing used")
	}
	turns.waiting = 0
	if turns.next(now, true) != 0 {
		t.Error("the background check was held back for nobody")
	}
}

// The same through take: whoever waits is counted, and no longer when they got
// their turn or gave up.
func TestWaitingPeopleAreCounted(t *testing.T) {
	waiting := func(turns *enrolTurns) int {
		turns.mu.Lock()
		defer turns.mu.Unlock()
		return turns.waiting
	}
	for _, c := range []struct {
		name  string
		limit time.Duration
		turn  bool
	}{{"gets a turn", time.Minute, true}, {"gives up", 300 * time.Millisecond, false}} {
		turns := &enrolTurns{}
		turns.close(time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), c.limit)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- turns.take(ctx, false) }()
		for i := 0; waiting(turns) == 0; i++ {
			if i > 100 {
				t.Fatalf("%s: isn't counted while waiting", c.name)
			}
			time.Sleep(2 * time.Millisecond)
		}
		if wait := turns.next(time.Now().Add(2*time.Second), true); wait != enrolRecheck {
			t.Errorf("%s: the background check went first (%v)", c.name, wait)
		}
		if err := <-done; (err == nil) != c.turn {
			t.Errorf("%s: %v", c.name, err)
		}
		if n := waiting(turns); n != 0 {
			t.Errorf("%s: still %d counted", c.name, n)
		}
	}
}

// ProIdentity's own "too many requests" holds everyone back for as long as it
// says; someone waits for a short one, and isn't kept waiting for a long one.
func TestARefusedEnrolmentIsWaitedOut(t *testing.T) {
	var refuse atomic.Int32
	refuse.Store(1)
	retryAfter := "1"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Add(-1) >= 0 {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":"rate_limited","message":"slow down"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()
	c := NewCloud(ts.URL, nil).Client(Account{APIKey: "k"})
	ctx := context.Background()

	if wait, limited := RateLimited(second(c.IsMember(ctx, "a@example.com", true))); !limited || wait != time.Second {
		t.Fatalf("refusal: wait %v, limited %v", wait, limited)
	}
	start := time.Now()
	if member, err := c.IsMember(ctx, "a@example.com", false); err != nil || !member {
		t.Fatalf("after waiting: %v %v", member, err)
	}
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Fatalf("called again after %v, before ProIdentity allowed it", took)
	}

	retryAfter = "60"
	refuse.Store(1)
	_, _ = c.IsMember(ctx, "a@example.com", true)
	start = time.Now()
	if wait, limited := RateLimited(second(c.IsMember(ctx, "a@example.com", false))); !limited || wait < 50*time.Second {
		t.Fatalf("while refused: wait %v, limited %v", wait, limited)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a person was kept waiting for nothing")
	}
}

func second(_ bool, err error) error { return err }
