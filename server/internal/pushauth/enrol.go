package pushauth

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// ProIdentity takes 10 enrolment calls a minute from one address, whoever on
// this server makes them. They are counted here, together, so that the
// background check of all accounts doesn't use them up while someone is setting
// up their 2FA: it leaves some free, and lets everyone who waits go first.
const (
	enrolLimit     = 10
	enrolForPeople = 3
	enrolWindow    = time.Minute + time.Second // their clock isn't ours

	// enrolPatience is how long a person is kept waiting for a turn. The desktop and
	// Android apps give up on an answer after 12 seconds, and setting up takes two or
	// three calls.
	enrolPatience = 3 * time.Second
	// enrolRecheck is how often the background check looks whether people still wait.
	enrolRecheck = 200 * time.Millisecond
)

type enrolTurns struct {
	mu      sync.Mutex
	calls   []time.Time // within the window
	waiting int         // people, not the background check
	closed  time.Time   // ProIdentity said not to call before
}

var (
	enrolTurnsMu sync.Mutex
	enrolTurnsOf = map[string]*enrolTurns{}
)

// enrolTurnsAt returns the counter for the service at url. The limit is per
// address and not per key, so a new key shares it. There is one service.
func enrolTurnsAt(url string) *enrolTurns {
	enrolTurnsMu.Lock()
	defer enrolTurnsMu.Unlock()
	t := enrolTurnsOf[url]
	if t == nil {
		t = &enrolTurns{}
		enrolTurnsOf[url] = t
	}
	return t
}

// next takes a turn if there is one, or returns how long to wait before asking
// again.
func (t *enrolTurns) next(now time.Time, background bool) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := t.calls[:0]
	for _, c := range t.calls {
		if now.Sub(c) < enrolWindow {
			kept = append(kept, c)
		}
	}
	t.calls = kept
	if now.Before(t.closed) {
		return t.closed.Sub(now)
	}
	limit := enrolLimit
	if background {
		if t.waiting > 0 {
			return enrolRecheck
		}
		limit -= enrolForPeople
	}
	if len(t.calls) >= limit {
		return t.calls[len(t.calls)-limit].Add(enrolWindow).Sub(now)
	}
	t.calls = append(t.calls, now)
	return 0
}

// take waits for a turn. For a person it gives up at once when that would take
// too long, and the refusal says how long.
func (t *enrolTurns) take(ctx context.Context, background bool) error {
	start, queued := time.Now(), false
	defer func() {
		if queued {
			t.mu.Lock()
			t.waiting--
			t.mu.Unlock()
		}
	}()
	for {
		wait := t.next(time.Now(), background)
		if wait <= 0 {
			return nil
		}
		busy := &APIError{Status: http.StatusTooManyRequests, Code: "rate_limited",
			Message: "too many enrolment calls from this server", RetryAfter: wait}
		if !background {
			if time.Since(start)+wait > enrolPatience {
				return busy
			}
			if !queued {
				queued = true
				t.mu.Lock()
				t.waiting++
				t.mu.Unlock()
			}
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return busy
		}
	}
}

// close stops all enrolment calls for d.
func (t *enrolTurns) close(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if until := time.Now().Add(d); until.After(t.closed) {
		t.closed = until
	}
}

// enrolment makes one enrolment call when it is its turn. A 429 all the same (the
// limit is shared with whatever else uses this address) holds everyone back for
// as long as ProIdentity asked for, and always says how long that is.
func (c *Client) enrolment(ctx context.Context, background bool, payload, out any) error {
	if err := c.enrolments.take(ctx, background); err != nil {
		return err
	}
	_, _, err := c.do(ctx, http.MethodPost, "/api/v1/sp/totp/enrollments", payload, out)
	if wait, limited := RateLimited(err); limited {
		c.enrolments.close(wait)
	}
	return err
}
