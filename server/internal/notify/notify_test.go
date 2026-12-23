package notify

import (
	"fmt"
	"testing"
	"time"
)

func TestBurstCountsWithinTheWindow(t *testing.T) {
	s := New(nil, nil, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	if s.Burst("fail|u", 3, time.Minute) || s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("reached too early")
	}
	if !s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("third attempt not reported")
	}
	now = now.Add(2 * time.Minute)
	if s.Burst("fail|u", 3, time.Minute) {
		t.Fatal("old attempts still count")
	}
}

// Anyone can make counters keyed by address. Filling them up must not reset the
// count of guesses against an account.
func TestFloodingAddressCountersKeepsAccountCounters(t *testing.T) {
	s := New(nil, nil, nil)
	s.Burst("fail|victim", 3, 10*time.Minute)
	s.Burst("fail|victim", 3, 10*time.Minute)
	for i := 0; i < maxBursts*3; i++ {
		s.Burst(fmt.Sprintf("%sunknown|%d", AddressCounter, i), 10, 10*time.Minute)
	}
	if len(s.bursts) > maxBursts+1 {
		t.Fatalf("counters grow without limit: %d", len(s.bursts))
	}
	if !s.Burst("fail|victim", 3, 10*time.Minute) {
		t.Fatal("the account's count was thrown away")
	}
}

func TestEveryEventHasATitleAndCategory(t *testing.T) {
	for kind, d := range definitions {
		if d.title == "" || d.category == "" {
			t.Errorf("%s is incomplete: %+v", kind, d)
		}
	}
	if !definitions[UnknownNames].outsider {
		t.Error("unknown names must count against the cap")
	}
}
