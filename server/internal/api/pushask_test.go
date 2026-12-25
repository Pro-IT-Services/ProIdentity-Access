package api

import (
	"fmt"
	"testing"
	"time"
)

func denied(userID string, trusted bool, at time.Time) {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	notePushDenied(pendingPushAuth{UserID: userID, Trusted: trusted}, at)
}

func pausedUntil(userID string) time.Time {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if d := pushDenied[userID]; d != nil {
		return d.pausedUntil
	}
	return time.Time{}
}

func TestDenialsPauseRequestsButNeverForLonger(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)
	start := time.Now()

	// Far apart: no pause. Those of the person's own devices don't count.
	denied("u", false, start)
	denied("u", false, start.Add(pushDenialWindow+time.Second))
	denied("u", true, start.Add(pushDenialWindow+2*time.Second))
	if !pausedUntil("u").IsZero() {
		t.Fatal("paused without two denials in a row")
	}
	second := start.Add(2 * pushDenialWindow)
	denied("u", false, second)
	want := second.Add(pushDenialPause)
	if got := pausedUntil("u"); !got.Equal(want) {
		t.Fatalf("paused until %v, want %v", got, want)
	}
	// Requests that were still open when it began don't make it longer.
	for i := 0; i < 6; i++ {
		denied("u", false, second.Add(time.Duration(i)*time.Minute))
	}
	if got := pausedUntil("u"); !got.Equal(want) {
		t.Fatalf("the pause moved to %v, want %v", got, want)
	}
}

// Nothing is kept about people for longer than it matters.
func TestDenialsAreForgotten(t *testing.T) {
	resetPushAuthStateForTest()
	t.Cleanup(resetPushAuthStateForTest)
	start := time.Now()
	for i := 0; i < 500; i++ {
		for n := 0; n <= i%3; n++ { // some with a pause, some without
			denied(fmt.Sprintf("u-%d", i), false, start)
		}
	}
	denied("last", false, start.Add(pushDenialPause+pushDenialWindow+time.Second))
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if len(pushDenied) != 1 || len(phoneAsks) != 0 {
		t.Fatalf("%d people kept, want 1", len(pushDenied))
	}
}

// An attempt is given back to the count it was taken from. One from before must
// not take wrong guesses off a count that began later.
func TestALateAttemptIsNotTakenOffANewerCount(t *testing.T) {
	key := secondFactorKey("late")
	t.Cleanup(func() { clearLoginFailures(key) })
	old, _, _ := reserveLoginAttempt(key)
	clearLoginFailures(key) // the person signed in meanwhile
	for i := 1; i < loginLockThreshold; i++ {
		reserveLoginAttempt(key)
	}
	giveBackAttempt(old)
	releaseLoginAttempt(old)
	if _, _, ok := reserveLoginAttempt(key); !ok {
		t.Fatal("locked too early")
	}
	if _, _, ok := reserveLoginAttempt(key); ok {
		t.Fatal("a late attempt made room for another guess")
	}
}
