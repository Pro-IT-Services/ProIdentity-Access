package api

import (
	"strconv"
	"testing"
	"time"
)

// Anyone can start passkey sign-ins and not finish them.
func TestStartedPasskeySignInsAreBounded(t *testing.T) {
	soon := time.Now().Add(time.Minute)
	waMu.Lock()
	waLogins = map[string]*pendingWA{"expired": {expiresAt: time.Now().Add(-time.Second)}, "oldest": {expiresAt: soon}}
	for i := len(waLogins); i < maxPasskeyLogins+1; i++ {
		waLogins[strconv.Itoa(i)] = &pendingWA{expiresAt: soon.Add(time.Second)}
	}
	waMu.Unlock()
	defer func() { waLogins = map[string]*pendingWA{} }()

	id := addPasskeyLogin(&pendingWA{userID: "u", expiresAt: soon.Add(time.Minute)})
	if len(waLogins) > maxPasskeyLogins || waLogins["expired"] != nil || waLogins["oldest"] != nil {
		t.Fatalf("%d kept, expired kept: %v, oldest kept: %v", len(waLogins), waLogins["expired"] != nil, waLogins["oldest"] != nil)
	}
	if p := takePasskeyLogin(id); p == nil || p.userID != "u" {
		t.Fatal("the new one isn't there")
	}
	if takePasskeyLogin(id) != nil {
		t.Fatal("it can be used twice")
	}
}
