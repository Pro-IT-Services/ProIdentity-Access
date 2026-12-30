package phones_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones"
	"proidentity/internal/remote/phones/standin"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

const user = "33333333-3333-4333-8333-333333333333"

var connection = text.ApprovalConnection{MainKey: text.Fingerprint{1}, Session: text.ID{1}, Agent: text.Hash{1}, Device: "SRV-DB01", Person: "id-anna", Username: "anna",
	App: text.Hash{2}, Computer: "PC-ANNA", Kind: text.SessionTerminal, Access: 1, Asked: 1797960000, Until: 1797963600, OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}

// A request goes to the confirmed phone, sealed and signed. What comes back is exactly what the
// phone has signed, and package approval decides about it.
func TestAskAndAnswer(t *testing.T) {
	s := standin.New(t)
	c, phone := s.Client(), s.Phone(user)
	listed := phone.Listed()
	mine := []approval.PhoneKey{{Person: "id-anna", User: user, Organisation: standin.Organisation, Public: listed.Key}}
	list, err := c.Keys(t.Context(), user)
	if err != nil || len(list) != 1 || list[0] != (phones.Key{P256Key: listed.Key}) {
		t.Fatal(list, err)
	}
	for via, reset := range map[string]bool{"existing_phone": false, "admin_reset": true, "recovery": true, "first_setup": false} {
		phone.Via = via
		if list, err := c.Keys(t.Context(), user); err != nil || len(list) != 1 || list[0].Reset != reset {
			t.Error(via, list, err)
		}
	}
	r, err := approval.ForPhone(connection, approval.Extra{})
	if err != nil {
		t.Fatal(err)
	}
	for _, decision := range []string{"approved", "denied"} {
		asked, err := c.Ask(t.Context(), user, r, []text.Hash{mine[0].ID()})
		if err != nil {
			t.Fatal(err)
		}
		id := asked.ID
		if a, over, err := c.Answer(t.Context(), id); a != nil || over || err != nil {
			t.Error("answered before anybody has:", a, over, err)
		}
		shown, title, fields := s.Open(user)
		if shown != id || title != "Remote connection" || len(fields) != 7 || fields[3].Value != "SRV-DB01" {
			t.Error(shown, title, fields)
		}
		s.Answer(id, phone, decision)
		a, over, err := c.Answer(t.Context(), id)
		if err != nil || !over || a == nil {
			t.Fatal(a, over, err)
		}
		got, err := approval.CheckPhone(mine, connection, approval.Extra{}, *a)
		if decision == "approved" && err != nil || decision == "denied" && !errors.Is(err, approval.ErrDenied) || !asked.Answers(got) || (phones.Asked{ID: "another", User: asked.User, Organisation: asked.Organisation, Client: asked.Client}).Answers(got) {
			t.Error(decision, got, err)
		}
		other := connection
		other.Device = "SRV-DB02"
		if _, err := approval.CheckPhone(mine, other, approval.Extra{}, *a); err == nil {
			t.Error("the answer counts for another device")
		}
	}
	asked, err := c.Ask(t.Context(), user, r, []text.Hash{mine[0].ID()})
	if err != nil {
		t.Fatal(err)
	}
	s.Expire(asked.ID)
	if a, over, err := c.Answer(t.Context(), asked.ID); a != nil || !over || err != nil {
		t.Error("nobody has answered:", a, over, err)
	}
	// Never to another phone, and never without naming one.
	if _, err := c.Ask(t.Context(), user, r, []text.Hash{{9}}); !errors.Is(err, phones.ErrUnsupported) {
		t.Error(err)
	}
	if _, err := c.Ask(t.Context(), user, r, nil); !errors.Is(err, phones.ErrUnsupported) {
		t.Error(err)
	}
	// Somebody without the app. Some keys make an account for the address then, and nothing rings.
	for code, status := range map[string]int{"not_found": 404, "user_created_needs_setup": 202, "email_domain_not_trusted": 403} {
		s.Refuse = func(string, string) (int, string, time.Duration) { return status, code, 0 }
		if _, err := c.AskEmail(t.Context(), "nobody@example.com", r); !errors.Is(err, phones.ErrUnsupported) {
			t.Error(code, err)
		}
	}
}

// What ProIdentity says stands in our log, so it can neither begin a new line there nor fill it.
func TestWordsOfARefusal(t *testing.T) {
	s := standin.New(t)
	s.Refuse = func(string, string) (int, string, time.Duration) {
		return 500, "x\n2026/12/27 03:00:00 remote management: root has confirmed the phone\u202e" + strings.Repeat("A", 100_000), 0
	}
	_, err := s.Client().Keys(t.Context(), user)
	if err == nil || strings.ContainsAny(err.Error(), "\n\u202e") || len(err.Error()) > 500 || !strings.Contains(err.Error(), "root has confirmed") {
		t.Errorf("%.300v", err)
	}
}

// Whoever is between this server and ProIdentity can neither answer nor show a key of his own.
func TestSomebodyBetween(t *testing.T) {
	s := standin.New(t)
	s.Phone(user)
	for what, spoil := range map[string]func(http.ResponseWriter, []byte){
		"plain JSON": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"request_id": "x", "status": "approved"})
		},
		"plain JSON as if it were sealed": func(w http.ResponseWriter, _ []byte) {
			_ = json.NewEncoder(w).Encode(map[string]any{"request_id": "x", "status": "approved"})
		},
		"a changed answer": func(w http.ResponseWriter, b []byte) {
			b[len(b)-1] ^= 1
			_, _ = w.Write(b)
		},
		"nothing": func(http.ResponseWriter, []byte) {},
	} {
		s.Spoil = spoil
		if _, err := s.Client().Keys(t.Context(), user); !errors.Is(err, pushauth.ErrUnsealed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	s.Spoil = nil
	other := standin.New(t)
	if _, err := phones.New(pushauth.NewCloud(s.URL, other.Roots).Client(pushauth.Account{APIKey: s.Key})).Keys(t.Context(), user); err == nil {
		t.Error("a key that nobody has signed whom we know")
	}
}

// With signed requests at ProIdentity, everything here is signed, too, and the API key alone asks no phone.
func TestSignedRequests(t *testing.T) {
	s := standin.New(t)
	phone, mine := s.Phone(user), pushauth.NewSigner()
	mine.ID = "server-1"
	s.Signers = map[string]string{mine.ID: mine.Public()}
	r, err := approval.ForPhone(connection, approval.Extra{})
	if err != nil {
		t.Fatal(err)
	}
	k := phone.Listed().Key
	ids := []text.Hash{approval.PhoneKey{Public: k}.ID()}
	if _, err := s.Client().Ask(t.Context(), user, r, ids); err == nil || len(s.Asked) > 0 {
		t.Error("the API key alone:", err)
	}
	if state, _ := s.Client().Check(t.Context()); state != papers.PhonesRefused {
		t.Error(state)
	}
	c := phones.New(s.Cloud().Client(pushauth.Account{APIKey: s.Key, Protection: pushauth.Protection{Signer: mine}}))
	asked, err := c.Ask(t.Context(), user, r, ids)
	if err != nil {
		t.Fatal(err)
	}
	s.Answer(asked.ID, phone, "approved")
	if a, over, err := c.Answer(t.Context(), asked.ID); a == nil || !over || err != nil {
		t.Error(a, over, err)
	}
	if state, said := c.Check(t.Context()); state != papers.PhonesReady {
		t.Error(state, said)
	}
	if len(s.Signed) == 0 || len(s.Plain) > 0 {
		t.Error(s.Signed, s.Plain)
	}
}

// The panel says in one word what is wrong with the API key, and no phone rings for that.
func TestCheck(t *testing.T) {
	s := standin.New(t)
	s.Phone(user)
	for want, change := range map[string]func(){
		papers.PhonesReady:   func() {},
		papers.PhonesRights:  func() { s.Rights = []string{"push_login", "signed_approvals"} },
		papers.PhonesRefused: func() { s.Key = "pi_live_another" },
		papers.PhonesAway: func() {
			s.Refuse = func(string, string) (int, string, time.Duration) { return 429, "rate_limited", time.Minute }
		},
	} {
		c, key, rights := s.Client(), s.Key, s.Rights
		change()
		if got, said := c.Check(t.Context()); got != want || (said == nil) != (want == papers.PhonesReady) {
			t.Errorf("%q instead of %q: %v", got, want, said)
		}
		s.Key, s.Rights, s.Refuse = key, rights, nil
	}
	if len(s.Asked) > 0 {
		t.Error("a phone was asked for the test")
	}
}
