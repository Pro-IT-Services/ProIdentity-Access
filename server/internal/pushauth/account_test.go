package pushauth_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones/standin"
)

const email = "anna@example.com"

func service(t *testing.T) *standin.Service {
	s := standin.New(t)
	s.Rights = append(s.Rights, "notifications")
	s.Person("user-anna", email)
	s.Codes[email] = "123456"
	return s
}

// everything is what this server asks ProIdentity for, but for remote management.
func everything(t *testing.T, s *standin.Service, c *pushauth.Client) error {
	t.Helper()
	ctx := t.Context()
	r, err := c.CreateAuthRequest(ctx, email, "Anna", "ProIdentity Access", "VPN connection", "203.0.113.10")
	if err != nil {
		return err
	}
	if st, err := c.PollStatus(ctx, r.RequestID); err != nil || st.Status != "pending" {
		t.Errorf("before the answer: %+v %v", st, err)
	}
	s.Answer(r.RequestID, nil, "approved")
	if st, err := c.PollStatus(ctx, r.RequestID); err != nil || st.Status != "approved" {
		t.Errorf("after the answer: %+v %v", st, err)
	}
	for code, want := range map[string]bool{"123456": true, "654321": false} {
		if right, err := c.VerifyTOTP(ctx, email, code); err != nil || right != want {
			t.Errorf("code %s: %v %v", code, right, err)
		}
	}
	if e, err := c.Enroll(ctx, email, "VPN", "anna"); err != nil || e.OTPAuthURL == "" {
		t.Errorf("enrolment: %+v %v", e, err)
	}
	if member, err := c.IsMember(ctx, "nobody@example.com", false); err != nil || member {
		t.Errorf("a stranger: %v %v", member, err)
	}
	if n, err := c.SendNotification(ctx, pushauth.Notification{Title: "x", Recipients: pushauth.NotificationRecipients{Users: []string{email}}}); err != nil || n.ID == "" {
		t.Errorf("notification: %+v %v", n, err)
	}
	return nil
}

// Every protection that a key can have at ProIdentity. What works with version 0.8.0, which knows nothing but API v1,
// works right after the update and after the check.
func TestEveryKindOfKey(t *testing.T) {
	for name, k := range map[string]struct {
		set    func(*standin.Service)
		before bool // it works with 0.8.0
		sealed bool // the check finds the second encryption
	}{
		"Standard, refused inside":      {func(s *standin.Service) { s.Standard = standin.Inside }, true, false},
		"Standard, refused outside":     {func(s *standin.Service) { s.Standard = standin.Outside }, true, false},
		"Standard, no such address":     {func(s *standin.Service) { s.Standard = standin.NoWay }, true, false},
		"Standard, taken all the same":  {func(s *standin.Service) { s.Standard = standin.Takes }, true, true},
		"Extra":                         {func(s *standin.Service) {}, true, true},
		"Extra, and nothing else":       {func(s *standin.Service) { s.OnlyExtra = true }, false, true},
		"Extra, only API v2":            {func(s *standin.Service) { s.OnlyV2 = true }, false, true},
		"Standard, only API v2":         {func(s *standin.Service) { s.Standard, s.OnlyV2 = standin.Outside, true }, false, false},
		"Extra, only for notifications": {func(s *standin.Service) { s.Rights = []string{"notifications"} }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := service(t)
			k.set(s)
			cloud, updated := s.Cloud(), pushauth.Account{APIKey: s.Key}
			err := everything(t, s, cloud.Client(updated))
			if (err == nil) != k.before {
				t.Fatalf("right after the update: %v", err)
			}
			if len(s.Sealed) > 0 {
				t.Error("nobody knows yet whether that works")
			}
			if strings.Contains(name, "nothing else") || strings.Contains(name, "only API v2") {
				select {
				case <-cloud.Changed:
				default:
					t.Error("nobody is told to look for another way")
				}
			}
			a, found := cloud.Check(t.Context(), updated, "")
			if a.Sealed != k.sealed || (found.Encrypted == nil) != k.sealed || found.Works() != (k.before || k.sealed) {
				t.Fatalf("%+v %+v", a, found)
			}
			s.Plain, s.Sealed = nil, nil
			if len(s.Rights) == 1 {
				if _, err := cloud.Client(a).SendNotification(t.Context(), pushauth.Notification{Title: "x"}); err != nil || found.Notifications != nil || found.Push == nil {
					t.Error(err, found)
				}
				return
			}
			if err := everything(t, s, cloud.Client(a)); (err == nil) != found.Works() {
				t.Errorf("after the check: %v", err)
			} else if err != nil && !strings.Contains(pushauth.Explain(err), `choose "Extra"`) {
				t.Error(pushauth.Explain(err))
			}
			if k.sealed && len(s.Plain) > 0 || !k.sealed && len(s.Sealed) > 0 {
				t.Errorf("without encryption %v, with it %v", s.Plain, s.Sealed)
			}
		})
	}
}

// Once ProIdentity has answered encrypted, nobody in between gets anything else, whatever he answers. Neither does
// ProIdentity, before somebody enters another key.
func TestNobodyBringsItBack(t *testing.T) {
	s := service(t)
	cloud := s.Cloud()
	a, _ := cloud.Check(t.Context(), pushauth.Account{APIKey: s.Key}, "")
	if !a.Sealed {
		t.Fatal("no second encryption")
	}
	say := func(status int, kind, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v2/sealed" {
				return false
			}
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return true
		}
	}
	for name, before := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"no such address":  say(404, "text/plain", "404 page not found"),
		"not for this key": say(403, "application/json", `{"code":"sealed_not_enabled"}`),
		"an old key":       say(409, "application/json", `{"code":"sealed_key_unknown"}`),
		"a wrong clock":    say(409, "application/json", `{"code":"sealed_clock","server_time":1}`),
		"a yes":            say(200, "application/json", `{"request_id":"x","status":"approved"}`),
		"not signed":       say(401, "application/json", `{"code":"client_proof_required"}`),
	} {
		s.Before, s.Plain = before, nil
		if _, err := cloud.Client(a).PollStatus(t.Context(), "x"); err == nil {
			t.Errorf("%s: an answer counts", name)
		}
		b, found := cloud.Check(t.Context(), a, "")
		if b != a || found.Works() {
			t.Errorf("%s: %+v %+v", name, b, found)
		}
		if len(s.Plain) > 0 {
			t.Errorf("%s: without encryption: %v", name, s.Plain)
		}
	}
	s.Before = nil
	s.Change(func() { s.Standard = standin.Inside })
	if b, found := cloud.Check(t.Context(), a, ""); !b.Sealed || found.Works() || len(s.Plain) > 0 {
		t.Errorf("a key that somebody has set back: %+v %+v %v", b, found, s.Plain)
	}
}

// A refusal that isn't encrypted can be written by anybody in between. Its words must not send an administrator to switch
// something off, end an alert, or tell somebody that there is an account now. "Later" is all that counts.
func TestARefusalOfSomebodyInBetween(t *testing.T) {
	s := service(t)
	cloud, pair := s.Cloud(), pushauth.NewSigner()
	pair.ID = "id-1"
	s.Signers = map[string]string{pair.ID: pair.Public()}
	a := pushauth.Account{APIKey: s.Key, Protection: pushauth.Protection{Sealed: true, Signer: pair}}
	if err := everything(t, s, cloud.Client(a)); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"client_proof_required", "address_not_allowed", "sealed_required", "user_created_needs_setup", ""} {
		for _, status := range []int{400, 401, 403, 404, 429, 503} {
			s.Before = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/api/v2/sealed" {
					return false
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": "requests from 198.51.100.66 aren't allowed", "unknown": []string{email}, "server_time": 1})
				return true
			}
			var want error = pushauth.ErrUnsealed
			if status == 429 || status == 503 {
				want = &pushauth.APIError{Status: status}
			}
			_, asked := cloud.Client(a).CreateAuthRequest(t.Context(), email, "Anna", "x", "", "")
			_, noted := cloud.Client(a).SendNotification(t.Context(), pushauth.Notification{Title: "x"})
			b, found := cloud.Check(t.Context(), a, "")
			if b != a || pushauth.NeedsSetup(asked) {
				t.Errorf("%d %s: %+v %v", status, code, b, asked)
			}
			for _, err := range []error{asked, noted, found.Push, found.Notifications} {
				no, refused := pushauth.AsAPIError(err)
				if pushauth.Explain(err) != pushauth.Explain(want) || refused != (want != pushauth.ErrUnsealed) || refused && (no.Code != "" || no.Message != "" || no.Unknown != nil) {
					t.Errorf("%d %s: %v: %s", status, code, err, pushauth.Explain(err))
				}
			}
		}
	}
	// The same words, encrypted, are ProIdentity's own.
	s.Before, s.Address = nil, "203.0.113.77"
	if _, f := cloud.Check(t.Context(), a, ""); !strings.Contains(pushauth.Explain(f.Push), "(203.0.113.77)") {
		t.Error(f)
	}
}

// Nor can he make the server believe that a key takes the second encryption, which would stop everything.
func TestNobodyInBetweenSwitchesItOn(t *testing.T) {
	s := service(t)
	s.Standard = standin.Outside
	s.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v2/sealed" {
			return false
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"client_proof_required"}`)
		return true
	}
	if a, f := s.Cloud().Check(t.Context(), pushauth.Account{APIKey: s.Key}, ""); a.Sealed || f.Demanded || !f.Works() {
		t.Errorf("%+v %+v", a, f)
	}
}

// ProIdentity's keys count only with both signatures, the classic one and the post-quantum one.
func TestBothSignaturesOfAKey(t *testing.T) {
	s := service(t)
	r, err := http.Get(s.URL + "/api/v2/sealed-keys")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var list struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ed25519", "mldsa87"} {
		right := list.Keys[0][name]
		list.Keys[0][name] = strings.Repeat("A", len(right))
		body, _ := json.Marshal(list)
		s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v2/sealed-keys" {
				return false
			}
			_, _ = w.Write(body)
			return true
		}
		if _, err := s.Cloud().Client(pushauth.Account{APIKey: s.Key}).Sealed().PollStatus(t.Context(), "x"); !errors.Is(err, pushauth.ErrUnsealed) || len(s.Sealed) > 0 {
			t.Errorf("without the right %s: %v", name, err)
		}
		list.Keys[0][name] = right
	}
}

// An answer counts for its own request only, and only as it was sent.
func TestOldAndChangedAnswers(t *testing.T) {
	s := service(t)
	c := s.Cloud().Client(pushauth.Account{APIKey: s.Key}).Sealed()
	r, err := c.CreateAuthRequest(t.Context(), email, "", "x", "", "")
	if err != nil {
		t.Fatal(err)
	}
	s.Answer(r.RequestID, nil, "approved")
	var old []byte
	s.Spoil = func(w http.ResponseWriter, b []byte) { old = slices.Clone(b); _, _ = w.Write(b) }
	if st, err := c.PollStatus(t.Context(), r.RequestID); err != nil || st.Status != "approved" {
		t.Fatal(st, err)
	}
	for name, spoil := range map[string]func(http.ResponseWriter, []byte){
		"an old yes": func(w http.ResponseWriter, _ []byte) { _, _ = w.Write(old) },
		"a changed one": func(w http.ResponseWriter, b []byte) {
			b[40] ^= 1
			_, _ = w.Write(b)
		},
	} {
		s.Spoil = spoil
		if st, err := c.PollStatus(t.Context(), r.RequestID); !errors.Is(err, pushauth.ErrUnsealed) || !errors.Is(err, pushauth.ErrNoAnswer) {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}
}

func TestClocks(t *testing.T) {
	for _, off := range []time.Duration{-40 * time.Minute, 40 * time.Minute, 2 * time.Hour} {
		s := service(t)
		s.Clock = off
		cloud := s.Cloud()
		a, found := cloud.Check(t.Context(), pushauth.Account{APIKey: s.Key}, "")
		if off > time.Hour { // it goes on the old way, which doesn't care
			if a.Sealed || !found.Works() || !strings.Contains(pushauth.Explain(found.Encrypted), "clock") {
				t.Errorf("%v: %+v %+v", off, a, found)
			}
			continue
		}
		if !a.Sealed || !found.Works() {
			t.Fatalf("%v: %+v %+v", off, a, found)
		}
		tries := 0
		s.Before = func(http.ResponseWriter, *http.Request) bool { tries++; return false }
		if _, err := cloud.Client(a).VerifyTOTP(t.Context(), email, "123456"); err != nil || tries != 1 {
			t.Errorf("%v: %v after %d tries: it doesn't remember", off, err, tries)
		}
		s.Clock = 0 // somebody sets it right
		if _, err := cloud.Client(a).VerifyTOTP(t.Context(), email, "123456"); err != nil {
			t.Error(err)
		}
	}
	// ProIdentity's word about the time never decides whether its keys count.
	s := service(t)
	s.NewKey(3 * time.Hour)
	if a, found := s.Cloud().Check(t.Context(), pushauth.Account{APIKey: s.Key}, ""); a.Sealed || !errors.Is(found.Encrypted, pushauth.ErrClock) {
		t.Errorf("a key of tomorrow: %+v %+v", a, found)
	}
}

// ProIdentity's keys change every day, and nobody notices. If the new one can't be had, the old one goes on.
func TestNewKeysOfProIdentity(t *testing.T) {
	s := service(t)
	c := s.Cloud().Client(pushauth.Account{APIKey: s.Key}).Sealed()
	ask := func(what string) {
		t.Helper()
		if right, err := c.VerifyTOTP(t.Context(), email, "123456"); err != nil || !right {
			t.Errorf("%s: %v", what, err)
		}
	}
	s.NewKey(-25 * time.Hour) // the day is over, and it is still accepted
	ask("the first one")
	s.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v2/sealed-keys" {
			return false
		}
		w.WriteHeader(503)
		return true
	}
	ask("no new one")
	s.Before = nil
	s.NewKey(0)
	ask("a new one")
}

// The address for new keys hangs. While the present key is valid nobody waits for that, and the new one counts as soon as it comes.
func TestNobodyWaitsForANewKey(t *testing.T) {
	s := service(t)
	c := s.Cloud().Client(pushauth.Account{APIKey: s.Key}).Sealed()
	ask := func(what string) {
		t.Helper()
		begin := time.Now()
		if right, err := c.VerifyTOTP(t.Context(), email, "123456"); err != nil || !right {
			t.Errorf("%s: %v", what, err)
		}
		if took := time.Since(begin); took > 2*time.Second {
			t.Errorf("%s: somebody has waited for %v", what, took)
		}
	}
	s.NewKey(-25 * time.Hour)
	ask("the first one")
	hangs, asked := make(chan struct{}), make(chan struct{}, 100)
	s.Before = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/v2/sealed-keys" {
			asked <- struct{}{}
			<-hangs
		}
		return false
	}
	for range 4 {
		ask("while it hangs")
	}
	<-asked
	close(hangs)
	if len(asked) > 0 {
		t.Errorf("it was asked for %d times more at once", len(asked))
	}
}

// Somebody mistypes the ID of the new pair, and ProIdentity answers that in a way that this server doesn't know. The good pair goes on.
func TestAWrongIDTakesNothingAway(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503} {
		s := service(t)
		cloud := s.Cloud()
		good := pushauth.NewSigner()
		good.ID = "id-1"
		s.Signers = map[string]string{"id-1": good.Public()}
		was := pushauth.Account{APIKey: s.Key, Protection: pushauth.Protection{Sealed: true, Signer: good, Next: pushauth.NewSigner()}}
		s.Wrong, s.WrongStatus = "something_new", status
		now, found := cloud.Check(t.Context(), was, "mistyped")
		if now != was || !found.Works() {
			t.Errorf("%d: %+v %+v", status, now, found)
		}
		// The first pair of all: the field for the right ID is still there.
		was.Signer = pushauth.Signer{}
		if now, _ = cloud.Check(t.Context(), was, "mistyped"); now != was {
			t.Errorf("%d, the first pair: %+v", status, now)
		}
	}
}

// The whole way of signed requests: a pair, its ID, another one, and taking it back.
func TestSignedRequests(t *testing.T) {
	for _, strict := range []bool{false, true} { // what ProIdentity says to a signature that it doesn't ask for
		s := service(t)
		if s.Strict = strict; strict {
			s.Wrong = "unauthorized"
		}
		cloud := s.Cloud()
		a, _ := cloud.Check(t.Context(), pushauth.Account{APIKey: s.Key}, "")
		a.Next = pushauth.NewSigner()
		check := func(id string) (f pushauth.Found) {
			t.Helper()
			a, f = cloud.Check(t.Context(), a, id)
			return f
		}
		works := func(what string, signed bool) {
			t.Helper()
			s.Plain, s.Signed, s.Sealed = nil, nil, nil
			if err := everything(t, s, cloud.Client(a)); err != nil {
				t.Errorf("%s: %v", what, err)
			}
			if len(s.Plain) > 0 || signed != (len(s.Signed) == len(s.Sealed)) || !signed && len(s.Signed) > 0 {
				t.Errorf("%s: %d signed of %d, and without encryption %v", what, len(s.Signed), len(s.Sealed), s.Plain)
			}
		}
		if f := check("id-1"); f.Demanded || a.Signer.ID != "" || a.Next.ID != "" {
			t.Errorf("nobody has entered it at ProIdentity: %+v %+v", a, f)
		}
		works("before", false)

		first := a.Next.Public()
		s.Signers = map[string]string{"id-1": first}
		if err := everything(t, s, cloud.Client(a)); err == nil || !strings.Contains(pushauth.Explain(err), "signed") {
			t.Errorf("ProIdentity demands it now: %v", err)
		}
		select {
		case <-cloud.Changed:
		default:
			t.Error("nobody is told")
		}
		if f := check("another"); f.Works() || !f.Demanded || a.Signer.ID != "" {
			t.Errorf("a wrong ID: %+v %+v", a, f)
		}
		if f := check("id-1"); !f.Works() || !f.Demanded || a.Signer.Public() != first || a.Next.Seed != "" {
			t.Errorf("the right ID: %+v %+v", a, f)
		}
		works("signed", true)
		select {
		case <-cloud.Changed:
			t.Error("a check asks for the next one, without an end")
		default:
		}

		// Something else that is wrong isn't taken for the signature.
		before := a
		s.Address = "203.0.113.77"
		if f := check(""); a != before || f.Works() || !strings.Contains(pushauth.Explain(f.Push), "Allowed addresses") {
			t.Errorf("a wrong address: %+v %+v", a, f)
		}
		s.Address = ""

		// A stolen API key alone is useless.
		if err := everything(t, s, cloud.Client(pushauth.Account{APIKey: s.Key})); err == nil {
			t.Error("the API key alone")
		}
		if err := everything(t, s, cloud.Client(pushauth.Account{APIKey: s.Key, Protection: pushauth.Protection{Sealed: true, Signer: pushauth.Signer{ID: "id-1", Seed: pushauth.NewSigner().Seed}}})); err == nil {
			t.Error("the API key and somebody else's signature")
		}

		// Another pair: the present one counts until ProIdentity takes the new one.
		a.Next = pushauth.NewSigner()
		second := a.Next.Public()
		check("")
		works("while the new one waits", true)
		s.Signers = map[string]string{"id-2": second}
		if f := check("id-2"); !f.Works() || a.Signer.Public() != second {
			t.Errorf("the new pair: %+v %+v", a, f)
		}
		works("the new pair", true)

		// Taken back at ProIdentity. This server notices it by itself, and the same pair can come back.
		s.Signers = nil
		if f := check(""); !f.Works() || f.Demanded || a.Signer.ID != "" || a.Next.Public() != second {
			t.Errorf("taken back: %+v %+v", a, f)
		}
		works("taken back", false)
		s.Signers = map[string]string{"id-2": second}
		if f := check(""); !f.Works() || a.Signer.Public() != second {
			t.Errorf("again: %+v %+v", a, f)
		}
	}
}

// A web filter that lets ordinary requests through and answers the encrypted ones itself: everything goes on as with
// 0.8.0, and the panel names the filter.
func TestAWebFilter(t *testing.T) {
	s := service(t)
	s.Before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v2/sealed" {
			return false
		}
		http.Error(w, "<h1>Blocked</h1>", http.StatusForbidden)
		return true
	}
	cloud := s.Cloud()
	a, f := cloud.Check(t.Context(), pushauth.Account{APIKey: s.Key}, "")
	if a.Sealed || !f.Works() || !strings.Contains(pushauth.Explain(f.Encrypted), "web filter") {
		t.Errorf("%+v %+v", a, f)
	}
	if err := everything(t, s, cloud.Client(a)); err != nil {
		t.Error(err)
	}
}

func TestExplain(t *testing.T) {
	s := service(t)
	s.Address = "203.0.113.77"
	if _, f := s.Cloud().Check(t.Context(), pushauth.Account{APIKey: s.Key}, ""); !strings.Contains(pushauth.Explain(f.Push), "(203.0.113.77)") {
		t.Error(f)
	}
	for code, words := range map[string]string{"client_proof_required": "Your own keys", "api_v2_required": `"Extra"`, "sealed_required": `"Extra"`, "capability_missing": "right", "unknown_thing": "unknown_thing"} {
		status := 403
		if strings.HasPrefix(code, "client") {
			status = 401
		}
		if got := pushauth.Explain(&pushauth.APIError{Status: status, Code: code}); !strings.Contains(got, words) {
			t.Errorf("%s: %s", code, got)
		}
	}
}
