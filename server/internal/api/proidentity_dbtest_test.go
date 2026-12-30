//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"proidentity/internal/auth"
	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones/standin"
	"proidentity/internal/storagekey"
)

// company is a server with everything that asks ProIdentity. The admin's codes are in the ProIdentity app, anna has
// some of her own, and carl has no second factor yet.
type company struct {
	*harness
	pi               *standin.Service
	boss, anna, carl string
	calls            int
}

// call comes from another address each time, or the limits for one address would count.
func (c *company) call(method, path, user string, body any) (int, string) {
	c.t.Helper()
	c.calls++
	w := c.reply(method, path, user, fmt.Sprintf("198.51.100.%d", c.calls), body)
	return w.Code, w.Body.String()
}

func (c *company) expect(want int, method, path, user string, body any) string {
	c.t.Helper()
	got, resp := c.call(method, path, user, body)
	if got != want {
		c.t.Fatalf("%s %s = %d %s, want %d", method, path, got, resp, want)
	}
	return resp
}

// signIn is a sign-in, with the approval or the code in more.
func (c *company) signIn(name, field, value string) (int, map[string]any) {
	c.t.Helper()
	code, resp := c.call("POST", "/api/v1/auth/login", "", map[string]string{"username": name, "password": "pw", field: value})
	out := map[string]any{}
	_ = json.Unmarshal([]byte(resp), &out)
	return code, out
}

func newCompany(t *testing.T) *company {
	t.Helper()
	c := &company{harness: newHarness(t), pi: standin.New(t)}
	c.pi.Rights = append(c.pi.Rights, "notifications")
	c.boss, c.anna, c.carl = c.pushUser("boss", true, "pw"), c.pushUser("anna", false, "pw"), c.user("carl", false, "pw")
	c.db.MustExec("UPDATE users SET totp_method='proidentity', totp_secret=NULL WHERE id=?", c.boss)
	for _, name := range []string{"boss", "anna", "carl"} {
		c.pi.Person("user-"+name, name+"@example.test")
		c.pi.Codes[name+"@example.test"] = linkedCode
	}
	c.setSettings(map[string]string{storagekey.PushAPIKey: c.pi.Key, "notifications_enabled": "true"})
	c.db.MustExec("INSERT INTO notification_recipients (user_id, created_at) VALUES (?, NOW())", c.boss)
	c.srv.cloud = c.pi.Cloud()
	c.srv.notify.Pace = 0
	return c
}

func (c *company) setSettings(values map[string]string) {
	for k, v := range values {
		c.db.MustExec("INSERT INTO settings (`key`,`value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", k, c.sealSetting(k, v))
	}
}

// watch is what the server does by itself, only faster.
func (c *company) watch() {
	old := checkPause
	checkPause = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.srv.watchProIdentity(ctx) }()
	c.t.Cleanup(func() { cancel(); <-done; checkPause = old })
}

func (c *company) until(what string, ok func(pushauth.Account) bool) {
	c.t.Helper()
	for range 250 {
		if ok(c.srv.pushAccount()) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.t.Fatalf("it doesn't get there: %s", what)
}

// day does everything for which this server asks ProIdentity, and says what didn't work.
func (c *company) day() (broken []string) {
	c.t.Helper()
	resetPushAuthStateForTest()
	must := func(what string, ok bool, said ...any) {
		if !ok {
			broken = append(broken, what)
			c.t.Log(what, said)
		}
	}
	approve := func(id any) string {
		s, _ := id.(string)
		if s != "" {
			c.pi.Answer(s, nil, "approved")
		}
		return s
	}
	_, out := c.signIn("anna", "totp_code", "")
	code, out := c.signIn("anna", "push_auth_request_id", approve(out["push_request_id"]))
	must("sign-in with approval", code == 200 && out["token"] != nil, code, out)

	_, resp := c.call("POST", "/api/v1/auth/push", c.boss, map[string]string{"context": "x"})
	var sent map[string]any
	_ = json.Unmarshal([]byte(resp), &sent)
	code, resp = c.call("POST", "/api/v1/sessions", c.boss, map[string]string{"server_id": "none", "client_public_key": b64(strings.Repeat("k", 32)), "push_auth_request_id": approve(sent["request_id"])})
	must("connecting", code == 500, code, resp) // past the approval there is no such server

	code, out = c.signIn("boss", "totp_code", linkedCode)
	must("a code", code == 200 && out["token"] != nil, code, out)
	linkedUsed.Clear()

	code, resp = c.call("POST", "/api/v1/auth/proidentity/enroll", c.carl, map[string]string{"password": "pw"})
	must("enrolment", code == 200, code, resp)

	n := len(c.pi.Notes)
	code, resp = c.call("POST", "/api/v1/admin/notifications/test", c.boss, nil)
	must("a notice", code == 200 && len(c.pi.Notes) == n+1, code, resp)
	return broken
}

func (c *company) panel(method, path string, body any) (out proIdentityState) {
	c.t.Helper()
	if err := json.Unmarshal([]byte(c.expect(200, method, "/api/v1/admin/settings/proidentity"+path, c.boss, body)), &out); err != nil {
		c.t.Fatal(err)
	}
	return out
}

// After the update everybody signs in as before, whatever protection the key has, and the server finds the second
// encryption by itself.
func TestAnUpdateStopsNobody(t *testing.T) {
	for name, k := range map[string]struct {
		set    func(*standin.Service)
		before bool // it works with 0.8.0
		sealed bool
	}{
		"Standard":                {func(s *standin.Service) { s.Standard = standin.Outside }, true, false},
		"Extra":                   {func(s *standin.Service) {}, true, true},
		"Extra, and nothing else": {func(s *standin.Service) { s.OnlyExtra, s.OnlyV2 = true, true }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCompany(t)
			k.set(c.pi)
			if broken := c.day(); (len(broken) == 0) != k.before {
				t.Fatalf("right after the update: %v", broken)
			}
			c.watch()
			if !k.sealed {
				time.Sleep(200 * time.Millisecond)
				if broken := c.day(); len(broken) > 0 || c.srv.pushAccount().Sealed {
					t.Fatalf("after the check: %v", broken)
				}
				if p := c.panel("GET", "", nil); p.Encryption.State != "off" || !strings.Contains(p.Encryption.Message, `choose "Extra"`) || !p.Push.OK || !p.Notifications.OK {
					t.Errorf("%+v", p)
				}
				c.pi.Change(func() { c.pi.Standard = "" }) // the admin does it, and clicks Test
			}
			if k.sealed {
				c.until("the second encryption", func(a pushauth.Account) bool { return a.Sealed })
			}
			if p := c.panel("POST", "/test", nil); p.Encryption.State != "on" || p.Signed.State != "off" || p.Address.State != "off" || !p.Push.OK {
				t.Errorf("%+v", p)
			}
			c.pi.Change(func() { c.pi.Plain = nil })
			if broken := c.day(); len(broken) > 0 || len(c.pi.Plain) > 0 {
				t.Errorf("encrypted: %v, without it: %v", broken, c.pi.Plain)
			}
			// Nobody in between brings it back.
			c.pi.Change(func() {
				c.pi.Before = func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == "/api/v2/sealed" {
						http.Error(w, `{"code":"not_found"}`, http.StatusNotFound)
						return true
					}
					return false
				}
			})
			if broken := c.day(); len(broken) != 5 || len(c.pi.Plain) > 0 {
				t.Errorf("blocked: %v, without encryption: %v", broken, c.pi.Plain)
			}
			if p := c.panel("GET", "", nil); p.Encryption.State != "problem" || p.Push.OK || len(c.pi.Plain) > 0 {
				t.Errorf("%+v %v", p, c.pi.Plain)
			}
			// Somebody with a code of her own still gets in, and nobody is told that he isn't a member.
			resetPushAuthStateForTest()
			_, out := c.signIn("anna", "totp_code", "")
			if msg, _ := out["push_setup_message"].(string); !strings.Contains(msg, "administrator") && !strings.Contains(msg, "problem") && !strings.Contains(msg, "can't be reached") {
				t.Error(msg)
			}
			if code, _ := c.signIn("anna", "totp_code", mustCode(t, "JBSWY3DPEHPK3PXP")); code != 200 {
				t.Errorf("her own code = %d", code)
			}
		})
	}
}

// The three steps in the panel, and what happens to the pair afterwards.
func TestSignedRequestsInThePanel(t *testing.T) {
	c := newCompany(t)
	proof := func() map[string]string {
		linkedUsed.Clear()
		return map[string]string{"admin_totp_code": linkedCode}
	}
	const key = "/api/v1/admin/settings/proidentity/signing-key"
	c.expect(409, "POST", key, c.boss, proof()) // first the second encryption
	c.panel("GET", "", nil)
	c.expect(401, "POST", key, c.boss, map[string]string{})
	delegate := c.user("delegate", false, "pw")
	c.member(delegate, c.role("settings", auth.PermSystemSettings))
	c.expect(403, "POST", key, delegate, proof())

	// 1. Copy this value.
	var made struct {
		Key string `json:"signing_key"`
	}
	_ = json.Unmarshal([]byte(c.expect(200, "POST", key, c.boss, proof())), &made)
	if len(made.Key) != 43 || c.panel("GET", "", nil).SigningKey != made.Key {
		t.Fatalf("%q", made.Key)
	}
	if resp := c.expect(200, "GET", "/api/v1/admin/settings/proidentity", delegate, nil); strings.Contains(resp, made.Key) {
		t.Error("a delegate sees it")
	}
	c.expect(403, "POST", "/api/v1/admin/settings/proidentity/test", delegate, map[string]string{"signing_key_id": "x"})
	if p := c.panel("POST", "/test", map[string]string{"signing_key_id": "k-7"}); p.Said.OK || !strings.Contains(p.Said.Message, "step 1") || p.Signed.State != "off" {
		t.Errorf("too early: %+v", p)
	}
	if broken := c.day(); len(broken) > 0 {
		t.Errorf("while it waits: %v", broken)
	}

	// 2. Paste it at ProIdentity. 3. Put its ID here. In between ProIdentity takes nothing from here, also no code of the
	// admin, so the third step asks for none.
	c.pi.Change(func() { c.pi.Signers = map[string]string{"k-7": made.Key} })
	if broken := c.day(); len(broken) != 5 {
		t.Errorf("between the steps: %v", broken)
	}
	if p := c.panel("POST", "/test", map[string]string{"signing_key_id": "k-8"}); p.Said.OK || p.Signed.State != "problem" || p.Encryption.State != "on" {
		t.Errorf("a wrong ID: %+v", p)
	}
	if p := c.panel("POST", "/test", map[string]string{"signing_key_id": " k-7 "}); !p.Said.OK || !strings.Contains(p.Said.Message, "Now you can switch on") || p.Signed.State != "on" || p.SigningKey != "" {
		t.Errorf("the right ID: %+v", p)
	}
	c.pi.Change(func() { c.pi.OnlyExtra, c.pi.OnlyV2, c.pi.Plain, c.pi.Signed, c.pi.Sealed = true, true, nil, nil, nil })
	if broken := c.day(); len(broken) > 0 || len(c.pi.Plain) > 0 || len(c.pi.Signed) != len(c.pi.Sealed) {
		t.Errorf("signed: %v, %d of %d", broken, len(c.pi.Signed), len(c.pi.Sealed))
	}

	// The private half stands nowhere in readable form.
	a, stored := c.srv.pushAccount(), ""
	if err := c.db.Get(&stored, "SELECT `value` FROM settings WHERE `key`=?", storagekey.PushProtection); err != nil || strings.Contains(stored, a.Signer.Seed) || a.Signer.Seed == "" {
		t.Error(err, stored)
	}
	for _, resp := range []string{c.expect(200, "GET", "/api/v1/admin/settings", c.boss, nil), c.expect(200, "GET", "/api/v1/admin/settings/proidentity", c.boss, nil)} {
		if strings.Contains(resp, a.Signer.Seed) || strings.Contains(resp, storagekey.PushProtection) {
			t.Error("the panel gets it:", resp)
		}
	}

	// A backup from before the pair, on this server or on another one with the same API key: ProIdentity refuses it and
	// the server says why. Without the entry at ProIdentity it goes on by itself.
	c.db.MustExec("DELETE FROM settings WHERE `key`=?", storagekey.PushProtection)
	c.panel("GET", "", nil)
	if broken := c.day(); len(broken) != 5 {
		t.Errorf("a server without the pair: %v", broken)
	}
	var why string
	_ = c.db.Get(&why, "SELECT error_message FROM audit_logs WHERE action='auth.push.create_failed' ORDER BY id DESC LIMIT 1")
	if p := c.panel("GET", "", nil); p.Signed.State != "problem" || !strings.Contains(p.Signed.Message, "Your own keys") || !strings.Contains(why, "signed") {
		t.Errorf("%+v %q", p, why)
	}
	if code, _ := c.signIn("anna", "totp_code", mustCode(t, "JBSWY3DPEHPK3PXP")); code != 200 {
		t.Errorf("her own code = %d", code)
	}
	c.setSettings(map[string]string{storagekey.PushProtection: stored}) // the backup from today
	c.db.MustExec("UPDATE settings SET `value`=? WHERE `key`=?", stored, storagekey.PushProtection)
	if broken := c.day(); len(broken) > 0 {
		t.Errorf("a server from today's backup: %v", broken)
	}
	c.watch()
	c.pi.Change(func() { c.pi.Signers, c.pi.Strict, c.pi.Wrong = nil, true, "unauthorized" })
	c.day() // the first request notices it
	c.until("without signatures", func(a pushauth.Account) bool { return a.Signer.ID == "" })
	if broken := c.day(); len(broken) > 0 {
		t.Errorf("taken back: %v", broken)
	}
}

// Another API key begins anew, also if the one before was only used encrypted.
func TestAnotherAPIKey(t *testing.T) {
	c := newCompany(t)
	c.srv.StartBackground(t.Context()) // as the server itself starts it
	c.until("the second encryption", func(a pushauth.Account) bool { return a.Sealed })
	linkedUsed.Clear()
	c.pi.Change(func() { c.pi.Standard = standin.Inside })
	c.pi.Change(func() { c.pi.Key = "pi_live_second" })
	old := c.srv.pushAccount()
	c.setSettings(map[string]string{storagekey.PushAPIKey: "pi_live_second"})
	if a := c.srv.pushAccount(); a.Sealed || a.APIKey == old.APIKey {
		t.Errorf("%+v", a)
	}
	if broken := c.day(); len(broken) > 0 {
		t.Errorf("the new one on Standard: %v", broken)
	}
	c.pi.Change(func() { c.pi.Standard = "" })
	if p := c.panel("GET", "", nil); p.Encryption.State != "on" {
		t.Errorf("%+v", p)
	}
	// What can't be read isn't guessed: no request goes out, and the next check begins anew.
	c.db.MustExec("UPDATE settings SET `value`='broken' WHERE `key`=?", storagekey.PushProtection)
	if c.srv.pushAuthClient() != nil {
		t.Error("a request without knowing how")
	}
	if p := c.panel("GET", "", nil); p.Encryption.State != "on" || c.srv.pushAuthClient() == nil {
		t.Errorf("%+v", p)
	}
}

// ProIdentity takes its time or is away: nobody waits longer than before, and a code of one's own works.
func TestASlowProIdentityWithEncryption(t *testing.T) {
	c := newCompany(t)
	c.panel("GET", "", nil)
	old := answerLimit
	answerLimit = 300 * time.Millisecond
	t.Cleanup(func() { answerLimit = old })
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	c.pi.Change(func() {
		c.pi.Before = func(_ http.ResponseWriter, r *http.Request) bool {
			select {
			case <-stop:
			case <-time.After(3 * time.Second):
			}
			return false
		}
	})
	resetPushAuthStateForTest()
	begin := time.Now()
	code, out := c.signIn("anna", "totp_code", "")
	if took := time.Since(begin); code != 200 || out["push_request_id"] != nil || took > 2*time.Second {
		t.Errorf("%d %v after %v", code, out, took)
	}
	if code, _ := c.signIn("anna", "totp_code", mustCode(t, "JBSWY3DPEHPK3PXP")); code != 200 {
		t.Errorf("her own code = %d", code)
	}
}
