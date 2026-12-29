//go:build dbtest && remote

package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"proidentity/internal/remotehook"
)

// What remote management gets to know about the 6-digit codes. How many wrong ones somebody has, and whether this phone counts there, it decides itself.
func TestCodesForRemoteManagement(t *testing.T) {
	h := newHarness(t)
	defer func(before int64) { startStep = before }(startStep)
	now := func() int64 { return time.Now().Unix() / 30 }
	code := func(secret string, step int64) string {
		c, err := totp.GenerateCode(secret, time.Unix(step*30, 0))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	r, anna := h.srv.RemoteCodes(), h.user("anna", true, "anna-password")
	is := func(what string, want remotehook.Verdict, which, code string) {
		t.Helper()
		if got, err := r.Check(anna, which, code); got != want || err != nil {
			t.Errorf("%s: %d %v, want %d", what, got, err, want)
		}
	}
	which := func() string {
		t.Helper()
		w, err := r.Which(anna)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if w := which(); w != "" {
		t.Error("a second factor that isn't there:", w)
	}
	enrol := func(secret string) {
		h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=?, setup_complete=1 WHERE id=?", h.sealTOTP(anna, secret), anna)
	}
	enrol(confirmSecret)
	first := which()
	if left := 30 - time.Now().Unix()%30; left < 5 { // the steps below belong together
		time.Sleep(time.Duration(left+1) * time.Second)
	}

	startStep = now()
	for step := now() - 1; step <= now()+1; step++ { // perhaps the server before this one has taken it
		is("a code of the first minute", remotehook.CodeUsed, first, code(confirmSecret, step))
	}
	startStep = now() - 10
	is("a wrong code", remotehook.CodeWrong, first, code("KRSXG5CTMVRXEZLU", now()))
	is("a code of another second factor", remotehook.CodeOther, "another", code(confirmSecret, now()))
	is("a right code", remotehook.CodeRight, first, code(confirmSecret, now()))
	is("the same once more", remotehook.CodeUsed, first, code(confirmSecret, now()))
	if status, _ := signIn(h, map[string]string{"username": "anna", "password": "anna-password", "totp_code": code(confirmSecret, now())}); status == http.StatusOK {
		t.Error("a code that has opened a connection signs somebody in")
	}
	if status, m := signIn(h, map[string]string{"username": "anna", "password": "anna-password", "totp_code": code(confirmSecret, now()+1)}); status != http.StatusOK {
		t.Fatal(status, m)
	}
	is("a code that has signed somebody in", remotehook.CodeUsed, first, code(confirmSecret, now()+1))

	enrol("KRSXG5CTMVRXEZLU") // a new phone
	if which() == first {
		t.Error("another phone looks like the one before")
	}
	is("a code of the new phone", remotehook.CodeOther, first, code("KRSXG5CTMVRXEZLU", now()))
	if err := r.Reset(anna); err != nil || which() != "" {
		t.Error("it is still there after root has reset it:", err)
	}
}

// With ProIdentity its app has the codes. Signing in needs most of the checks that it allows our server.
func TestCodesOfProIdentityForRemoteManagement(t *testing.T) {
	h := newHarness(t)
	cloud := newFakeCloud(t)
	anna, r := h.linkedUser(cloud, "anna", true, "anna-password"), h.srv.RemoteCodes()
	linkedUsed.Delete(anna)
	which, err := r.Which(anna)
	if err != nil || which == "" {
		t.Fatal(which, err)
	}
	for i, x := range []struct {
		code string
		want remotehook.Verdict
	}{{"111111", remotehook.CodeWrong}, {linkedCode, remotehook.CodeRight}, {linkedCode, remotehook.CodeUsed}, {"111111", remotehook.CodeWrong}, {"111111", remotehook.CodeWrong}} {
		if got, err := r.Check(anna, which, x.code); got != x.want || err != nil {
			t.Errorf("%d: %d %v, want %d", i, got, err, x.want)
		}
	}
	cloud.answer(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusBadGateway); return true })
	if _, err := r.Check(anna, which, "222222"); err == nil {
		t.Error("no answer of ProIdentity is a wrong code")
	}
	if got, err := r.Check(anna, which, "333333"); got != remotehook.CodeBusy || err != nil {
		t.Error("too many checks in a minute:", got, err)
	}

	// With another API key another organisation could answer for the same email address. Without one nobody can say anything.
	set := func(key string) {
		h.db.MustExec("UPDATE settings SET value=? WHERE `key`='push_auth_api_key'", h.sealSetting("push_auth_api_key", key))
	}
	set("pi_live_other")
	if now, err := r.Which(anna); err != nil || now == "" || now == which {
		t.Error("another ProIdentity key counts like the one before:", now == which, err)
	}
	if got, err := r.Check(anna, which, linkedCode); got != remotehook.CodeOther || err != nil {
		t.Error("a code of another organisation:", got, err)
	}
	h.db.MustExec("DELETE FROM settings WHERE `key`='push_auth_api_key'")
	if now, err := r.Which(anna); err == nil {
		t.Error("without a key:", now)
	}
}
