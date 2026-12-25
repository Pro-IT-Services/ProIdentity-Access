package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"wg-client/internal/managed"
)

func TestCheckServerReportsOutageAndRecovery(t *testing.T) {
	var answer atomic.Value
	answer.Store(`200`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch answer.Load() {
		case "502":
			w.WriteHeader(502)
			_, _ = w.Write([]byte("<html>Bad Gateway</html>"))
		case "400":
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"bad request"}`))
		default:
			if strings.HasSuffix(r.URL.Path, "/auth/me") {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer ts.Close()

	a := &App{mSettings: &managed.Settings{ServerURL: ts.URL}, mUserConfigs: map[string]string{}, pollKick: make(chan struct{}, 1)}
	mc := managed.NewClient(ts.URL, "tok")
	a.mClient = mc
	ctx := context.Background()
	fails := 0
	check := func() bool {
		t.Helper()
		_, stop := a.checkServer(ctx, mc, &fails)
		if stop {
			t.Fatal("the check stopped; only the end of the session may stop it")
		}
		return a.ManagedServerStatus().Reachable
	}

	if !check() {
		t.Fatal("reported down while the server answers")
	}

	answer.Store("502")
	next, _ := a.checkServer(ctx, mc, &fails)
	if !a.ManagedServerStatus().Reachable {
		t.Fatal("one failed check must not warn yet")
	}
	if next != pollRetryEvery {
		t.Fatalf("after one failure the next check is in %v, want %v", next, pollRetryEvery)
	}
	if check() {
		t.Fatal("two failed checks must report the server as down")
	}
	st := a.ManagedServerStatus()
	if st.HTTPStatus != 502 || st.DownSince == 0 || st.Host == "" {
		t.Fatalf("status = %+v", st)
	}
	firstDown := st.DownSince
	if check() || a.ManagedServerStatus().DownSince != firstDown {
		t.Fatal("staying down must keep the original time")
	}

	// Any real answer from the server proves it is up.
	answer.Store("400")
	if !check() {
		t.Fatal("still down after the server answered")
	}

	answer.Store("502")
	check()
	check()
	answer.Store("200")
	if !check() {
		t.Fatal("still down after recovery")
	}
	if st := a.ManagedServerStatus(); st.DownSince != 0 || st.HTTPStatus != 0 {
		t.Fatalf("recovered status = %+v", st)
	}
}

func TestKeepaliveEndsSessionOnlyOnServerAnswer(t *testing.T) {
	ends := map[string]error{
		"session gone": &managed.APIError{Status: 404, Message: "session not found"},
	}
	keeps := map[string]error{
		"no connection":  &managed.UnavailableError{Err: errors.New("dial tcp: timeout")},
		"bad gateway":    &managed.UnavailableError{Status: 502},
		"server failure": &managed.UnavailableError{Status: 500},
		"other refusal":  &managed.APIError{Status: 429, Message: "too many requests"},
	}
	for name, err := range ends {
		if !keepaliveEndsSession(err) {
			t.Errorf("%s: tunnel kept", name)
		}
	}
	for name, err := range keeps {
		if keepaliveEndsSession(err) {
			t.Errorf("%s: tunnel torn down", name)
		}
	}
}

func TestFriendlyServerErr(t *testing.T) {
	url := "https://vpn.example.test"
	if got := friendlyServerErr(&managed.UnavailableError{Err: errors.New("dial tcp 10.0.0.1:443: i/o timeout")}, url).Error(); !strings.Contains(got, "vpn.example.test") || strings.Contains(got, "dial tcp") {
		t.Fatalf("no connection: %q", got)
	}
	if got := friendlyServerErr(&managed.UnavailableError{Status: 503}, url).Error(); !strings.Contains(got, "vpn.example.test") || !strings.Contains(got, "503") {
		t.Fatalf("server problem: %q", got)
	}
	other := errors.New("invalid 2FA code")
	if friendlyServerErr(other, url) != other {
		t.Fatal("other errors must pass through unchanged")
	}
	// Its own reason tells more than the status, but not the text that stands in
	// for an internal error.
	reason := "ProIdentity can't be reached right now. Try again in a few minutes."
	if got := friendlyServerErr(&managed.UnavailableError{Status: 502, Message: reason}, url).Error(); got != reason {
		t.Fatalf("the server's reason: %q", got)
	}
	if got := friendlyServerErr(&managed.UnavailableError{Status: 500, Message: "internal server error"}, url).Error(); !strings.Contains(got, "vpn.example.test") {
		t.Fatalf("internal error: %q", got)
	}
}

// answeringApp is signed in to a server that gives the same answer to everything.
func answeringApp(t *testing.T, status int, body string) *App {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	a, _ := sleepApp(t, 0)
	delete(a.mSessions, "srv") // or signing out would have to end it
	a.mSettings.ServerURL = ts.URL
	a.mClient = managed.NewClient(ts.URL, "tok")
	return a
}

// Why no approval request was sent, or why the account can't be set up right now:
// the server's own words.
func TestServersReasonIsShown(t *testing.T) {
	for status, reason := range map[int]string{
		502: "ProIdentity can't be reached right now. Try again in a few minutes.",
		429: "Approval requests for this account were denied on the phone, so no new one is sent for 15 minutes.",
	} {
		a := answeringApp(t, status, `{"error":"`+reason+`"}`)
		if _, err := a.ManagedCreatePushAuth("Connect"); err == nil || err.Error() != reason {
			t.Errorf("approval request, HTTP %d: %v", status, err)
		}
		if _, err := a.ManagedSetupEnrollProIdentity(); err == nil || err.Error() != reason {
			t.Errorf("account setup, HTTP %d: %v", status, err)
		}
	}
	a := answeringApp(t, 500, `{"error":"internal server error"}`)
	if _, err := a.ManagedSetupEnrollProIdentity(); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("account setup, internal error: %v", err)
	}
}

func TestPollPushAuth(t *testing.T) {
	// The server forgets a request when its time is over.
	a := answeringApp(t, 404, `{"error":"push auth request not found"}`)
	if st, err := a.ManagedPollPushAuth("p1"); err != nil || st != "expired" {
		t.Errorf("request gone: %q, %v, want expired", st, err)
	}
	a.mClient = nil // while signing in
	if st, err := a.ManagedPollPushAuth("p1"); err != nil || st != "expired" {
		t.Errorf("request gone while signing in: %q, %v, want expired", st, err)
	}
	// These say nothing about the request.
	for status, body := range map[int]string{404: "<html>not found</html>", 502: `{"error":"internal server error"}`} {
		if st, err := answeringApp(t, status, body).ManagedPollPushAuth("p1"); err == nil {
			t.Errorf("HTTP %d %s: %q, want an error", status, body, st)
		}
	}
	// lib/pushApproval.ts knows by this text that the sign-in is over.
	if _, err := answeringApp(t, 401, `{"error":"invalid token"}`).ManagedPollPushAuth("p1"); err == nil || err.Error() != "auth invalid" {
		t.Errorf("sign-in over: %v", err)
	}
}

func TestServerErrorTextsInEveryLanguage(t *testing.T) {
	for _, key := range []string{"err.serverUnreachable", "err.serverProblem"} {
		for _, lang := range []string{langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES} {
			got := trIn(lang, key)
			if got == key || !strings.Contains(got, "{host}") {
				t.Errorf("%s in %s: %q", key, lang, got)
			}
		}
	}
}
