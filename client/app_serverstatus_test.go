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
