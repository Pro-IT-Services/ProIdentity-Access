package managed

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An account that must finish setup gets 403 setup_required on every call. It
// must come back as SetupRequiredError (not a sign-out, not "unavailable"), with
// the steps the server asked for, and the app's handler must hear about it.
func TestSetupRequiredClassification(t *testing.T) {
	const body = `{"error":"Finish setting up your account first.","code":"setup_required","setup":{"password":false,"two_factor":true,"method":"proidentity"}}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	heard := map[*Client]int{}
	SetSetupRequiredHandler(func(c *Client, _ *SetupRequiredError) { heard[c]++ })
	defer SetSetupRequiredHandler(nil)

	for name, c := range map[string]*Client{"plain": NewClient(ts.URL, "tok"), "encrypted": encryptedClient(t, ts.URL)} {
		_, err := c.ListServers()
		var se *SetupRequiredError
		if !errors.As(err, &se) {
			t.Fatalf("%s: got %T %v, want SetupRequiredError", name, err, err)
		}
		if err.Error() != "setup_required" {
			t.Errorf("%s: Error() = %q", name, err.Error())
		}
		if se.Setup.Password || !se.Setup.TwoFactor || se.Setup.Method != "proidentity" {
			t.Errorf("%s: setup = %+v", name, se.Setup)
		}
		if heard[c] != 1 {
			t.Errorf("%s: handler called %d times, want 1", name, heard[c])
		}
	}
}

// A 403 without the code stays an ordinary API error.
func TestPlain403IsNotSetupRequired(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"server access denied"}`))
	}))
	defer ts.Close()
	_, err := NewClient(ts.URL, "tok").ListServers()
	if IsSetupRequired(err) {
		t.Fatalf("got setup_required for a plain 403")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("got %T %v, want APIError", err, err)
	}
}

// A setup step that returns a token switches the client to it.
func TestSetupStepReplacesToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer old" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"token":"new"}`))
	}))
	defer ts.Close()
	c := NewClient(ts.URL, "old")
	tok, err := c.ConfirmTOTP("123456")
	if err != nil || tok != "new" || c.Token != "new" {
		t.Fatalf("ConfirmTOTP: tok=%q client=%q err=%v", tok, c.Token, err)
	}
}

// Our server's message for a 5xx (ProIdentity unreachable) is kept for display.
func TestUnavailableKeepsServerMessage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"ProIdentity can't be reached right now."}`))
	}))
	defer ts.Close()
	_, err := NewClient(ts.URL, "tok").EnrollProIdentity()
	var u *UnavailableError
	if !errors.As(err, &u) || u.Message != "ProIdentity can't be reached right now." {
		t.Fatalf("got %T %v", err, err)
	}
}
