package managed

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The app signs a user out only on ErrAuthInvalid and wipes the device only on
// ErrDeviceRevoked, so nothing but the server's explicit answer may produce them.
func TestErrorClassification(t *testing.T) {
	const htmlPage = "<html><body>Bad Gateway</body></html>"
	cases := []struct {
		name   string
		status int
		body   string
		check  func(error) bool
		want   string
	}{
		{"expired token", 401, `{"error":"invalid token"}`, isAuthInvalid, "auth invalid"},
		{"disabled user", 401, `{"error":"user disabled"}`, isAuthInvalid, "auth invalid"},
		{"revoked device", 401, `{"error":"device revoked"}`, isRevoked, "device revoked"},
		{"unknown device", 401, `{"error":"unknown device"}`, isRevoked, "device revoked"},
		{"wrong 2FA code", 401, `{"error":"invalid 2FA code"}`, isAPIError, "api error"},
		{"no access to server", 403, `{"error":"server access denied"}`, isAPIError, "api error"},
		{"session gone", 404, `{"error":"session not found"}`, isAPIError, "api error"},
		{"locked out", 429, `{"error":"too many failed attempts"}`, isAPIError, "api error"},
		{"proxy 401 page", 401, htmlPage, IsUnavailable, "unavailable"},
		{"proxy 403 page", 403, htmlPage, IsUnavailable, "unavailable"},
		{"proxy 404 page", 404, htmlPage, IsUnavailable, "unavailable"},
		{"bad gateway", 502, htmlPage, IsUnavailable, "unavailable"},
		{"server failure with JSON", 500, `{"error":"internal server error"}`, IsUnavailable, "unavailable"},
		{"database down", 503, `{"error":"internal server error"}`, IsUnavailable, "unavailable"},
		{"captive portal", 200, htmlPage, IsUnavailable, "unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()

			if _, err := NewClient(ts.URL, "tok").CheckAuth(); !tc.check(err) {
				t.Errorf("plain client: got %T %v, want %s", err, err, tc.want)
			}
			// The same answers through the encrypted client, as a registered
			// device sees them: a proxy's page or a plain error can't be decrypted.
			if _, err := encryptedClient(t, ts.URL).CheckAuth(); !tc.check(err) {
				t.Errorf("encrypted client: got %T %v, want %s", err, err, tc.want)
			}
		})
	}
}

func TestDeadServerIsUnavailable(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	url := ts.URL
	ts.Close()

	_, err := NewClient(url, "tok").CheckAuth()
	var u *UnavailableError
	if !errors.As(err, &u) || u.Status != 0 {
		t.Fatalf("got %T %v, want UnavailableError with no status", err, err)
	}
	if _, err := NewClient(url, "").GetInfo(); !IsUnavailable(err) {
		t.Fatalf("GetInfo: got %T %v, want UnavailableError", err, err)
	}
}

// A User-Agent of Go-http-client gets the client's address banned by the
// proxy's fail2ban rule, which then looks exactly like a server outage.
func TestEveryRequestSendsOurUserAgent(t *testing.T) {
	var agents []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	c := NewClient(ts.URL, "tok")
	if _, err := c.GetInfo(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CheckAuth(); err != nil {
		t.Fatal(err)
	}
	for _, ua := range agents {
		if ua != "ProIdentity-Access" {
			t.Fatalf("User-Agent = %q", ua)
		}
	}
}

func encryptedClient(t *testing.T, url string) *Client {
	t.Helper()
	priv, _, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, serverPub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewEncryptedClient(url, "tok", "device-1", priv, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func isAuthInvalid(err error) bool { return errors.Is(err, ErrAuthInvalid) }
func isRevoked(err error) bool     { return errors.Is(err, ErrDeviceRevoked) }
func isAPIError(err error) bool {
	var a *APIError
	return errors.As(err, &a)
}
