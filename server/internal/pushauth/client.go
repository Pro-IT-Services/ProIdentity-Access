// Package pushauth talks to ProIdentity Cloud, for everything on this server: approvals of sign-ins and connections,
// codes, company notifications, and (through internal/remote/phones) the signed approvals of remote management.
//
// There is one way for all of it (cloud.go): API v2 with a second encryption, and signed if the admin has set that
// up. Only a key for which ProIdentity has never taken this goes the way of version 0.8.0, API v1 (account.go).
package pushauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client asks ProIdentity with one API key, in one way that never changes.
type Client struct {
	cloud  *Cloud
	apiKey string
	signer Signer
	plain  bool // API v1, without the second encryption
	known  bool // ProIdentity has answered encrypted with this key before (Protection.Sealed)
	asks   bool // it only tries which way works, so nobody has to be told (Changed)
}

// Client is for one account as it counts now.
func (c *Cloud) Client(a Account) *Client {
	return &Client{cloud: c, apiKey: a.APIKey, signer: a.Signer, plain: !a.Sealed, known: a.Sealed}
}

// Sealed never goes the old way, whatever is known about the key.
func (c *Client) Sealed() *Client {
	x := *c
	x.plain = false
	return &x
}

// Same says whether both ask with the same API key.
func (c *Client) Same(o *Client) bool { return c != nil && o != nil && c.apiKey == o.apiKey }

type AuthRequest struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	ExpiresAt int64  `json:"expires_at"`
}

type AuthStatus struct {
	// Status is pending, approved, denied or expired.
	Status      string `json:"status"`
	RespondedAt *int64 `json:"responded_at,omitempty"`
	// TOTPVerified: the approval carried a code from the authenticator linked to
	// this provider.
	TOTPVerified bool `json:"totp_verified"`
}

// APIError is a refusal from ProIdentity Cloud.
type APIError struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	Unknown []string          `json:"unknown,omitempty"`
	Status  int               `json:"-"`
	// RetryAfter is how long to wait, when the service said so.
	RetryAfter time.Duration `json:"-"`
	// ServerTime comes with "sealed_clock".
	ServerTime int64 `json:"server_time"`
	// Sealed: it came encrypted, so it is from ProIdentity itself. Any other one can be forged on the way.
	Sealed bool `json:"-"`
}

// Error goes into our log, so what ProIdentity says stands there in quotation marks and is cut.
func (e *APIError) Error() string {
	return fmt.Sprintf("ProIdentity: %d %.200q: %.200q", e.Status, e.Code, e.Message)
}

func refusal(a answer) *APIError {
	e := &APIError{}
	_ = json.Unmarshal(a.body, e)
	e.Status = a.status
	if secs, err := strconv.Atoi(a.wait); err == nil && secs > 0 {
		e.RetryAfter = min(time.Duration(secs)*time.Second, maxRetryAfter)
	}
	return e
}

// AsAPIError returns the refusal behind err, if it is one.
func AsAPIError(err error) (*APIError, bool) {
	var apiErr *APIError
	ok := errors.As(err, &apiErr)
	return apiErr, ok
}

// defaultRetryAfter is the wait after a 429 that doesn't name one, and
// maxRetryAfter the longest one that is believed.
const (
	defaultRetryAfter = 15 * time.Second
	maxRetryAfter     = 10 * time.Minute
)

// RateLimited reports whether err is "too many requests", and how long to wait.
func RateLimited(err error) (time.Duration, bool) {
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.Status != http.StatusTooManyRequests {
		return 0, false
	}
	switch {
	case apiErr.RetryAfter <= 0:
		return defaultRetryAfter, true
	case apiErr.RetryAfter > maxRetryAfter:
		return maxRetryAfter, true
	}
	return apiErr.RetryAfter, true
}

// Call sends one request. The path is the one behind /api/v1 or /api/v2. Any 2xx is success and is read into out;
// anything else is an *APIError.
func (c *Client) Call(ctx context.Context, method, path string, in, out any) error {
	_, err := c.do(ctx, method, path, in, out)
	return err
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) (a answer, err error) {
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return a, err
		}
	}
	if c.plain {
		a, err = c.cloud.plain(ctx, c.apiKey, method, path, body)
	} else {
		a, err = c.cloud.sealed(ctx, c.apiKey, c.signer, method, path, body)
		if no, ok := AsAPIError(err); ok {
			err = c.open(no)
		}
	}
	if err != nil {
		return a, err
	}
	if a.status < 200 || a.status > 299 {
		no := refusal(a)
		no.Sealed = !c.plain
		if otherWay(no) && !c.asks {
			select {
			case c.cloud.Changed <- struct{}{}:
			default:
			}
		}
		return a, no
	}
	if out != nil {
		if err := json.Unmarshal(a.body, out); err != nil {
			return a, fmt.Errorf("unreadable reply: %w", err)
		}
	}
	return a, nil
}

// open is what a refusal counts for that came without the second encryption, so anybody in between may have written it.
// "Later" (429 and 5xx) counts, but not its words. Any other one counts only as long as ProIdentity has never answered
// encrypted with this key: then its code may say that the key isn't on "Extra".
func (c *Client) open(no *APIError) error {
	switch {
	case no.Status == http.StatusTooManyRequests || no.Status >= 500:
		return &APIError{Status: no.Status, RetryAfter: no.RetryAfter}
	case c.known || no.Code == "" && no.Status != http.StatusRequestEntityTooLarge: // ProIdentity names a code, a web filter doesn't
		return fmt.Errorf("%w (HTTP %d %.60q)", ErrUnsealed, no.Status, no.Code)
	case no.Status == http.StatusNotFound: // it says nothing about a person or a request
		no.Status = http.StatusBadGateway
	}
	return no
}

// otherWay says whether ProIdentity may be refusing the way of a request, not what it asks for. Its documentation names
// the code for a missing signature, but not the one for a signature that it doesn't know any more.
func otherWay(e *APIError) bool {
	return e.Status == http.StatusUnauthorized || e.Code == "api_v2_required" || e.Code == "sealed_required"
}

// asksProof says whether ProIdentity wants a signature.
func asksProof(e *APIError) bool {
	return e.Status == http.StatusUnauthorized && strings.HasPrefix(e.Code, "client_proof")
}

// CreateAuthRequest sends an approval request to the person's phone. It is
// only ever called for that person's own sign-in or connection. A request
// expires two minutes after it is made.
//
// There is deliberately no "provision user" call: the API can only create an
// account by creating an approval request, which pushes to everyone already
// enrolled. Instead displayName lets ProIdentity Cloud create the account on
// the person's first real request (see NeedsSetup).
func (c *Client) CreateAuthRequest(ctx context.Context, email, displayName, title, detail, clientIP string) (*AuthRequest, error) {
	payload := map[string]any{
		"user_email":     email,
		"context_title":  title,
		"context_detail": detail,
		"client_ip":      clientIP,
	}
	if displayName != "" {
		payload["display_name"] = displayName
	}
	var out AuthRequest
	a, err := c.do(ctx, http.MethodPost, "/sp/auth-requests", payload, &out)
	if err != nil {
		return nil, fmt.Errorf("push auth request: %w", err)
	}
	if out.RequestID == "" {
		// 202 with a code instead of a request: the account was just created.
		apiErr := refusal(a)
		if apiErr.Code != "" || apiErr.Message != "" {
			return nil, apiErr
		}
		return nil, errors.New("push auth response missing request_id")
	}
	return &out, nil
}

// NeedsSetup reports the answer for a person whose account was just created:
// no request was made and nothing reached a phone.
func NeedsSetup(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.Code == "user_created_needs_setup"
}

func (c *Client) PollStatus(ctx context.Context, requestID string) (*AuthStatus, error) {
	var out AuthStatus
	if err := c.Call(ctx, http.MethodGet, "/sp/auth-requests/"+url.PathEscape(requestID), nil, &out); err != nil {
		return nil, fmt.Errorf("poll push auth: %w", err)
	}
	return &out, nil
}

// IsMember reports whether email belongs to a member of the key's organisation.
// It asks for an authenticator enrolment, which ProIdentity answers without
// storing anything or contacting the person, and which refuses non-members.
// background: nobody is waiting for the answer, see enrolTurns.
func (c *Client) IsMember(ctx context.Context, email string, background bool) (bool, error) {
	err := c.enrolment(ctx, background, map[string]string{"user_email": email}, nil)
	if err == nil {
		return true, nil
	}
	// Only the API's own "no such person" counts. Anything else, such as a
	// missing route, is an error: treating it as "not a member" would send the
	// account-creating request to someone who may already have the app.
	if apiErr, ok := AsAPIError(err); ok && apiErr.Status == http.StatusNotFound && apiErr.Code == "not_found" {
		return false, nil
	}
	return false, err
}

// Enrollment is what the ProIdentity app scans to link its authenticator to
// this server. ProIdentity keeps nothing until the phone has scanned it.
type Enrollment struct {
	OTPAuthURL string `json:"otpauth_url"`
	QRDataURL  string `json:"qr_data_url"`
}

// Enroll asks for an authenticator enrolment for a member of the organisation.
func (c *Client) Enroll(ctx context.Context, email, issuer, accountName string) (*Enrollment, error) {
	var out Enrollment
	err := c.enrolment(ctx, false, map[string]string{"user_email": email, "issuer": issuer, "account_name": accountName}, &out)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(out.OTPAuthURL, "otpauth://") || !strings.HasPrefix(out.QRDataURL, "data:image/png;base64,") {
		return nil, fmt.Errorf("unexpected enrolment from ProIdentity")
	}
	return &out, nil
}

// VerifyTOTP checks a code from the authenticator linked in the ProIdentity
// app. ProIdentity refuses a code used before within its window.
func (c *Client) VerifyTOTP(ctx context.Context, email, code string) (bool, error) {
	var out struct {
		Verified bool `json:"verified"`
	}
	if err := c.Call(ctx, http.MethodPost, "/sp/verify-totp",
		map[string]string{"user_email": email, "code": code}, &out); err != nil {
		return false, err
	}
	return out.Verified, nil
}

// Notification is a message to the ProIdentity app inbox of its recipients.
type Notification struct {
	Title          string                 `json:"title"`
	Body           string                 `json:"body,omitempty"`
	Priority       string                 `json:"priority,omitempty"`
	Category       string                 `json:"category,omitempty"`
	Sender         string                 `json:"sender,omitempty"`
	Links          []NotificationLink     `json:"links,omitempty"`
	Recipients     NotificationRecipients `json:"recipients"`
	IdempotencyKey string                 `json:"idempotency_key,omitempty"`
}

type NotificationLink struct {
	Label string `json:"label,omitempty"`
	URL   string `json:"url"`
}

type NotificationRecipients struct {
	Users []string `json:"users"`
}

type NotificationResult struct {
	ID         string   `json:"id"`
	Recipients int      `json:"recipients"`
	Unknown    []string `json:"unknown"`
}

func (c *Client) SendNotification(ctx context.Context, n Notification) (*NotificationResult, error) {
	var out NotificationResult
	if err := c.Call(ctx, http.MethodPost, "/sp/notifications", n, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
