// Package pushauth talks to ProIdentity Cloud: sign-in approvals
// (/api/v1/sp/auth-requests) and company notifications
// (/api/v1/sp/notifications), both with the organisation's API key.
package pushauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const baseURL = "https://verify.proidentity.cloud"

// maxResponseBytes bounds what a reply may make this server hold.
const maxResponseBytes = 1 << 20

type Client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	enrolments *enrolTurns
}

func NewClient(apiKey string) *Client {
	return NewClientWithBaseURL(apiKey, baseURL, nil)
}

func NewClientWithBaseURL(apiKey, url string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			// The API doesn't redirect, and the key must not follow one elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if url == "" {
		url = baseURL
	}
	return &Client{
		apiKey:     apiKey,
		baseURL:    url,
		httpClient: httpClient,
		enrolments: enrolTurnsAt(url),
	}
}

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
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return fmt.Sprintf("ProIdentity API error: status %d", e.Status)
}

// ErrNoAnswer means that nothing usable came back: ProIdentity can't be reached,
// or didn't answer in time. Whether it got the request is not known.
var ErrNoAnswer = errors.New("no answer from ProIdentity")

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

// do sends one call. Any 2xx is success and decodes into out; anything else is
// an *APIError.
func (c *Client) do(ctx context.Context, method, path string, payload, out any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-API-Key", c.apiKey)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{}
		_ = json.Unmarshal(data, apiErr)
		apiErr.Status = resp.StatusCode
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			apiErr.RetryAfter = time.Duration(secs) * time.Second
		}
		return resp.StatusCode, data, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, data, fmt.Errorf("unreadable reply: %w", err)
		}
	}
	return resp.StatusCode, data, nil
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
	status, data, err := c.do(ctx, http.MethodPost, "/api/v1/sp/auth-requests", payload, &out)
	if err != nil {
		return nil, fmt.Errorf("push auth request: %w", err)
	}
	if out.RequestID == "" {
		// 202 with a code instead of a request: the account was just created.
		apiErr := &APIError{}
		_ = json.Unmarshal(data, apiErr)
		apiErr.Status = status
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
	if _, _, err := c.do(ctx, http.MethodGet, "/api/v1/sp/auth-requests/"+url.PathEscape(requestID), nil, &out); err != nil {
		return nil, fmt.Errorf("poll push auth: %w", err)
	}
	return &out, nil
}

// Capability is what a key check found for one part of the API.
type Capability struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// CheckKey reports whether the key works for approvals or notifications. The
// API has no call for that, so it reads an ID that doesn't exist: "not found"
// means the key was accepted for that route.
func (c *Client) CheckKey(ctx context.Context, notifications bool) Capability {
	path := "/api/v1/sp/auth-requests/00000000-0000-0000-0000-000000000000"
	if notifications {
		path = "/api/v1/sp/notifications/00000000-0000-0000-0000-000000000000"
	}
	status, _, err := c.do(ctx, http.MethodGet, path, nil, nil)
	if apiErr, ok := AsAPIError(err); ok {
		switch {
		case apiErr.Status == http.StatusNotFound && (apiErr.Code == "not_found" || apiErr.Code == ""):
			return Capability{OK: true, Message: "The key is accepted."}
		case apiErr.Status == http.StatusUnauthorized:
			return Capability{Message: "ProIdentity doesn't accept this API key."}
		case apiErr.Code == "capability_missing":
			return Capability{Message: "The key doesn't have this capability. Turn it on for the key in the ProIdentity panel."}
		case apiErr.Code == "plan_feature_missing":
			return Capability{Message: "The ProIdentity plan doesn't include this."}
		case apiErr.Code == "api_v2_required":
			return Capability{Message: "The key is restricted to a newer ProIdentity interface (API v2) than this server uses. In the ProIdentity panel, open the key's Protection and turn off \"Only API v2\", \"Extra, and nothing else\" and \"Signed requests\"."}
		case apiErr.Code == "address_not_allowed":
			return Capability{Message: "The key may not be used from this server's address. In the ProIdentity panel, open the key's Protection and clear \"Allowed addresses\", or add this server's public address there."}
		}
		return Capability{Message: fmt.Sprintf("ProIdentity answered %d: %s", apiErr.Status, apiErr.Error())}
	}
	if err != nil {
		return Capability{Message: "ProIdentity can't be reached from this server."}
	}
	return Capability{OK: true, Message: fmt.Sprintf("The key is accepted (HTTP %d).", status)}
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
	if _, _, err := c.do(ctx, http.MethodPost, "/api/v1/sp/verify-totp",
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
	if _, _, err := c.do(ctx, http.MethodPost, "/api/v1/sp/notifications", n, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
