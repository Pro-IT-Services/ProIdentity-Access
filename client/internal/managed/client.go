package managed

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrDeviceRevoked is returned when the server indicates the device registration has been revoked.
var ErrDeviceRevoked = errors.New("device revoked")

// ErrAuthInvalid is returned when an authenticated request is rejected because
// the login token is expired, revoked, or no longer authorized.
var ErrAuthInvalid = errors.New("auth invalid")

// APIError is an error response from the server. Error() is the server's
// message, so callers that only show it are unaffected.
type APIError struct {
	Status  int
	Message string
	Body    []byte // the (decrypted) JSON body, for errors that carry details
}

func (e *APIError) Error() string { return e.Message }

// UnavailableError means the server gave no usable answer: nothing came back,
// a proxy or captive portal answered instead of it, or it reported a failure of
// its own (5xx). It says nothing about the session or this device, so callers
// must keep both and try again later.
type UnavailableError struct {
	Status int   // the HTTP status that came back, 0 when nothing did
	Err    error // the network error, if any
	// Message is our server's own explanation of a 5xx (its JSON "error"),
	// empty when something else answered. Error() does not use it.
	Message string
}

func (e *UnavailableError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("server returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("connection failed: %v", e.Err)
}

func (e *UnavailableError) Unwrap() error { return e.Err }

// IsUnavailable reports whether err means the server could not be used right now.
func IsUnavailable(err error) bool {
	var u *UnavailableError
	return errors.As(err, &u)
}

// sessionRejected lists the 401 messages that mean the login itself is no
// longer valid (see Authenticate on the server). Every other 401 is about the
// request, such as a wrong 2FA code, and must not sign the user out.
var sessionRejected = map[string]bool{
	"missing token":     true,
	"invalid token":     true,
	"user disabled":     true,
	"decryption failed": true,
}

// httpTransport fails fast on a dead server. The client-wide timeout alone would
// leave the app waiting 15 seconds on every call before saying anything.
var httpTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = 5 * time.Second
	t.ResponseHeaderTimeout = 12 * time.Second
	return t
}()

// CloseIdleConnections drops kept-open connections, which die while the
// computer sleeps: a request on one would wait for its timeout.
func CloseIdleConnections() {
	httpTransport.CloseIdleConnections()
	confirmed.Range(func(_, t any) bool { t.(*http.Transport).CloseIdleConnections(); return true })
}

func newHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: Transport}
}

// Client is an HTTP client for the ProIdentity management API.
type Client struct {
	BaseURL    string
	Token      string
	DeviceID   string
	aesKey     []byte
	httpClient *http.Client
}

func NewClient(baseURL, token string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Token:      token,
		httpClient: newHTTPClient(),
	}
}

// NewEncryptedClient creates a Client that transparently encrypts/decrypts
// request and response bodies using the derived X25519 shared key.
func NewEncryptedClient(baseURL, token, deviceID, clientPrivKey, serverPubKey string) (*Client, error) {
	key, err := DeriveAESKey(clientPrivKey, serverPubKey)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Token:      token,
		DeviceID:   deviceID,
		aesKey:     key,
		httpClient: newHTTPClient(),
	}, nil
}

// LoginResponse is the response from POST /api/v1/auth/login.
type LoginResponse struct {
	Token           string `json:"token"`
	UserID          string `json:"user_id"`
	Username        string `json:"username"`
	IsAdmin         bool   `json:"is_admin"`
	RequireTOTP     bool   `json:"require_totp"`
	TOTPEnabled     bool   `json:"totp_enabled"`
	PushAuthEnabled bool   `json:"push_auth_enabled"`
	PushRequestID   string `json:"push_request_id"`
	// PushSetupMessage says why no approval request was sent.
	PushSetupMessage string `json:"push_setup_message"`
	// SetupRequired: the sign-in worked, but the account must be set up
	// (own password and/or 2FA) before anything else is allowed.
	SetupRequired bool        `json:"setup_required"`
	Setup         *SetupNeeds `json:"setup,omitempty"`
}

// ServerInfo is a WireGuard server the user can connect to.
type ServerInfo struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Endpoint  string  `json:"endpoint"`
	Port      int     `json:"port"`
	PublicKey string  `json:"public_key"`
	Subnet    string  `json:"subnet"`
	DNS       *string `json:"dns"`
}

// EndpointCandidate is a server-resolved WireGuard endpoint option.
type EndpointCandidate struct {
	Role     string `json:"role"`
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Priority int    `json:"priority"`
	Endpoint string `json:"endpoint"`
}

// SessionResponse is the response from POST /api/v1/sessions.
type SessionResponse struct {
	SessionID       string              `json:"session_id"`
	AssignedIP      string              `json:"assigned_ip"`
	ServerID        string              `json:"server_id"`
	WGConfig        string              `json:"wg_config"`
	VPNName         string              `json:"vpn_name"`
	Endpoints       []EndpointCandidate `json:"endpoints"`
	RequireTOTP     bool                `json:"require_totp"`
	PushAuthEnabled bool                `json:"push_auth_enabled"`
	// SessionTimeout: seconds without a keepalive after which the server ends
	// the session. 0 = not said (servers up to 0.7.36).
	SessionTimeout int `json:"session_timeout"`
}

// PushAuthResponse is the response from POST /api/v1/auth/push.
type PushAuthResponse struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	ExpiresAt int64  `json:"expires_at"`
}

// PushAuthStatus is the response from GET /api/v1/auth/push/{id}.
type PushAuthStatus struct {
	Status string `json:"status"`
}

// InfoResponse is the response from GET /api/v1/info.
type InfoResponse struct {
	VPNName string `json:"vpn_name"`
	// AllowPersonalImport is a pointer so a server that predates this field
	// (nil) is treated as "allowed", not "blocked".
	AllowPersonalImport *bool `json:"allow_personal_import"`
}

// PersonalImportAllowed reports the policy, defaulting to allowed when the
// server did not send the field.
func (i *InfoResponse) PersonalImportAllowed() bool {
	return i.AllowPersonalImport == nil || *i.AllowPersonalImport
}

// RegisterResponse is the response from POST /api/v1/register.
type RegisterResponse struct {
	DeviceID        string `json:"device_id"`
	ServerPublicKey string `json:"server_public_key"`
}

// UserConfigInfo is config metadata returned by GET /api/v1/user/configs.
type UserConfigInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func (c *Client) GetInfo() (*InfoResponse, error) {
	if err := requireSecureBaseURL(c.BaseURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequest("GET", c.BaseURL+"/api/v1/info", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ProIdentity-Access")
	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &UnavailableError{Err: err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, &UnavailableError{Status: res.StatusCode}
	}
	var info InfoResponse
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return nil, &UnavailableError{Status: res.StatusCode, Err: err}
	}
	return &info, nil
}

// Register registers this device with the server and returns the server's public key.
func (c *Client) Register(deviceName, clientPublicKey string) (*RegisterResponse, error) {
	var resp RegisterResponse
	if err := c.post("/register", map[string]string{
		"device_name":       deviceName,
		"client_public_key": clientPublicKey,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Login(username, password, totpCode string) (*LoginResponse, error) {
	body := map[string]any{"username": username, "password": password}
	if totpCode != "" {
		body["totp_code"] = totpCode
	}
	var resp LoginResponse
	if err := c.post("/auth/login", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) LoginWithPush(username, password, pushAuthID string) (*LoginResponse, error) {
	body := map[string]any{
		"username":             username,
		"password":             password,
		"push_auth_request_id": pushAuthID,
	}
	var resp LoginResponse
	if err := c.post("/auth/login", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PollPushStatus polls the public push auth status endpoint (no auth required).
func (c *Client) PollPushStatus(requestID string) (*PushAuthStatus, error) {
	var resp PushAuthStatus
	if err := c.do("GET", "/auth/push-status/"+requestID, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CheckAuth calls /auth/me to verify the current token is still valid. The
// server may return a renewed token (sliding session); when it does, CheckAuth
// applies it to this client and returns it so the caller can persist it.
// Returns an empty string when the token was not refreshed.
func (c *Client) CheckAuth() (string, error) {
	var resp struct {
		Token string `json:"token"`
	}
	if err := c.getAuth("/auth/me", &resp); err != nil {
		return "", err
	}
	if resp.Token != "" {
		c.Token = resp.Token
	}
	return resp.Token, nil
}

// ListServers returns the WireGuard servers accessible to the authenticated user.
func (c *Client) ListServers() ([]ServerInfo, error) {
	var servers []ServerInfo
	if err := c.getAuth("/servers", &servers); err != nil {
		return nil, err
	}
	return servers, nil
}

// CreateSession creates a VPN session on the given server with the client's public key.
// totpCode is optional; pass "" if not needed.
func (c *Client) CreateSession(serverID, clientPublicKey, totpCode string) (*SessionResponse, error) {
	body := map[string]any{
		"server_id":         serverID,
		"client_public_key": clientPublicKey,
	}
	if totpCode != "" {
		body["totp_code"] = totpCode
	}
	var resp SessionResponse
	if err := c.postAuth("/sessions", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CreatePushAuth initiates a push auth request for the current user.
func (c *Client) CreatePushAuth(context string) (*PushAuthResponse, error) {
	body := map[string]string{"context": context}
	var resp PushAuthResponse
	if err := c.postAuth("/auth/push", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PollPushAuth returns the current status of a push auth request.
func (c *Client) PollPushAuth(requestID string) (*PushAuthStatus, error) {
	var resp PushAuthStatus
	if err := c.getAuth("/auth/push/"+requestID, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CreateSessionWithPush creates a session using an approved push auth request ID.
func (c *Client) CreateSessionWithPush(serverID, clientPublicKey, pushAuthID string) (*SessionResponse, error) {
	body := map[string]any{
		"server_id":            serverID,
		"client_public_key":    clientPublicKey,
		"push_auth_request_id": pushAuthID,
	}
	var resp SessionResponse
	if err := c.postAuth("/sessions", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Keepalive(sessionID string) error {
	return c.postAuth("/sessions/"+sessionID+"/keepalive", nil, nil)
}

// Logout revokes this token on the server. Older servers answer 404; signing
// out on this computer doesn't depend on the answer.
func (c *Client) Logout() error {
	return c.postAuth("/auth/logout", map[string]bool{"everywhere": false}, nil)
}

func (c *Client) DeleteSession(sessionID string) error {
	return c.deleteAuth("/sessions/" + sessionID)
}

// GetUserConfigKey returns the user's 32-byte config encryption key from the server.
func (c *Client) GetUserConfigKey() ([]byte, error) {
	var resp struct {
		Key string `json:"key"`
	}
	if err := c.getAuth("/user/config-key", &resp); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(resp.Key)
	if err != nil {
		return nil, fmt.Errorf("decode config key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("unexpected key length %d", len(key))
	}
	return key, nil
}

// OpenVPNProfileInfo is metadata for an OpenVPN profile assigned to the user.
type OpenVPNProfileInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	AutofillName  string `json:"autofill_name,omitempty"` // password-manager search text set by the admin
	Description   string `json:"description,omitempty"`
	RequiresTOTP  bool   `json:"requires_totp"`
	AuthUserPass  bool   `json:"auth_user_pass"`
	DevType       string `json:"dev_type"`
	AllowCustomIP bool   `json:"allow_custom_ip"`
	CustomIP      string `json:"custom_ip,omitempty"`
}

// OpenVPNProfileConfig is a profile's metadata plus its decrypted .ovpn config.
type OpenVPNProfileConfig struct {
	OpenVPNProfileInfo
	Config string `json:"config"`
}

// ListOpenVPNProfiles returns OpenVPN profiles assigned to the current user.
func (c *Client) ListOpenVPNProfiles() ([]OpenVPNProfileInfo, error) {
	var profiles []OpenVPNProfileInfo
	if err := c.getAuth("/openvpn/profiles", &profiles); err != nil {
		return nil, err
	}
	return profiles, nil
}

// GetOpenVPNConfig fetches the decrypted .ovpn for an assigned profile.
func (c *Client) GetOpenVPNConfig(id string) (*OpenVPNProfileConfig, error) {
	var cfg OpenVPNProfileConfig
	if err := c.getAuth("/openvpn/profiles/"+id+"/config", &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// WGProfileHolder is who has an assigned WireGuard profile up.
type WGProfileHolder struct {
	Name        string `json:"name"`
	Username    string `json:"username"`
	Device      string `json:"device"`
	HeldSeconds int64  `json:"held_seconds"`
	You         bool   `json:"you"`
	ThisDevice  bool   `json:"this_device"`
}

// WGProfileInfo is a WireGuard profile assigned to the user. No keys.
type WGProfileInfo struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Shared      bool             `json:"shared"`
	Address     string           `json:"address,omitempty"`
	Endpoint    string           `json:"endpoint,omitempty"`
	InUseBy     *WGProfileHolder `json:"in_use_by,omitempty"`
}

// WGProfileInUseError is returned when another device has the profile up.
type WGProfileInUseError struct {
	Message string
	Holder  WGProfileHolder
}

func (e *WGProfileInUseError) Error() string { return e.Message }

// wgProfileErr turns a 409 into WGProfileInUseError.
func wgProfileErr(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		var body struct {
			InUseBy *WGProfileHolder `json:"in_use_by"`
		}
		if json.Unmarshal(apiErr.Body, &body) == nil && body.InUseBy != nil {
			return &WGProfileInUseError{Message: apiErr.Message, Holder: *body.InUseBy}
		}
	}
	return err
}

// ListWireGuardProfiles returns WireGuard profiles assigned to the user.
func (c *Client) ListWireGuardProfiles() ([]WGProfileInfo, error) {
	var profiles []WGProfileInfo
	if err := c.getAuth("/wireguard/profiles", &profiles); err != nil {
		return nil, err
	}
	return profiles, nil
}

// ClaimWireGuardProfile takes the profile for this device and returns its
// config. WGProfileInUseError when another device has it up.
func (c *Client) ClaimWireGuardProfile(id string) (name, config string, err error) {
	var resp struct {
		Name   string `json:"name"`
		Config string `json:"config"`
	}
	if err := c.postAuth("/wireguard/profiles/"+id+"/claim", map[string]string{}, &resp); err != nil {
		return "", "", wgProfileErr(err)
	}
	return resp.Name, resp.Config, nil
}

// HeartbeatWireGuardProfile renews this device's claim while connected.
func (c *Client) HeartbeatWireGuardProfile(id string) error {
	return wgProfileErr(c.postAuth("/wireguard/profiles/"+id+"/heartbeat", map[string]string{}, nil))
}

// ReleaseWireGuardProfile frees the profile after disconnecting.
func (c *Client) ReleaseWireGuardProfile(id string) error {
	return c.postAuth("/wireguard/profiles/"+id+"/release", map[string]string{}, nil)
}

// ListUserConfigs returns metadata for all configs stored on the server.
func (c *Client) ListUserConfigs() ([]UserConfigInfo, error) {
	var configs []UserConfigInfo
	if err := c.getAuth("/user/configs", &configs); err != nil {
		return nil, err
	}
	if configs == nil {
		// null, not an empty list: what is missing in a list counts as deleted.
		return nil, &UnavailableError{Status: http.StatusOK}
	}
	return configs, nil
}

// UploadUserConfig encrypts and uploads a WireGuard config to the server.
// encryptedContent is the binary ciphertext (will be base64-encoded for transport).
// Returns the server-assigned config ID.
func (c *Client) UploadUserConfig(name string, encryptedContent []byte) (string, error) {
	body := map[string]string{
		"name":              name,
		"encrypted_content": base64.StdEncoding.EncodeToString(encryptedContent),
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := c.postAuth("/user/configs", body, &resp); err != nil {
		return "", err
	}
	if resp.ID == "" {
		return "", &UnavailableError{Status: http.StatusOK} // as good as no answer
	}
	return resp.ID, nil
}

// DownloadUserConfig fetches the encrypted content for a config by ID. A 404 comes
// back as UnavailableError: servers up to 0.7.37 answer that also when reading failed,
// so only the list says whether the config was deleted.
func (c *Client) DownloadUserConfig(id string) ([]byte, error) {
	var resp struct {
		EncryptedContent string `json:"encrypted_content"`
	}
	if err := c.getAuth("/user/configs/"+id, &resp); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			return nil, &UnavailableError{Status: apiErr.Status}
		}
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.EncryptedContent)
}

// DeleteUserConfig deletes a config from the server.
func (c *Client) DeleteUserConfig(id string) error {
	return c.deleteAuth("/user/configs/" + id)
}

// --- Internal helpers ---

func (c *Client) post(path string, body any, out any) error {
	return c.do("POST", path, nil, body, out)
}

func (c *Client) postAuth(path string, body any, out any) error {
	headers := map[string]string{"Authorization": "Bearer " + c.Token}
	return c.do("POST", path, headers, body, out)
}

func (c *Client) getAuth(path string, out any) error {
	headers := map[string]string{"Authorization": "Bearer " + c.Token}
	return c.do("GET", path, headers, nil, out)
}

// Ask calls the server as the person who is signed in: with body it is a POST, with nil a
// GET. For parts of the app that aren't in every build.
func (c *Client) Ask(path string, body, out any) error {
	if body == nil {
		return c.getAuth(path, out)
	}
	return c.postAuth(path, body, out)
}

func (c *Client) deleteAuth(path string) error {
	headers := map[string]string{"Authorization": "Bearer " + c.Token}
	return c.do("DELETE", path, headers, nil, nil)
}

func (c *Client) do(method, path string, headers map[string]string, body any, out any) error {
	if err := requireSecureBaseURL(c.BaseURL); err != nil {
		return err
	}
	authRequest := headers != nil && headers["Authorization"] != ""

	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return err
		}
	}

	// Encrypt the body if this client has a device key
	var reqBody []byte
	if c.aesKey != nil && buf.Len() > 0 {
		aad := []byte(c.DeviceID)
		encrypted, err := encryptBody(c.aesKey, buf.Bytes(), aad)
		if err != nil {
			return fmt.Errorf("encrypt request: %w", err)
		}
		reqBody = encrypted
	} else {
		reqBody = buf.Bytes()
	}

	req, err := http.NewRequest(method, c.BaseURL+"/api/v1"+path, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ProIdentity-Access")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.DeviceID != "" {
		req.Header.Set("X-Device-ID", c.DeviceID)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		return &UnavailableError{Err: err}
	}
	defer res.Body.Close()

	respBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return &UnavailableError{Err: err}
	}

	// Decrypt the response if this client has a device key
	if c.aesKey != nil && len(respBytes) > 0 {
		aad := []byte(c.DeviceID)
		plain, err := decryptBody(c.aesKey, respBytes, aad)
		if err != nil {
			// Middleware may reject before encrypting (e.g. revoked device sends plain JSON error)
			var plainErr struct {
				Error string `json:"error"`
			}
			if !json.Valid(respBytes) {
				// Not from our server, which only ever sends JSON: a proxy's
				// error page or a captive portal.
				return &UnavailableError{Status: res.StatusCode}
			}
			if json.Unmarshal(respBytes, &plainErr) == nil && plainErr.Error != "" {
				return c.classifyHTTPError(res.StatusCode, plainErr.Error, respBytes, authRequest)
			}
			return fmt.Errorf("decrypt response: %w", err)
		}
		respBytes = plain
	}

	if res.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		json.Unmarshal(respBytes, &errResp)
		return c.classifyHTTPError(res.StatusCode, errResp.Error, respBytes, authRequest)
	}

	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return &UnavailableError{Status: res.StatusCode, Err: err}
		}
	}
	return nil
}

// classifyHTTPError turns an error response into what it means for the app.
// msg is the "error" field of our server's JSON body; it is empty when something
// else answered, so a proxy's 401 or 403 page can't end a session.
func (c *Client) classifyHTTPError(status int, msg string, body []byte, authRequest bool) error {
	if authRequest {
		if se := setupRequiredErr(status, msg, body); se != nil {
			if h := setupRequiredHandler; h != nil {
				h(c, se)
			}
			return se
		}
	}
	switch {
	case msg != "" && status >= 500:
		return &UnavailableError{Status: status, Message: msg}
	case status == 401 && (msg == "device revoked" || msg == "unknown device"):
		return ErrDeviceRevoked
	case authRequest && status == 401 && sessionRejected[msg]:
		return ErrAuthInvalid
	case msg == "" || status >= 500:
		return &UnavailableError{Status: status}
	}
	return &APIError{Status: status, Message: msg, Body: body}
}

// NormalizeServerURL turns what the user typed into the server's base URL:
// "vpn.example.com" becomes "https://vpn.example.com"; an address that
// already has a scheme is kept; surrounding spaces and trailing slashes go.
func NormalizeServerURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

func requireSecureBaseURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if isLocalHost(host) || os.Getenv("PROIDENTITY_ALLOW_INSECURE_HTTP") == "1" {
			return nil
		}
	}
	return fmt.Errorf("server URL must use HTTPS")
}

func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
