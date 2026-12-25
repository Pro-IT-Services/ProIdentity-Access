package managed

import (
	"encoding/json"
	"errors"
	"net/http"
)

// SetupNeeds says which account-setup steps the server still asks for. Sent
// with a sign-in that needs setup and with every 403 "setup_required".
type SetupNeeds struct {
	Password  bool   `json:"password"`
	TwoFactor bool   `json:"two_factor"`
	Method    string `json:"method"` // "totp" or "proidentity"
}

// SetupRequiredError is returned by any authenticated call while the account
// still has to be set up (the server answered 403 with code "setup_required").
// The session stays valid: the app opens the setup wizard instead of signing out.
// Error() is the fixed marker "setup_required" so the frontend can recognise it.
type SetupRequiredError struct {
	Message string // the server's sentence, for logs
	Setup   SetupNeeds
}

func (e *SetupRequiredError) Error() string { return "setup_required" }

// IsSetupRequired reports whether err means the account must be set up first.
func IsSetupRequired(err error) bool {
	var s *SetupRequiredError
	return errors.As(err, &s)
}

// setupRequiredHandler, when set, is told about every setup_required answer,
// whichever call of which client got it, so the app can open its wizard from one place.
var setupRequiredHandler func(*Client, *SetupRequiredError)

// SetSetupRequiredHandler registers fn to be called (synchronously, from the
// goroutine that made the request) whenever the server answers setup_required.
func SetSetupRequiredHandler(fn func(*Client, *SetupRequiredError)) { setupRequiredHandler = fn }

// setupRequiredErr recognises the server's 403 setup_required body.
func setupRequiredErr(status int, msg string, body []byte) *SetupRequiredError {
	if status != http.StatusForbidden {
		return nil
	}
	var b struct {
		Code  string     `json:"code"`
		Setup SetupNeeds `json:"setup"`
	}
	if json.Unmarshal(body, &b) != nil || b.Code != "setup_required" {
		return nil
	}
	return &SetupRequiredError{Message: msg, Setup: b.Setup}
}

// SetupStatus is the response from GET /api/v1/auth/setup.
type SetupStatus struct {
	Required  bool   `json:"required"`
	Password  bool   `json:"password"`
	TwoFactor bool   `json:"two_factor"`
	Method    string `json:"method"`
	Email     string `json:"email"`
}

// TOTPSetup is the response from POST /api/v1/auth/totp/setup.
type TOTPSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// ProIdentityEnrollment is the response from POST /api/v1/auth/proidentity/enroll.
type ProIdentityEnrollment struct {
	Email          string `json:"email"`
	AccountCreated bool   `json:"account_created"`
	OTPAuthURL     string `json:"otpauth_url"`
	QRDataURL      string `json:"qr_data_url"`
}

// GetSetup returns which setup steps are still due.
func (c *Client) GetSetup() (*SetupStatus, error) {
	var resp SetupStatus
	if err := c.getAuth("/auth/setup", &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// tokenReply is the answer of the setup steps that replace the session token.
type tokenReply struct {
	OK    bool   `json:"ok"`
	Token string `json:"token"`
}

// applyToken switches this client to the token a setup step returned (the old
// one stops working) and returns it so the caller can persist it.
func (c *Client) applyToken(r tokenReply) string {
	if r.Token != "" {
		c.Token = r.Token
	}
	return r.Token
}

// ChangePassword sets a new password. Returns the new session token.
func (c *Client) ChangePassword(currentPassword, newPassword string) (string, error) {
	var resp tokenReply
	if err := c.postAuth("/auth/change-password", map[string]string{
		"current_password": currentPassword,
		"new_password":     newPassword,
	}, &resp); err != nil {
		return "", err
	}
	return c.applyToken(resp), nil
}

// BeginTOTPSetup asks the server for a new authenticator secret.
func (c *Client) BeginTOTPSetup() (*TOTPSetup, error) {
	var resp TOTPSetup
	if err := c.postAuth("/auth/totp/setup", map[string]string{}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ConfirmTOTP turns the authenticator on with a code from it. Returns the new session token.
func (c *Client) ConfirmTOTP(code string) (string, error) {
	var resp tokenReply
	if err := c.postAuth("/auth/totp/confirm", map[string]string{"code": code}, &resp); err != nil {
		return "", err
	}
	return c.applyToken(resp), nil
}

// EnrollProIdentity makes sure the user has a ProIdentity account and returns
// the enrolment QR code for the ProIdentity app.
func (c *Client) EnrollProIdentity() (*ProIdentityEnrollment, error) {
	var resp ProIdentityEnrollment
	if err := c.postAuth("/auth/proidentity/enroll", map[string]string{}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ConfirmProIdentity turns ProIdentity 2FA on with a code from the ProIdentity
// app. Returns the new session token.
func (c *Client) ConfirmProIdentity(code string) (string, error) {
	var resp tokenReply
	if err := c.postAuth("/auth/proidentity/confirm", map[string]string{"code": code}, &resp); err != nil {
		return "", err
	}
	return c.applyToken(resp), nil
}
