package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"unicode/utf8"

	"wg-client/internal/managed"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"rsc.io/qr"
)

// Account setup: a server that requires 2FA gives a new or admin-reset account
// a session that can only set itself up (own password, then 2FA). The app shows
// a wizard for it instead of failing or signing out. See the server's
// docs/account-setup-api.md.
//
// The wizard is opened by the frontend when sign-in says setup_required, when
// any call fails with "setup_required" (managed.SetupRequiredError), or on the
// "auth.setup_required" event, which the managed client's handler emits the
// first time a call is refused.

// AccountSetupState is what the wizard needs to know about the pending setup.
type AccountSetupState struct {
	Required  bool   `json:"required"`
	Password  bool   `json:"password"`
	TwoFactor bool   `json:"two_factor"`
	Method    string `json:"method"` // "totp" or "proidentity"
	Email     string `json:"email"`
	// HaveSignInPassword: the app still holds the password typed at sign-in,
	// so the password step doesn't need to ask for it again.
	HaveSignInPassword bool `json:"have_sign_in_password"`
}

// TOTPSetupInfo is the authenticator secret with a QR code rendered here, so the
// otpauth URI never goes to a QR web service.
type TOTPSetupInfo struct {
	Secret    string `json:"secret"`
	URI       string `json:"uri"`
	QRDataURL string `json:"qr_data_url"`
}

// minPasswordLength matches the server's rule for a new password.
const minPasswordLength = 8

// onSetupRequired hears every setup_required answer of the managed client.
// It runs on the requesting goroutine, which may hold other locks, so the
// work is handed off.
func (a *App) onSetupRequired(mc *managed.Client, se *managed.SetupRequiredError) {
	go func() {
		a.mMu.Lock()
		if a.mClient != mc { // signed out meanwhile
			a.mMu.Unlock()
			return
		}
		first := !a.mSetupPending
		a.mSetupPending = true
		a.mMu.Unlock()
		if first {
			log.Printf("account setup required by the server (password=%v, 2fa=%v, method=%s)", se.Setup.Password, se.Setup.TwoFactor, se.Setup.Method)
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "auth.setup_required", se.Setup)
			}
		}
	}()
}

// beginAccountSetupLocked records a sign-in whose account must be set up first.
// password is kept in memory for the password step only. Caller holds mMu.
func (a *App) beginAccountSetupLocked(needs *managed.SetupNeeds, password string) {
	a.mSetupPending = true
	a.mSetupPassword = ""
	if needs == nil || needs.Password {
		a.mSetupPassword = password
	}
}

// clearAccountSetupLocked forgets any pending setup. Caller holds mMu.
func (a *App) clearAccountSetupLocked() {
	a.mSetupPending = false
	a.mSetupPassword = ""
}

func (a *App) setupClient() (*managed.Client, error) {
	a.mMu.Lock()
	mc := a.mClient
	a.mMu.Unlock()
	if mc == nil {
		return nil, fmt.Errorf("not logged in")
	}
	return mc, nil
}

// setupErr turns a failed setup call into what the wizard shows: the server's
// own message where it gave one (wrong code, 409, ProIdentity unreachable).
func (a *App) setupErr(mc *managed.Client, err error) error {
	if handled := a.handleManagedAuthError(mc, err); handled != nil {
		return handled
	}
	return a.serverErr(err)
}

// applySetupToken stores the token that mc got from a setup step and uses from now
// on; the old one no longer works.
func (a *App) applySetupToken(mc *managed.Client, token string, twoFactorOn bool) error {
	a.mMu.Lock()
	defer a.mMu.Unlock()
	if a.mClient != mc { // signed out meanwhile
		return errNotSignedIn
	}
	if token != "" {
		a.mSettings.Token = token
	}
	if twoFactorOn {
		a.mSettings.TOTPEnabled = true
	}
	return a.mSettings.Save()
}

// ManagedGetAccountSetup returns which setup steps the server still asks for.
func (a *App) ManagedGetAccountSetup() (*AccountSetupState, error) {
	mc, err := a.setupClient()
	if err != nil {
		return nil, err
	}
	st, err := mc.GetSetup()
	if err != nil {
		return nil, a.setupErr(mc, err)
	}
	a.mMu.Lock()
	if a.mClient != mc { // signed out meanwhile
		a.mMu.Unlock()
		return nil, errNotSignedIn
	}
	if st.Required {
		a.mSetupPending = true
	}
	have := a.mSetupPassword != ""
	a.mMu.Unlock()
	return &AccountSetupState{
		Required:           st.Required,
		Password:           st.Password,
		TwoFactor:          st.TwoFactor,
		Method:             st.Method,
		Email:              st.Email,
		HaveSignInPassword: have && st.Password,
	}, nil
}

// ManagedSetupChangePassword sets the user's own password. currentPassword may
// be empty when the app still holds the one typed at sign-in. Local checks fail
// with the markers current_password_required, password_too_short and
// password_unchanged, which the wizard translates.
func (a *App) ManagedSetupChangePassword(currentPassword, newPassword string) error {
	mc, err := a.setupClient()
	if err != nil {
		return err
	}
	a.mMu.Lock()
	if currentPassword == "" {
		currentPassword = a.mSetupPassword
	}
	a.mMu.Unlock()
	if currentPassword == "" {
		return errors.New("current_password_required")
	}
	if utf8.RuneCountInString(newPassword) < minPasswordLength {
		return errors.New("password_too_short")
	}
	if newPassword == currentPassword {
		return errors.New("password_unchanged")
	}
	token, err := mc.ChangePassword(currentPassword, newPassword)
	if err != nil {
		return a.setupErr(mc, err)
	}
	err = a.applySetupToken(mc, token, false)
	a.mMu.Lock()
	if a.mClient == mc {
		a.mSetupPassword = "" // done with it
	}
	a.mMu.Unlock()
	return err
}

// ManagedSetupBeginTOTP starts authenticator-app setup and returns the secret
// with a locally rendered QR code.
func (a *App) ManagedSetupBeginTOTP() (*TOTPSetupInfo, error) {
	mc, err := a.setupClient()
	if err != nil {
		return nil, err
	}
	s, err := mc.BeginTOTPSetup()
	if err != nil {
		return nil, a.setupErr(mc, err)
	}
	qrURL, err := qrDataURL(s.URI)
	if err != nil {
		return nil, fmt.Errorf("render QR code: %w", err)
	}
	return &TOTPSetupInfo{Secret: s.Secret, URI: s.URI, QRDataURL: qrURL}, nil
}

// ManagedSetupConfirmTOTP turns the authenticator on with a code from it.
func (a *App) ManagedSetupConfirmTOTP(code string) error {
	mc, err := a.setupClient()
	if err != nil {
		return err
	}
	token, err := mc.ConfirmTOTP(code)
	if err != nil {
		return a.setupErr(mc, err)
	}
	return a.applySetupToken(mc, token, true)
}

// ManagedSetupEnrollProIdentity prepares ProIdentity 2FA and returns the QR
// code to scan in the ProIdentity app.
func (a *App) ManagedSetupEnrollProIdentity() (*managed.ProIdentityEnrollment, error) {
	mc, err := a.setupClient()
	if err != nil {
		return nil, err
	}
	e, err := mc.EnrollProIdentity()
	if err != nil {
		return nil, a.setupErr(mc, err)
	}
	return e, nil
}

// ManagedSetupConfirmProIdentity turns ProIdentity 2FA on with a code from the
// ProIdentity app.
func (a *App) ManagedSetupConfirmProIdentity(code string) error {
	mc, err := a.setupClient()
	if err != nil {
		return err
	}
	token, err := mc.ConfirmProIdentity(code)
	if err != nil {
		return a.setupErr(mc, err)
	}
	return a.applySetupToken(mc, token, true)
}

// ManagedFinishAccountSetup checks with the server that setup is complete and
// starts the normal signed-in work (config sync, background checks). It fails
// with "setup_required" while a step is still due.
func (a *App) ManagedFinishAccountSetup() error {
	mc, err := a.setupClient()
	if err != nil {
		return err
	}
	st, err := mc.GetSetup()
	if err != nil {
		return a.setupErr(mc, err)
	}
	if st.Required {
		return &managed.SetupRequiredError{Setup: managed.SetupNeeds{Password: st.Password, TwoFactor: st.TwoFactor, Method: st.Method}}
	}
	a.mMu.Lock()
	if a.mClient != mc { // signed out meanwhile
		a.mMu.Unlock()
		return errNotSignedIn
	}
	a.clearAccountSetupLocked()
	a.mMu.Unlock()
	go a.syncServerConfigs(mc)
	a.startPollLoop(mc)
	return nil
}

// qrDataURL renders text as a PNG QR code data URL.
func qrDataURL(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	code.Scale = 6
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), nil
}
