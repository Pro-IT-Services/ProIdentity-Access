package api

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"proidentity/internal/auth"
	"proidentity/internal/notify"
	"proidentity/internal/pushauth"
	"proidentity/internal/storagekey"
)

// Account setup, on servers that require 2FA.
//
// An account that isn't set up yet signs in with its password, and that
// session can do nothing but set up: choose its own password when an admin set
// the current one, and link an authenticator. Accounts that existed when this
// came in count as set up; so does anyone who already has 2FA.
//
// The authenticator is our own (a secret kept here, any authenticator app)
// unless sign-in approvals go through ProIdentity: then it is the one in the
// ProIdentity app, linked by ProIdentity's enrolment and checked by its API.

const (
	totpMethodLocal       = "local"
	totpMethodProIdentity = "proidentity"
)

// require2FA reports whether this server requires every account to have 2FA.
func (s *Server) require2FA() bool {
	var val string
	if err := s.db.Get(&val, "SELECT value FROM settings WHERE `key`='require_2fa'"); err != nil {
		return false
	}
	return val == "true" || val == "1"
}

// proIdentity2FA reports whether new authenticators are linked in the
// ProIdentity app instead of kept here.
func (s *Server) proIdentity2FA() bool {
	return s.pushAuthEnabled() && s.pushAuthClient() != nil
}

// setupNeeds is what an account still has to do before it may do anything else.
type setupNeeds struct {
	Password  bool   `json:"password"`
	TwoFactor bool   `json:"two_factor"`
	Method    string `json:"method,omitempty"` // "totp" or "proidentity", when TwoFactor
}

func (n setupNeeds) pending() bool { return n.Password || n.TwoFactor }

type setupState struct {
	MustChangePassword bool `db:"must_change_password"`
	SetupComplete      bool `db:"setup_complete"`
	TOTPEnabled        bool `db:"totp_enabled"`
}

func (s *Server) setupNeedsFor(st setupState) setupNeeds {
	// Most accounts are done: answer those without reading settings.
	if !st.MustChangePassword && (st.SetupComplete || st.TOTPEnabled) {
		return setupNeeds{}
	}
	if !s.require2FA() {
		return setupNeeds{}
	}
	n := setupNeeds{
		Password:  st.MustChangePassword,
		TwoFactor: !st.SetupComplete && !st.TOTPEnabled,
	}
	if n.TwoFactor {
		n.Method = "totp"
		if s.proIdentity2FA() {
			n.Method = totpMethodProIdentity
		}
	}
	return n
}

func (s *Server) setupNeedsOf(userID string) (setupNeeds, error) {
	var st setupState
	if err := s.db.Get(&st, "SELECT must_change_password, setup_complete, totp_enabled FROM users WHERE id=?", userID); err != nil {
		return setupNeeds{}, err
	}
	return s.setupNeedsFor(st), nil
}

// setupRoutes are what a session that isn't set up yet may call.
var setupRoutes = map[string]bool{
	"GET /api/v1/auth/me":                   true,
	"GET /api/v1/auth/setup":                true,
	"POST /api/v1/auth/logout":              true,
	"POST /api/v1/auth/change-password":     true,
	"POST /api/v1/auth/totp/setup":          true,
	"POST /api/v1/auth/totp/confirm":        true,
	"POST /api/v1/auth/proidentity/enroll":  true,
	"POST /api/v1/auth/proidentity/confirm": true,
}

func setupRouteAllowed(r *http.Request) bool {
	return setupRoutes[r.Method+" "+strings.TrimRight(r.URL.Path, "/")]
}

// mayAdd2FA checks the current password before an authenticator is linked to an
// account that is in use. With a stolen session alone, someone could otherwise
// link their own: that locks the person out, and on a full admin it passes the
// confirmation of protected changes. During the first setup it isn't asked for:
// the person has only just signed in, and the apps' wizard doesn't send it.
// It answers the refusal itself.
func (s *Server) mayAdd2FA(w http.ResponseWriter, userID, password string) bool {
	var u struct {
		setupState
		PasswordHash string `db:"password_hash"`
	}
	if err := s.db.Get(&u, "SELECT must_change_password, setup_complete, totp_enabled, password_hash FROM users WHERE id=?", userID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return false
	}
	if s.setupNeedsFor(u.setupState).TwoFactor {
		return true
	}
	if password == "" {
		jsonError(w, http.StatusBadRequest, "enter your password to turn 2FA on")
		return false
	}
	attempt, lockedUntil, ok := reserveLoginAttempt(passwordCheckKey(userID))
	if !ok {
		w.Header().Set("Retry-After", retryAfter(lockedUntil))
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return false
	}
	if !auth.CheckPassword(u.PasswordHash, password) {
		jsonError(w, http.StatusUnauthorized, "invalid password")
		return false
	}
	releaseLoginAttempt(attempt)
	return true
}

// refuseUntilSetUp answers a request that needs a set-up account.
func refuseUntilSetUp(w http.ResponseWriter, n setupNeeds) {
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": "Finish setting up your account first.",
		"code":  "setup_required",
		"setup": n,
	})
}

// GET /api/v1/auth/setup
func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	var u struct {
		setupState
		Email string `db:"email"`
	}
	if err := s.db.Get(&u, "SELECT must_change_password, setup_complete, totp_enabled, email FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	n := s.setupNeedsFor(u.setupState)
	// The kind of authenticator this server sets up, also when nothing is due,
	// so the profile page offers the same.
	method := "totp"
	if s.proIdentity2FA() {
		method = totpMethodProIdentity
	}
	resp := map[string]any{
		"required":    n.pending(),
		"password":    n.Password,
		"two_factor":  n.TwoFactor,
		"method":      method,
		"email":       u.Email,
		"require_2fa": s.require2FA(),
	}
	jsonOK(w, resp)
}

// POST /api/v1/auth/proidentity/enroll
//
// Makes sure the person has a ProIdentity account, then returns the enrolment
// their ProIdentity app scans. Needs the password, except in the first setup.
func (s *Server) handleProIdentityEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	_ = decode(r, &req) // the body is optional
	claims := claimsFrom(r)
	pc := s.pushAuthClient()
	if pc == nil || !s.pushAuthEnabled() {
		jsonError(w, http.StatusConflict, "this server doesn't use ProIdentity")
		return
	}
	var u struct {
		Email       string `db:"email"`
		TOTPEnabled bool   `db:"totp_enabled"`
	}
	if err := s.db.Get(&u, "SELECT email, totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	if u.TOTPEnabled {
		jsonError(w, http.StatusConflict, "2FA is already on: turn it off first, then set it up again")
		return
	}
	if strings.TrimSpace(u.Email) == "" {
		jsonError(w, http.StatusConflict, "Your account has no email address, which ProIdentity needs. Ask your administrator to add one.")
		return
	}
	if !s.mayAdd2FA(w, claims.UserID, req.Password) {
		return
	}

	// Creates the ProIdentity account when it's missing; settled accounts
	// aren't contacted again.
	if err := s.syncOnePushUser(claims.UserID, false); err != nil {
		setupTrouble(w, claims.UserID, err, "the setup couldn't be started")
		return
	}
	var st struct {
		Status *string `db:"push_auth_sync_status"`
		Detail *string `db:"push_auth_sync_error"`
	}
	_ = s.db.Get(&st, "SELECT push_auth_sync_status, push_auth_sync_error FROM users WHERE id=?", claims.UserID)
	status := ""
	if st.Status != nil {
		status = *st.Status
	}
	if status != pushSyncMember && status != pushSyncCreated {
		why := "ProIdentity didn't answer"
		if st.Detail != nil && *st.Detail != "" {
			why = *st.Detail
		}
		jsonError(w, http.StatusConflict, "Your ProIdentity account can't be set up ("+why+"). Ask your administrator.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	issuer := strings.TrimSpace(s.setting("vpn_name"))
	if issuer == "" {
		issuer = "ProIdentity Access"
	}
	en, err := pc.Enroll(ctx, u.Email, issuer, u.Email)
	if err != nil {
		setupTrouble(w, claims.UserID, err, "the setup couldn't be started")
		return
	}
	jsonOK(w, map[string]any{
		"email":           u.Email,
		"account_created": status == pushSyncCreated,
		"otpauth_url":     en.OTPAuthURL,
		"qr_data_url":     en.QRDataURL,
	})
}

// setupTrouble answers a setup step that ProIdentity gave no answer to. The apps
// up to 0.7.37 show this server's own message only with a 502 here, so it is that
// instead of the 503 used elsewhere.
func setupTrouble(w http.ResponseWriter, userID string, err error, so string) {
	t := askTrouble(err, so)
	log.Printf("proidentity setup of user %s: %s: %s", userID, t.reason, describe(err))
	if t.status == http.StatusServiceUnavailable {
		t.status = http.StatusBadGateway
	}
	t.write(w)
}

// POST /api/v1/auth/proidentity/confirm
//
// Turns 2FA on once a code from the ProIdentity app proves the phone linked it.
func (s *Server) handleProIdentityConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		jsonError(w, http.StatusBadRequest, "code required")
		return
	}
	claims := claimsFrom(r)
	pc := s.pushAuthClient()
	if pc == nil || !s.pushAuthEnabled() {
		jsonError(w, http.StatusConflict, "this server doesn't use ProIdentity")
		return
	}
	var u struct {
		Email       string `db:"email"`
		TOTPEnabled bool   `db:"totp_enabled"`
	}
	if err := s.db.Get(&u, "SELECT email, totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	if u.TOTPEnabled {
		jsonError(w, http.StatusConflict, "2FA is already on")
		return
	}
	if !s.mayAdd2FA(w, claims.UserID, req.Password) {
		return
	}
	key := secondFactorKey(claims.UserID)
	attempt, lockedUntil, ok := reserveLoginAttempt(key)
	if !ok {
		w.Header().Set("Retry-After", retryAfter(lockedUntil))
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	right, err := verifyLinkedCode(pc, u.Email, req.Code)
	if err != nil {
		giveBackAttempt(attempt)
		setupTrouble(w, claims.UserID, err, codeNotChecked)
		return
	}
	if !right {
		s.secondStepFailed(r, claims.UserID, key, "wrong code while linking the ProIdentity app")
		jsonError(w, http.StatusBadRequest, "invalid code")
		return
	}
	releaseLoginAttempt(attempt)
	token, ok := s.changeOwnCredentials(w, claims, "enable 2FA failed",
		"totp_enabled=1, totp_method=?, totp_secret=NULL, totp_pending_secret=NULL, setup_complete=1", totpMethodProIdentity)
	if !ok {
		return
	}
	s.credentialChanged(r, claims.UserID, notify.TwoFactorOn, "The person linked the ProIdentity app.")
	jsonOK(w, map[string]any{"ok": true, "token": token})
}

// codeOwner is what checking someone's 2FA code needs. The secret is as stored:
// encrypted.
type codeOwner struct {
	ID     string  `db:"id"`
	Email  string  `db:"email"`
	Method string  `db:"totp_method"`
	Secret *string `db:"totp_secret"`
}

// checkCode checks a 2FA code against the person's authenticator: our own
// secret, or the one linked in their ProIdentity app. Codes are single-use here
// (see totpPurposes), and ProIdentity refuses any code used before in its window.
//
// An error means that nobody could say whether the code is right, because
// ProIdentity didn't or the secret here can't be used: answer with notChecked. It
// is never a reason to let anyone in.
func (s *Server) checkCode(u codeOwner, purpose, code string) (right bool, err error) {
	if u.Method != totpMethodProIdentity {
		if u.Secret == nil || *u.Secret == "" {
			return false, nil
		}
		secret, err := s.key.Open(storagekey.TOTPSecret, u.ID, *u.Secret)
		if err != nil {
			log.Printf("code check for user %s (%s): %v", u.ID, purpose, err)
			return false, errSecretUnusable
		}
		return checkTOTP(u.ID, purpose, string(secret), code), nil
	}
	if pc := s.pushAuthClient(); pc != nil {
		if right, err = verifyLinkedCode(pc, u.Email, code); right {
			linkedUsed.Store(u.ID, usedLinked{strings.TrimSpace(code), time.Now()})
		}
	} else {
		err = errNotSetUp
	}
	if err != nil {
		log.Printf("proidentity code check for user %s (%s): %s", u.ID, purpose, describe(err))
	}
	return right, err
}

// linkedUsed is the last code of each person that was right at ProIdentity (usedLinked). There it is wrong from then on, and nobody could tell the
// person that it is only used.
var linkedUsed sync.Map

type usedLinked struct {
	code string
	at   time.Time
}

// verifyLinkedCode asks ProIdentity whether a code is right. Whatever can't be a
// code is wrong without asking: only 10 checks a minute are allowed, for everyone
// here together. It doesn't depend on the caller staying connected, or hanging up
// would be a way to have a guess checked and given back.
func verifyLinkedCode(pc *pushauth.Client, email, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), answerLimit)
	defer cancel()
	return pc.VerifyTOTP(ctx, email, code)
}

func retryAfter(until time.Time) string {
	secs := int((time.Until(until) + time.Second - 1) / time.Second) // rounded up
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}
