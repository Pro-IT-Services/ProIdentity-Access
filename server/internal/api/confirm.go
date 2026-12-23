package api

// Changes that could weaken security or silence alerts need the admin to prove
// it is them again, beyond holding a signed-in session. With 2FA on, that is a
// code from their authenticator or an approval on their phone. Without 2FA it
// is their password, as there is nothing else.

import (
	"net/http"

	"proidentity/internal/api/admin"
	"proidentity/internal/auth"
)

// What a phone approval says it is for. Only these can be asked for, so the text
// on the phone is always this server's own.
var confirmActions = map[string]string{
	admin.ConfirmSettings:     "change security settings",
	admin.ConfirmRecipients:   "change who is alerted",
	admin.ConfirmMonitoring:   "turn off alerts about a user",
	admin.ConfirmDisable2FA:   "turn off a user's 2FA",
	admin.ConfirmAdminAccount: "create or change a full admin account",
	admin.ConfirmLauncher:     "add or change an app launcher",
}

// confirmPurpose ties an approval to one action: approving one kind of change
// can't be used to make another.
func confirmPurpose(action string) string { return "confirm:" + action }

// confirmKey limits attempts apart from the ones signing in and connecting use.
func confirmKey(userID string) string { return "confirm:" + userID }

type confirmUser struct {
	ID           string  `db:"id"`
	Email        string  `db:"email"`
	TOTPEnabled  bool    `db:"totp_enabled"`
	TOTPMethod   string  `db:"totp_method"`
	TOTPSecret   *string `db:"totp_secret"`
	PasswordHash string  `db:"password_hash"`
}

// GET /api/v1/admin/confirm — how the caller confirms changes.
func (s *Server) handleConfirmMethods(w http.ResponseWriter, r *http.Request) {
	var u confirmUser
	if err := s.db.Get(&u, "SELECT id, email, totp_enabled, totp_method, totp_secret, password_hash FROM users WHERE id=?", claimsFrom(r).UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read your account")
		return
	}
	method := "password"
	if u.TOTPEnabled {
		method = "2fa"
	}
	jsonOK(w, map[string]any{"method": method, "push": u.TOTPEnabled && s.pushAuthEnabled() && s.pushAuthClient() != nil})
}

// POST /api/v1/admin/confirm/push {"action": "..."} — asks the caller's phone.
func (s *Server) handleConfirmPush(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	_ = decode(r, &req)
	label, known := confirmActions[req.Action]
	if !known {
		jsonError(w, http.StatusBadRequest, "unknown action")
		return
	}
	claims := claimsFrom(r)
	var u struct {
		pushUser
		TOTPEnabled bool `db:"totp_enabled"`
	}
	if err := s.db.Get(&u, "SELECT email, username, first_name, last_name, totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read your account")
		return
	}
	pc := s.pushAuthClient()
	if !u.TOTPEnabled || !s.pushAuthEnabled() || pc == nil {
		jsonError(w, http.StatusBadRequest, "phone approval isn't available for your account")
		return
	}

	pushCreateMu.Lock()
	defer pushCreateMu.Unlock()
	requester, source, trusted := s.pushRequester(r, claims.UserID)
	if tooManyOpenPushAuths(claims.UserID, source, trusted) {
		jsonError(w, http.StatusTooManyRequests, pushTooManyMessage)
		return
	}
	ar, err := s.sendPushAuth(r, pc, claims.UserID, u.pushUser, pendingPushAuth{
		Purpose: confirmPurpose(req.Action), Context: "Confirm: " + label,
		Requester: requester, Source: source, Trusted: trusted,
	}, "Confirm: "+label)
	if err != nil {
		message, _, status := pushFailure(err)
		jsonError(w, status, message)
		return
	}
	jsonOK(w, map[string]any{"request_id": ar.RequestID, "expires_at": ar.ExpiresAt})
}

// confirmAdmin checks the proof sent with a protected change. It writes the
// refusal itself and returns false when the change must not happen. A code or
// approval counts once, so call it after the rest of the request is checked.
func (s *Server) confirmAdmin(w http.ResponseWriter, r *http.Request, action string, proof admin.Proof) bool {
	claims := claimsFrom(r)
	if claims == nil {
		jsonError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	var u confirmUser
	if err := s.db.Get(&u, "SELECT id, email, totp_enabled, totp_method, totp_secret, password_hash FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read your account")
		return false
	}
	ask := "enter your password to make this change"
	given := proof.Password != ""
	if u.TOTPEnabled {
		ask = "confirm this change with your 2FA code or phone approval"
		given = proof.TOTPCode != "" || proof.PushID != ""
	}
	if !given {
		jsonError(w, http.StatusUnauthorized, ask)
		return false
	}

	key := confirmKey(claims.UserID)
	if _, ok := reserveLoginAttempt(key); !ok {
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return false
	}
	ok, refusal := false, ""
	switch {
	case !u.TOTPEnabled:
		ok, refusal = auth.CheckPassword(u.PasswordHash, proof.Password), "wrong password"
	case proof.PushID != "":
		pc := s.pushAuthClient()
		ok = pc != nil && s.pushAuthEnabled() && verifyBoundPushAuth(pc, proof.PushID, claims.UserID, confirmPurpose(action)) == nil
		refusal = "the phone approval wasn't accepted"
	default:
		// With our own authenticator this works even when ProIdentity can't be
		// reached, to repair its settings; one linked in the ProIdentity app
		// needs ProIdentity.
		ok, refusal = s.checkCode(codeOwner{ID: u.ID, Email: u.Email, Method: u.TOTPMethod, Secret: u.TOTPSecret}, "confirm", proof.TOTPCode), usedCodeMessage
	}
	if !ok {
		s.secondStepFailed(r, claims.UserID, key, "failed confirmation of an admin change")
		jsonError(w, http.StatusUnauthorized, refusal)
		return false
	}
	releaseLoginAttempt(key)
	return true
}
