package api

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/audit"
	"proidentity/internal/auth"
	"proidentity/internal/model"
	"proidentity/internal/notify"
	"proidentity/internal/storagekey"
)

// WebAuthn pending sessions (stored in memory, expire after 5 min)
type pendingWA struct {
	data      []byte
	userID    string
	expiresAt time.Time
}

var (
	waMu      sync.Mutex
	waPending = map[string]*pendingWA{}
	// waLogins are the passkey sign-ins under way, by a random ID that only
	// whoever started one knows: by name, a stranger could cancel them.
	waLogins = map[string]*pendingWA{}

	loginFailMu sync.Mutex
	loginFails  = map[string]*loginFailure{}
)

type loginFailure struct {
	Count       int
	WindowStart time.Time
	LockedUntil time.Time
	// Unchecked counts the attempts given back, see giveBackAttempt.
	Unchecked int
}

const (
	loginFailureWindow = 15 * time.Minute
	loginLockDuration  = 15 * time.Minute
	loginLockThreshold = 5
	// maxUncheckedAttempts is how many attempts per window are given back.
	maxUncheckedAttempts = 20

	maxLoginNameBytes = 254 // longest valid email address
	maxPasswordBytes  = 1024
)

// maxPasskeyLogins bounds the memory that sign-ins nobody finishes can take.
const maxPasskeyLogins = 10000

// addPasskeyLogin keeps a started passkey sign-in and returns its ID.
func addPasskeyLogin(p *pendingWA) string {
	id := newUUID()
	now := time.Now()
	waMu.Lock()
	defer waMu.Unlock()
	oldest := ""
	for k, v := range waLogins {
		if now.After(v.expiresAt) {
			delete(waLogins, k)
		} else if oldest == "" || v.expiresAt.Before(waLogins[oldest].expiresAt) {
			oldest = k
		}
	}
	if len(waLogins) >= maxPasskeyLogins {
		delete(waLogins, oldest)
	}
	waLogins[id] = p
	return id
}

// takePasskeyLogin returns a started passkey sign-in, once.
func takePasskeyLogin(id string) *pendingWA {
	waMu.Lock()
	defer waMu.Unlock()
	p := waLogins[id]
	delete(waLogins, id)
	if p == nil || time.Now().After(p.expiresAt) {
		return nil
	}
	return p
}

// dummyPasswordHash is a bcrypt hash of a random string, checked against
// sign-ins for unknown names so they cost the same time as real ones.
var dummyPasswordHash = func() string {
	h, err := auth.HashPassword(newUUID())
	if err != nil {
		panic(err)
	}
	return h
}()

// POST /api/v1/auth/login
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code"`
		PushAuthID string `json:"push_auth_request_id"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		jsonError(w, http.StatusBadRequest, "username and password required")
		return
	}
	// Bound what a single request can make the server hash, store and log.
	if len(req.Username) > maxLoginNameBytes || len(req.Password) > maxPasswordBytes {
		jsonError(w, http.StatusBadRequest, "username or password too long")
		return
	}

	failedUserID, loggedName := "", req.Username // the ID once the name resolves to an account
	logFail := func(reason string, status int) {
		s.audit.Log(audit.Entry{
			ActorUserID:   failedUserID,
			ActorUsername: loggedName,
			Method:        r.Method,
			Path:          r.URL.Path,
			Action:        "auth.login.fail",
			TargetType:    "user",
			TargetLabel:   loggedName,
			StatusCode:    status,
			Success:       false,
			ErrorMessage:  reason,
			IP:            remoteAddr(r),
			UserAgent:     r.UserAgent(),
		})
	}
	lockedOut := func(lockedUntil time.Time) {
		logFail("login temporarily locked", http.StatusTooManyRequests)
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", time.Until(lockedUntil).Seconds()))
		jsonError(w, http.StatusTooManyRequests, "too many failed login attempts")
	}
	if lockedUntil, locked := loginLocked(signInKey(req.Username)); locked {
		lockedOut(lockedUntil)
		return
	}

	user, err := s.findLoginUser(req.Username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// Not "wrong password": the user would keep retrying a correct one.
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if err != nil {
		// No lockout state for names that aren't accounts: that state would
		// grow with every random string sent (the per-IP rate limit covers
		// guessing here). Hash anyway so the reply takes as long as for a
		// real account and doesn't reveal which names exist.
		auth.CheckPassword(dummyPasswordHash, req.Password)
		// Not what was typed: people type their password into that box. A disabled
		// account is named, so that admins can find attempts to use it.
		reason := "unknown user"
		loggedName = "(unknown name)"
		if name := s.disabledLoginName(req.Username); name != "" {
			reason, loggedName = "account disabled", name
		}
		logFail(reason, http.StatusUnauthorized)
		s.unknownNameFailed(r)
		jsonError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// From here failures count against the account, not what was typed, so
	// alternating between username and email gives no extra attempts.
	failedUserID = user.ID
	// The attempt is counted before the slow password check. Checking the lockout
	// first and counting after would let many parallel guesses all pass the check.
	attempt, lockedUntil, ok := reserveLoginAttempt(signInKey(user.Username))
	if !ok {
		lockedOut(lockedUntil)
		s.secondStepFailed(r, user.ID, signInKey(user.Username), "attempt while locked")
		return
	}

	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		logFail("bad password", http.StatusUnauthorized)
		s.secondStepFailed(r, user.ID, signInKey(user.Username), "wrong password")
		jsonError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// The attempt stays counted until the second step is right too, or parallel
	// guesses at the code would all be checked before any of them counts.

	if user.TOTPEnabled {
		pushEnabled := s.pushAuthEnabled()

		// No credentials provided — tell client what's available.
		if req.TOTPCode == "" && req.PushAuthID == "" {
			releaseLoginAttempt(attempt)
			resp := map[string]any{"require_totp": true, "push_auth_enabled": pushEnabled}
			if pushEnabled {
				if pc := s.pushAuthClient(); pc != nil {
					detail := "Web sign-in"
					if deviceID := verifiedDeviceID(r); deviceID != "" {
						detail = "App sign-in" + s.pushDeviceSuffix(deviceID)
					}
					sent, problem := s.askPhone(r, pc, user.ID,
						pushUser{Email: user.Email, Username: user.Username, FirstName: user.FirstName, LastName: user.LastName, Method: user.TOTPMethod},
						pendingPushAuth{Purpose: "login", Context: "Admin login"}, detail)
					if problem != nil {
						// The field names date from the one case once reported; every
						// client that reads them shows the message and offers a code.
						resp["push_setup_required"] = true
						resp["push_setup_message"] = problem.message
					} else {
						resp["push_request_id"] = sent.RequestID
						resp["push_expires_at"] = sent.ExpiresAt
					}
				}
			}
			jsonOK(w, resp)
			return
		}

		// Push auth path — verify the push request is approved.
		if req.PushAuthID != "" {
			pc := s.pushAuthClient()
			if pc == nil || !s.pushAuthEnabled() {
				releaseLoginAttempt(attempt)
				jsonError(w, http.StatusInternalServerError, "push auth not configured")
				return
			}
			approved, err := verifyBoundPushAuth(pc, req.PushAuthID, user.ID, "login")
			if err != nil {
				t := notChecked(w, attempt, err, approvalNotChecked)
				logFail("push approval could not be read ("+t.reason+")", t.status)
				return
			}
			if !approved {
				logFail("push auth not approved", http.StatusUnauthorized)
				s.secondStepFailed(r, user.ID, signInKey(user.Username), "approval request not approved")
				jsonError(w, http.StatusUnauthorized, "push auth not approved")
				return
			}
		} else if req.TOTPCode != "" {
			right, err := s.checkCode(ownerOf(user), "login", req.TOTPCode)
			if err != nil {
				t := notChecked(w, attempt, err, codeNotChecked)
				logFail("2FA code could not be checked ("+t.reason+")", t.status)
				return
			}
			if !right {
				logFail("bad totp", http.StatusUnauthorized)
				s.secondStepFailed(r, user.ID, signInKey(user.Username), "wrong 2FA code")
				jsonError(w, http.StatusUnauthorized, "invalid 2FA code")
				return
			}
		}
	}

	releaseLoginAttempt(attempt)

	// Link the installation to the user when the request proved it comes from a
	// registered device, and bind the token to it.
	deviceID := verifiedDeviceID(r)
	newDevice := false
	if deviceID != "" {
		var owner sql.NullString
		_ = s.db.Get(&owner, "SELECT user_id FROM installations WHERE id=?", deviceID)
		newDevice = owner.String != user.ID
		if _, err := s.db.Exec("UPDATE installations SET user_id=? WHERE id=?", user.ID, deviceID); err != nil {
			jsonError(w, http.StatusInternalServerError, "device link failed")
			return
		}
	}
	token, err := auth.IssueToken(user.ID, user.Username, user.IsAdmin,
		auth.TokenBinding{Version: user.TokenVersion, DeviceID: deviceID}, s.cfg.Auth.JWTSecret, s.cfg.Auth.TokenTTLDur)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "token error")
		return
	}
	clearLoginFailures(signInKey(req.Username))
	clearLoginFailures(signInKey(user.Username))

	s.audit.Log(audit.Entry{
		ActorUserID: user.ID, ActorUsername: user.Username,
		Method: r.Method, Path: r.URL.Path,
		Action:     "auth.login",
		TargetType: "user", TargetID: user.ID, TargetLabel: user.Username,
		StatusCode: http.StatusOK, Success: true,
		IP: remoteAddr(r), UserAgent: r.UserAgent(),
	})
	how := "Signed in with a password"
	if user.TOTPEnabled && req.PushAuthID != "" {
		how = "Signed in with a password and phone approval"
	} else if user.TOTPEnabled {
		how = "Signed in with a password and 2FA code"
	}
	if deviceID != "" {
		how += " in the app"
	} else {
		how += " in the web admin or without a verified device"
	}
	if newDevice {
		s.deviceLinked(r, user.ID, deviceID)
	}
	s.signInSucceeded(r, user, how+".", deviceID)

	s.signInResponse(w, user, token)
}

// signInResponse answers a successful sign-in. Until the account is set up,
// its token only reaches the setup routes, and the reply says what's left.
func (s *Server) signInResponse(w http.ResponseWriter, user model.User, token string) {
	resp := map[string]any{
		"token":        token,
		"user_id":      user.ID,
		"username":     user.Username,
		"is_admin":     user.IsAdmin,
		"totp_enabled": user.TOTPEnabled,
	}
	if n := s.setupNeedsFor(stateOf(user)); n.pending() {
		resp["setup_required"] = true
		resp["setup"] = n
	}
	jsonOK(w, resp)
}

func ownerOf(u model.User) codeOwner {
	return codeOwner{ID: u.ID, Email: u.Email, Method: u.TOTPMethod, Secret: u.TOTPSecret}
}

func stateOf(u model.User) setupState {
	return setupState{MustChangePassword: u.MustChangePassword, SetupComplete: u.SetupComplete, TOTPEnabled: u.TOTPEnabled}
}

// findLoginUser resolves what someone typed at sign-in, a username or an email
// address, to an active account. A username match wins, so an account whose
// username happens to be someone else's email address stays reachable.
func (s *Server) findLoginUser(login string) (model.User, error) {
	var user model.User
	err := s.db.Get(&user, `
		SELECT * FROM users
		WHERE (username=? OR email=?) AND is_active=1
		ORDER BY username=? DESC
		LIMIT 1`, login, login, login)
	return user, err
}

// disabledLoginName is the username of the account that login names when
// findLoginUser finds no active one, or empty when there is none at all.
func (s *Server) disabledLoginName(login string) string {
	var name string
	_ = s.db.Get(&name, "SELECT username FROM users WHERE username=? OR email=? ORDER BY username=? DESC LIMIT 1", login, login, login)
	return name
}

// Lockout state is keyed by a namespaced key, so no typed sign-in name can
// collide with another account's second-factor key.

// signInKey is the lockout key for failed sign-ins to an account name.
func signInKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	return "login:" + name
}

// secondFactorKey is the lockout key for wrong 2FA codes from someone who is
// already signed in (connect, turning 2FA off). It is separate from the
// sign-in key so that strangers guessing a person's password can't stop that
// person from connecting.
func secondFactorKey(userID string) string {
	return "2fa:" + userID
}

// passwordCheckKey limits password checks from someone already signed in.
func passwordCheckKey(userID string) string {
	return "password:" + userID
}

func loginLocked(key string) (time.Time, bool) {
	if key == "" {
		return time.Time{}, false
	}
	now := time.Now()
	loginFailMu.Lock()
	defer loginFailMu.Unlock()
	state, ok := loginFails[key]
	if !ok {
		return time.Time{}, false
	}
	if now.After(state.LockedUntil) {
		return time.Time{}, false
	}
	return state.LockedUntil, true
}

// reserveLoginAttempt counts an attempt up front and reports whether it may go
// on, or until when the account is locked. Call releaseLoginAttempt if the
// password turns out to be right.
//
// The attempt is the count it was added to. It is taken back from there and not
// from whatever count the key has by then, or attempts from before a lock ran
// out could take wrong guesses off the next one.
func reserveLoginAttempt(key string) (*loginFailure, time.Time, bool) {
	now := time.Now()
	loginFailMu.Lock()
	defer loginFailMu.Unlock()
	state := loginFails[key]
	if state != nil && now.Before(state.LockedUntil) {
		return nil, state.LockedUntil, false
	}
	if state == nil || now.Sub(state.WindowStart) > loginFailureWindow || !state.LockedUntil.IsZero() {
		state = &loginFailure{WindowStart: now} // nothing recent, or a lock that has run out
		loginFails[key] = state
	}
	state.Count++
	if state.Count >= loginLockThreshold {
		state.LockedUntil = now.Add(loginLockDuration)
	}
	return state, time.Time{}, true
}

// releaseLoginAttempt takes back a reserved attempt whose password was right.
func releaseLoginAttempt(attempt *loginFailure) {
	loginFailMu.Lock()
	defer loginFailMu.Unlock()
	attempt.Count--
	if attempt.Count < loginLockThreshold {
		attempt.LockedUntil = time.Time{}
	}
}

// giveBackAttempt takes back a reserved attempt that couldn't be checked: it was
// neither right nor wrong, and nobody learned which. No more than
// maxUncheckedAttempts are, and any after that count as wrong. So however
// someone makes the checks fail, for example by using up what ProIdentity
// allows this server, the number of attempts stays limited.
func giveBackAttempt(attempt *loginFailure) {
	loginFailMu.Lock()
	attempt.Unchecked++
	over := attempt.Unchecked > maxUncheckedAttempts
	loginFailMu.Unlock()
	if !over {
		releaseLoginAttempt(attempt)
	}
}

// notChecked answers when it isn't known whether a code or an approval is right.
// Nobody gets in, but the person did nothing wrong either: it isn't a failed
// attempt, and raises no alert. err was logged where it happened.
func notChecked(w http.ResponseWriter, attempt *loginFailure, err error, so string) *trouble {
	giveBackAttempt(attempt)
	t := askTrouble(err, so)
	t.write(w)
	return t
}

// What not being checked means for the person.
const (
	codeNotChecked     = "your code couldn't be checked"
	approvalNotChecked = "your approval couldn't be read"
)

func clearLoginFailures(key string) {
	if key == "" {
		return
	}
	loginFailMu.Lock()
	delete(loginFails, key)
	loginFailMu.Unlock()
}

var (
	totpUsedMu sync.Mutex
	totpUsed   = map[string]int64{} // userID|purpose -> last accepted step
)

// totpPurposes are what a code can be used for. The everyday ones may share a
// code: signing in (or linking the authenticator) and then connecting within the
// same 30 seconds, with the same code on screen, has to work. For the others,
// which a code seen at sign-in must not be good for, it has to be a new one.
var totpPurposes = map[string]struct{ everyday bool }{
	"login": {true}, "session": {true}, "enroll": {true},
	"passkey": {}, "confirm": {}, "disable": {},
}

// usedCodeMessage is the answer where a code that signed someone in is refused.
const usedCodeMessage = "invalid 2FA code, or one that was already used: wait for the next one"

// checkTOTP validates code against the user's active secret and consumes its
// time step for purpose (see totpPurposes): a later call for the same purpose
// only accepts a code from a later step, so an observed code can't be replayed.
func checkTOTP(userID, purpose, secret, code string) bool {
	if _, known := totpPurposes[purpose]; !known || secret == "" {
		return false
	}
	step, ok := auth.MatchTOTPStep(secret, strings.TrimSpace(code), time.Now())
	return ok && takeTOTPStep(userID, purpose, step)
}

// takeTOTPStep consumes the time step of a right code, and is false if one from it or a later one was used already.
func takeTOTPStep(userID, purpose string, step int64) bool {
	totpUsedMu.Lock()
	defer totpUsedMu.Unlock()
	for other, o := range totpPurposes {
		if other != purpose && o.everyday && totpPurposes[purpose].everyday {
			continue
		}
		if last, seen := totpUsed[userID+"|"+other]; seen && step <= last {
			return false
		}
	}
	useTOTPStep(userID, purpose, step)
	return true
}

// useTOTPStep records a used code. Call it with totpUsedMu held.
func useTOTPStep(userID, purpose string, step int64) {
	totpUsed[userID+"|"+purpose] = step
	// Entries older than the skew window can't block anything any more.
	if len(totpUsed) > 10000 {
		cur := time.Now().Unix() / 30
		for k, v := range totpUsed {
			if v < cur-2 {
				delete(totpUsed, k)
			}
		}
	}
}

// GET /api/v1/auth/me
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	var user model.User
	if err := s.db.Get(&user, "SELECT * FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	resp := map[string]any{
		"id":           user.ID,
		"username":     user.Username,
		"email":        user.Email,
		"first_name":   user.FirstName,
		"last_name":    user.LastName,
		"is_admin":     user.IsAdmin,
		"is_active":    user.IsActive,
		"totp_enabled": user.TOTPEnabled,
		"created_at":   user.CreatedAt,
		"permissions":  permsFrom(r),
	}
	// Sliding session: renew the token while the client is active so it never
	// hits the expiry wall. Capped by SessionMaxAge inside RefreshIfNeeded.
	if tok, refreshed, err := auth.RefreshIfNeeded(claims, s.cfg.Auth.JWTSecret, s.cfg.Auth.TokenTTLDur, s.cfg.Auth.SessionMaxAgeDur); err == nil && refreshed {
		resp["token"] = tok
	}
	jsonOK(w, resp)
}

// GET /api/v1/auth/permissions — full catalog of permission keys.
func (s *Server) handlePermCatalog(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, auth.PermCatalog())
}

// errSignedOut means the sign-in ended while the request was being handled.
var errSignedOut = errors.New("signed out")

// changeCredentials changes the caller's own row and ends every token they hold:
// one stolen earlier must not outlive the change. set and args are the columns
// to write, which may be none. It refuses when the sign-in this request came with
// has ended meanwhile, so that an admin's reset can't be undone by a request that
// was already on its way.
func changeCredentials(db sqlx.Execer, claims *auth.Claims, set string, args ...any) error {
	if set != "" {
		set += ", "
	}
	res, err := db.Exec("UPDATE users SET "+set+"token_version=token_version+1 WHERE id=? AND token_version=? AND is_active=1",
		append(args, claims.UserID, claims.TokenVersion)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errSignedOut
	}
	return nil
}

// nextToken is the caller's token after changeCredentials, so whoever made the
// change stays signed in.
func (s *Server) nextToken(claims *auth.Claims) (string, error) {
	authAt := time.Now()
	if claims.AuthAt != 0 {
		authAt = time.Unix(claims.AuthAt, 0)
	}
	return auth.IssueTokenAt(claims.UserID, claims.Username, claims.IsAdmin,
		auth.TokenBinding{Version: claims.TokenVersion + 1, DeviceID: claims.DeviceID, SessionID: claims.SessionID}, s.cfg.Auth.JWTSecret, s.cfg.Auth.TokenTTLDur, authAt)
}

// changeOwnCredentials is changeCredentials outside a transaction, with the
// answers to a refusal. It returns the new token, or false when it has answered.
func (s *Server) changeOwnCredentials(w http.ResponseWriter, claims *auth.Claims, failed, set string, args ...any) (string, bool) {
	err := changeCredentials(s.db, claims, set, args...)
	if errors.Is(err, errSignedOut) {
		jsonError(w, http.StatusUnauthorized, "you were signed out; sign in again")
		return "", false
	}
	var token string
	if err == nil {
		token, err = s.nextToken(claims)
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, failed)
		return "", false
	}
	return token, true
}

// tokenHash is how a token is stored for revocation: enough to recognise it, not to use it.
func tokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// sessionHash is how a whole sign-in is stored for revocation. A token from
// before session ids only has itself to go by.
func sessionHash(sessionID, raw string) string {
	if sessionID == "" {
		return tokenHash(raw)
	}
	return tokenHash("session:" + sessionID)
}

// POST /api/v1/auth/logout — ends this sign-in, including tokens it held before
// a refresh; with {"everywhere": true} all of the user's tokens.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Everywhere bool `json:"everywhere"`
	}
	_ = decode(r, &req) // the body is optional
	claims := claimsFrom(r)
	if req.Everywhere {
		if _, err := s.db.Exec("UPDATE users SET token_version=token_version+1 WHERE id=?", claims.UserID); err != nil {
			jsonError(w, http.StatusInternalServerError, "logout failed")
			return
		}
		jsonOK(w, map[string]bool{"ok": true})
		return
	}
	// The last token of a sign-in can be issued just before the maximum age, and
	// then lives one more TTL. Nothing of it can be valid after that.
	started := time.Now()
	if claims.AuthAt != 0 {
		started = time.Unix(claims.AuthAt, 0)
	}
	expires := started.Add(s.cfg.Auth.SessionMaxAgeDur + s.cfg.Auth.TokenTTLDur)
	if claims.ExpiresAt != nil && claims.ExpiresAt.After(expires) {
		expires = claims.ExpiresAt.Time
	}
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if _, err := s.db.Exec("INSERT IGNORE INTO revoked_tokens (token_hash, expires_at) VALUES (?, ?), (?, ?)",
		tokenHash(raw), expires.UTC(), sessionHash(claims.SessionID, raw), expires.UTC()); err != nil {
		jsonError(w, http.StatusInternalServerError, "logout failed")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// POST /api/v1/auth/change-password
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil || req.NewPassword == "" {
		jsonError(w, http.StatusBadRequest, "current_password and new_password required")
		return
	}
	claims := claimsFrom(r)
	var user model.User
	if err := s.db.Get(&user, "SELECT * FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	// A stolen token must not be a way to try passwords without limit.
	attempt, lockedUntil, ok := reserveLoginAttempt(passwordCheckKey(user.ID))
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", time.Until(lockedUntil).Seconds()))
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.CurrentPassword) {
		jsonError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	releaseLoginAttempt(attempt)
	// Replacing a password an admin set: the person's own must be a real one.
	if user.MustChangePassword {
		if len([]rune(req.NewPassword)) < 8 {
			jsonError(w, http.StatusBadRequest, "the new password must have at least 8 characters")
			return
		}
		if req.NewPassword == req.CurrentPassword {
			jsonError(w, http.StatusBadRequest, "choose a password different from the one you were given")
			return
		}
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "hash error")
		return
	}
	token, ok := s.changeOwnCredentials(w, claims, "update failed", "password_hash=?, must_change_password=0", hash)
	if !ok {
		return
	}
	s.credentialChanged(r, claims.UserID, notify.PasswordChanged, "The person changed their password.")
	jsonOK(w, map[string]any{"ok": true, "token": token})
}

// POST /api/v1/auth/totp/setup — initiate TOTP setup for authenticated user.
// The new secret is staged; the active one (if any) is untouched until
// /auth/totp/confirm proves the new one works. While 2FA is on, setup is
// refused: turning it off first needs a current code, so a stolen session
// token alone can't swap in an attacker's authenticator. Adding one later needs
// the password for the same reason (see mayAdd2FA).
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	_ = decode(r, &req) // the body is optional
	claims := claimsFrom(r)
	var enabled bool
	if err := s.db.Get(&enabled, "SELECT totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	if enabled {
		jsonError(w, http.StatusConflict, "2FA is already on: turn it off first, then set it up again")
		return
	}
	if s.proIdentity2FA() {
		jsonError(w, http.StatusConflict, "This server uses the ProIdentity app for 2FA.")
		return
	}
	if !s.mayAdd2FA(w, claims.UserID, req.Password) {
		return
	}
	secret, uri, err := auth.GenerateTOTP(claims.Username, "ProIdentity Access")
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "generate totp failed")
		return
	}
	stored, err := s.key.Seal(storagekey.TOTPPendingSecret, claims.UserID, []byte(secret))
	if err == nil {
		_, err = s.db.Exec("UPDATE users SET totp_pending_secret=? WHERE id=?", stored, claims.UserID)
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "store secret failed")
		return
	}
	jsonOK(w, map[string]string{"secret": secret, "uri": uri})
}

// POST /api/v1/auth/totp/confirm — verify code and enable TOTP
func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	claims := claimsFrom(r)
	var pending *string
	if err := s.db.Get(&pending, "SELECT totp_pending_secret FROM users WHERE id=?", claims.UserID); err != nil || pending == nil {
		jsonError(w, http.StatusBadRequest, "no pending TOTP setup")
		return
	}
	// Again, as the secret may have been handed out while the account was still
	// being set up.
	if !s.mayAdd2FA(w, claims.UserID, req.Password) {
		return
	}
	// Moved to its new column, it is encrypted for that one.
	stored := ""
	secret, err := s.key.Open(storagekey.TOTPPendingSecret, claims.UserID, *pending)
	if err == nil {
		stored, err = s.key.Seal(storagekey.TOTPSecret, claims.UserID, secret)
	}
	if err != nil {
		log.Printf("2FA setup of user %s: %v", claims.UserID, err)
		jsonError(w, http.StatusInternalServerError, "enable totp failed")
		return
	}
	step, ok := auth.MatchTOTPStep(string(secret), strings.TrimSpace(req.Code), time.Now())
	if !ok {
		jsonError(w, http.StatusBadRequest, "invalid code")
		return
	}
	// The secret the code was checked against, even if another one was begun
	// since.
	token, ok := s.changeOwnCredentials(w, claims, "enable totp failed",
		"totp_secret=?, totp_pending_secret=NULL, totp_enabled=1, totp_method=?, setup_complete=1", stored, totpMethodLocal)
	if !ok {
		return
	}
	totpUsedMu.Lock()
	useTOTPStep(claims.UserID, "enroll", step)
	totpUsedMu.Unlock()
	s.credentialChanged(r, claims.UserID, notify.TwoFactorOn, "The person linked an authenticator app.")
	jsonOK(w, map[string]any{"ok": true, "token": token})
}

// POST /api/v1/auth/totp/disable
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	claims := claimsFrom(r)
	var user model.User
	if err := s.db.Get(&user, "SELECT * FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	if user.TOTPEnabled && s.require2FA() {
		jsonError(w, http.StatusForbidden, "This server requires 2FA, so it can't be turned off. An administrator can reset it.")
		return
	}
	if !user.TOTPEnabled {
		// Nothing to turn off. Going on would mark the account as not set up
		// yet, and then 2FA could be added without the password.
		jsonOK(w, map[string]any{"ok": true})
		return
	}
	// Counted before the check, like a password at sign-in.
	key := secondFactorKey(user.ID)
	attempt, lockedUntil, ok := reserveLoginAttempt(key)
	if !ok {
		w.Header().Set("Retry-After", retryAfter(lockedUntil))
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	right, err := s.checkCode(ownerOf(user), "disable", req.Code)
	if err != nil {
		notChecked(w, attempt, err, codeNotChecked)
		return
	}
	if !right {
		s.secondStepFailed(r, user.ID, key, "wrong 2FA code while turning 2FA off")
		jsonError(w, http.StatusUnauthorized, usedCodeMessage)
		return
	}
	releaseLoginAttempt(attempt)
	// Not set up any more: if 2FA becomes required, this account is asked too.
	token, ok := s.changeOwnCredentials(w, claims, "disable totp failed",
		"totp_enabled=0, totp_secret=NULL, totp_pending_secret=NULL, totp_method=?, setup_complete=0", totpMethodLocal)
	if !ok {
		return
	}
	s.credentialChanged(r, claims.UserID, notify.TwoFactorOff, "The person turned their 2FA off.")
	jsonOK(w, map[string]any{"ok": true, "token": token})
}

// POST /api/v1/auth/passkey/register/begin
//
// A passkey signs in without a password or 2FA, so adding one needs both again:
// otherwise a stolen session token could add a permanent way in.
func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	var user model.User
	if err := s.db.Get(&user, "SELECT * FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		jsonError(w, http.StatusBadRequest, "password required")
		return
	}
	// Two limits: wrong passwords here must not lock the 2FA attempts that
	// connecting to the VPN depends on, and only someone who got past the
	// password gets to guess codes.
	attempt, lockedUntil, ok := reserveLoginAttempt(passwordCheckKey(user.ID))
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", time.Until(lockedUntil).Seconds()))
		jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		jsonError(w, http.StatusUnauthorized, "invalid password")
		return
	}
	releaseLoginAttempt(attempt)
	if user.TOTPEnabled {
		attempt, lockedUntil, ok := reserveLoginAttempt(secondFactorKey(user.ID))
		if !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", time.Until(lockedUntil).Seconds()))
			jsonError(w, http.StatusTooManyRequests, "too many failed attempts")
			return
		}
		right, err := s.checkCode(ownerOf(user), "passkey", req.TOTPCode)
		if err != nil {
			notChecked(w, attempt, err, codeNotChecked)
			return
		}
		if !right {
			jsonError(w, http.StatusUnauthorized, usedCodeMessage)
			return
		}
		releaseLoginAttempt(attempt)
	}

	var passkeys []*model.Passkey
	s.db.Select(&passkeys, "SELECT * FROM passkeys WHERE user_id=?", user.ID)

	waUser := &auth.WebAuthnUser{User: &user, Passkeys: passkeys}
	creation, sessionData, err := s.wa.BeginRegistration(waUser,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("begin registration: %v", err))
		return
	}

	sdBytes, _ := auth.MarshalSession(sessionData)
	waMu.Lock()
	waPending[user.ID+"_reg"] = &pendingWA{data: sdBytes, userID: user.ID, expiresAt: time.Now().Add(5 * time.Minute)}
	waMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(creation)
}

// POST /api/v1/auth/passkey/register/finish
func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var name string
	if v := r.URL.Query().Get("name"); v != "" {
		name = v
	} else {
		name = "Passkey"
	}

	claims := claimsFrom(r)
	waMu.Lock()
	pending := waPending[claims.UserID+"_reg"]
	waMu.Unlock()
	if pending == nil || time.Now().After(pending.expiresAt) {
		jsonError(w, http.StatusBadRequest, "no pending registration")
		return
	}

	sd, err := auth.UnmarshalSession(pending.data)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "session data error")
		return
	}

	var user model.User
	s.db.Get(&user, "SELECT * FROM users WHERE id=?", claims.UserID)
	var passkeys []*model.Passkey
	s.db.Select(&passkeys, "SELECT * FROM passkeys WHERE user_id=?", user.ID)
	waUser := &auth.WebAuthnUser{User: &user, Passkeys: passkeys}

	cred, err := s.wa.FinishRegistration(waUser, *sd, r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("finish registration: %v", err))
		return
	}

	id := newUUID()
	if err := s.storePasskey(claims, id, name, cred); errors.Is(err, errSignedOut) {
		jsonError(w, http.StatusUnauthorized, "you were signed out; sign in again")
		return
	} else if err != nil {
		jsonError(w, http.StatusInternalServerError, "save passkey failed")
		return
	}

	waMu.Lock()
	delete(waPending, claims.UserID+"_reg")
	waMu.Unlock()

	s.audit.Log(audit.Entry{
		ActorUserID: user.ID, ActorUsername: user.Username,
		Method: r.Method, Path: r.URL.Path,
		Action:     "auth.passkey.add",
		TargetType: "passkey", TargetID: id, TargetLabel: name,
		StatusCode: http.StatusOK, Success: true,
		IP: remoteAddr(r), UserAgent: r.UserAgent(),
	})
	s.credentialChanged(r, user.ID, notify.PasskeyAdded, "A passkey was added. It signs in without a password or 2FA.")
	token, err := s.nextToken(claims)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "save passkey failed")
		return
	}
	jsonOK(w, map[string]string{"id": id, "name": name, "token": token})
}

// storePasskey saves a new passkey and ends the person's other sign-ins, unless
// the one that asked for it has ended. The row lock puts it either before an
// admin's reset, which then removes the passkey, or after it, where it is refused.
func (s *Server) storePasskey(claims *auth.Claims, id, name string, cred *webauthn.Credential) error {
	tx, err := s.db.Beginx()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := changeCredentials(tx, claims, ""); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO passkeys (id, user_id, name, credential_id, public_key, sign_count, aaguid)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, claims.UserID, name, cred.ID, cred.PublicKey, cred.Authenticator.SignCount, fmt.Sprintf("%x", cred.Authenticator.AAGUID),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// POST /api/v1/auth/passkey/login/begin  (unauthenticated)
func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := decode(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}

	user, err := s.findLoginUser(req.Username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// The same answer for an unknown name (user.ID is empty then) as for an
	// account without passkeys, so it doesn't reveal which names exist.
	var passkeys []*model.Passkey
	s.db.Select(&passkeys, "SELECT * FROM passkeys WHERE user_id=?", user.ID)
	if len(passkeys) == 0 {
		jsonError(w, http.StatusBadRequest, "no passkey for this name, sign in with the password")
		return
	}

	waUser := &auth.WebAuthnUser{User: &user, Passkeys: passkeys}
	assertion, sessionData, err := s.wa.BeginLogin(waUser, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("begin login: %v", err))
		return
	}

	sdBytes, _ := auth.MarshalSession(sessionData)
	loginID := addPasskeyLogin(&pendingWA{data: sdBytes, userID: user.ID, expiresAt: time.Now().Add(5 * time.Minute)})
	jsonOK(w, struct {
		*protocol.CredentialAssertion
		LoginID string `json:"login_id"`
	}{assertion, loginID})
}

// POST /api/v1/auth/passkey/login/finish?login_id=...  (unauthenticated)
func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	pending := takePasskeyLogin(r.URL.Query().Get("login_id"))
	if pending == nil {
		jsonError(w, http.StatusBadRequest, "this passkey sign-in has expired, start again")
		return
	}
	var user model.User
	if err := s.db.Get(&user, "SELECT * FROM users WHERE id=? AND is_active=1", pending.userID); err != nil {
		jsonError(w, http.StatusUnauthorized, "passkey auth failed")
		return
	}

	sd, err := auth.UnmarshalSession(pending.data)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "session data error")
		return
	}

	var passkeys []*model.Passkey
	s.db.Select(&passkeys, "SELECT * FROM passkeys WHERE user_id=?", user.ID)
	waUser := &auth.WebAuthnUser{User: &user, Passkeys: passkeys}

	cred, err := s.wa.FinishLogin(waUser, *sd, r)
	if err != nil {
		s.audit.Log(audit.Entry{
			ActorUserID: user.ID, ActorUsername: user.Username,
			Method: r.Method, Path: r.URL.Path,
			Action:     "auth.passkey.fail",
			TargetType: "user", TargetID: user.ID, TargetLabel: user.Username,
			StatusCode: http.StatusUnauthorized, Success: false, ErrorMessage: err.Error(),
			IP: remoteAddr(r), UserAgent: r.UserAgent(),
		})
		// There is no lock on passkeys; repeats are still worth knowing.
		s.secondStepFailed(r, user.ID, "", "failed passkey sign-in")
		jsonError(w, http.StatusUnauthorized, "passkey auth failed")
		return
	}

	// Update sign count
	s.db.Exec("UPDATE passkeys SET sign_count=? WHERE credential_id=?", cred.Authenticator.SignCount, cred.ID)
	// Which one it was: admins see when each was last used.
	used := map[string]string{}
	for _, p := range passkeys {
		if bytes.Equal(p.CredentialID, cred.ID) {
			used["passkey_id"], used["passkey"] = p.ID, p.Name
		}
	}

	token, err := auth.IssueToken(user.ID, user.Username, user.IsAdmin,
		auth.TokenBinding{Version: user.TokenVersion}, s.cfg.Auth.JWTSecret, s.cfg.Auth.TokenTTLDur)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "token error")
		return
	}
	s.audit.Log(audit.Entry{
		ActorUserID: user.ID, ActorUsername: user.Username,
		Method: r.Method, Path: r.URL.Path,
		Action:     "auth.login.passkey",
		TargetType: "user", TargetID: user.ID, TargetLabel: user.Username,
		StatusCode: http.StatusOK, Success: true,
		IP: remoteAddr(r), UserAgent: r.UserAgent(),
		Detail: used,
	})
	s.signInSucceeded(r, user, "Signed in with a passkey.", "")

	s.signInResponse(w, user, token)
}

// GET /api/v1/auth/passkeys — list user's passkeys
func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	passkeys := []model.Passkey{}
	s.db.Select(&passkeys, "SELECT id, user_id, name, created_at FROM passkeys WHERE user_id=?", claims.UserID)
	jsonOK(w, passkeys)
}

// DELETE /api/v1/auth/passkeys/{id}
func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r)
	id := chi.URLParam(r, "id")
	res, err := s.db.Exec("DELETE FROM passkeys WHERE id=? AND user_id=?", id, claims.UserID)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		jsonOK(w, map[string]bool{"ok": true})
		return
	}
	token, ok := s.changeOwnCredentials(w, claims, "delete failed", "")
	if !ok {
		return
	}
	jsonOK(w, map[string]any{"ok": true, "token": token})
}
