package api

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"proidentity/internal/audit"
	"proidentity/internal/pushauth"
	"proidentity/internal/storagekey"
	"proidentity/internal/textsafe"
)

var (
	pushClientMu  sync.Mutex
	pushClientKey string
	pushClient    *pushauth.Client

	// pushPendingMu guards everything about open requests, here and in pushask.go.
	// Never hold it while calling ProIdentity: that can take seconds.
	pushPendingMu sync.Mutex
	pushPending   = map[string]pendingPushAuth{}

	// pushWatchInterval is how often an open request is looked at.
	pushWatchInterval = 3 * time.Second
)

// ProIdentity expires a request two minutes after it is made.
const pushTTLSeconds = 120

type pendingPushAuth struct {
	UserID  string
	Purpose string
	Context string
	// Requester is the device that proved its key when asking, or "". Only that
	// requester is ever given this request again: anyone else holding the ID
	// could use the owner's approval.
	Requester string
	// Source is who is counted against the limit on open requests.
	Source string
	// Trusted: the requester is a device that completed a sign-in as this user.
	Trusted  bool
	ClientIP string
	// Final is set once the person answered with anything but approval, or it
	// ran out: the request can't be used, and its status can still be read.
	Final string
	// Consuming is set while one caller is turning an approval into a sign-in.
	Consuming bool
	CreatedAt time.Time
	ExpiresAt time.Time
}

func (s *Server) pushAuthEnabled() bool {
	var val string
	if err := s.db.Get(&val, "SELECT value FROM settings WHERE `key`='push_auth_enabled'"); err != nil {
		return false
	}
	return val == "true" || val == "1"
}

// pushAPIKey is the ProIdentity API key, "" when there is none that can be used.
func (s *Server) pushAPIKey() string {
	key, err := s.secretSetting(storagekey.PushAPIKey)
	if err != nil {
		log.Printf("ProIdentity API key: %v", err)
	}
	return key
}

func (s *Server) pushAuthClient() *pushauth.Client {
	apiKey := s.pushAPIKey()
	if apiKey == "" {
		return nil
	}
	pushClientMu.Lock()
	defer pushClientMu.Unlock()
	base := pushBaseURL()
	if pushClient == nil || pushClientKey != apiKey+"\x00"+base {
		pushClient = pushauth.NewClientWithBaseURL(apiKey, base, nil)
		pushClientKey = apiKey + "\x00" + base
	}
	return pushClient
}

// pushBaseURL is the ProIdentity service to talk to: "" for production. Only the
// environment can change it (for the development service and for tests), never
// a setting, as whoever answers there decides who gets signed in. It must be
// https, except on this machine.
func pushBaseURL() string {
	raw := strings.TrimRight(strings.TrimSpace(os.Getenv("PROIDENTITY_PUSH_BASE_URL")), "/")
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" {
		host := u.Hostname()
		if u.Scheme == "https" || (u.Scheme == "http" && (host == "127.0.0.1" || host == "::1")) {
			return raw
		}
	}
	log.Printf("warn: PROIDENTITY_PUSH_BASE_URL ignored: it must be an https address")
	return ""
}

// pushRequester says who is asking, as far as that can be proven. A request
// without a device key proof (the web admin, or a bare token) has no identity,
// so it always gets a request of its own.
func (s *Server) pushRequester(r *http.Request, userID string) (requester, source string, trusted bool) {
	id := verifiedDeviceID(r)
	if id == "" {
		return "", "ip:" + remoteAddr(r), false
	}
	// A device is linked to a user only by signing in as them, which anyone can't
	// do. Registering a device is open to everyone, so a new one isn't trusted.
	var n int
	if s.db != nil {
		_ = s.db.Get(&n, "SELECT COUNT(*) FROM installations WHERE id=? AND user_id=? AND is_active=1", id, userID)
	}
	return id, "device:" + id, n > 0
}

// A request of one's own each time means someone with the password could fill
// the person's phone with them, so the open ones are limited. Everyone who
// isn't one of the person's own devices shares one allowance, so they can't use
// up the allowance those devices have.
const (
	maxOpenPushPerSource = 3
	maxOpenPushUntrusted = 8
)

const pushTooManyMessage = "Too many approval requests are waiting. Answer one in the ProIdentity app, or try again in two minutes."

// tooManyOpenPushAuths reports whether another request must wait. Those still on
// their way to ProIdentity count too. Call it with pushPendingMu held.
func tooManyOpenPushAuths(userID, source string, trusted bool) bool {
	now := time.Now()
	fromSource, untrusted := 0, 0
	count := func(p pendingPushAuth) {
		if p.UserID != userID {
			return
		}
		if !p.Trusted {
			untrusted++
		}
		if p.Source == source {
			fromSource++
		}
	}
	for _, p := range pushPending {
		if p.Final == "" && !now.After(p.ExpiresAt) {
			count(p)
		}
	}
	for a := range phoneAsks {
		if a.sending {
			count(a.pendingPushAuth)
		}
	}
	return fromSource >= maxOpenPushPerSource || (!trusted && untrusted >= maxOpenPushUntrusted)
}

// keepPushAuth adds a request to the open ones. Call it with pushPendingMu held.
func keepPushAuth(requestID string, p pendingPushAuth, ttlSeconds int) pendingPushAuth {
	p.CreatedAt = time.Now()
	p.ExpiresAt = p.CreatedAt.Add(time.Duration(ttlSeconds) * time.Second)
	pushPending[requestID] = p
	return p
}

func forgetPushAuth(requestID string) {
	pushPendingMu.Lock()
	delete(pushPending, requestID)
	pushPendingMu.Unlock()
}

// markPushFinal records that a request can no longer be approved.
func markPushFinal(requestID, status string) {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if p, ok := pushPending[requestID]; ok {
		pushPending[requestID] = finished(p, status)
	}
}

// finished is p after ProIdentity gave its final status. A denial counts once,
// whoever reads it first. Call it with pushPendingMu held.
func finished(p pendingPushAuth, status string) pendingPushAuth {
	if p.Final == "" {
		p.Final = status
		if status == "denied" {
			notePushDenied(p, time.Now())
		}
	}
	return p
}

// findReusablePendingPushAuth returns this requester's own open request, so a
// client that asks twice doesn't send two notifications.
func findReusablePendingPushAuth(ctx context.Context, pc *pushauth.Client, userID, purpose, detail, requester string) (string, pendingPushAuth, bool) {
	if requester == "" {
		return "", pendingPushAuth{}, false
	}
	type candidate struct {
		id      string
		pending pendingPushAuth
	}

	now := time.Now()
	var candidates []candidate
	pushPendingMu.Lock()
	for id, pending := range pushPending {
		if now.After(pending.ExpiresAt) || pending.Final != "" || pending.Consuming {
			continue
		}
		if pending.UserID == userID && pending.Purpose == purpose && pending.Context == detail && pending.Requester == requester {
			candidates = append(candidates, candidate{id: id, pending: pending})
		}
	}
	pushPendingMu.Unlock()

	for _, cand := range candidates {
		st, err := pc.PollStatus(ctx, cand.id)
		noteProIdentityAnswer(err)
		if err != nil {
			// For very recent requests, prefer local reuse over creating a
			// duplicate notification when the status endpoint is briefly slow.
			if time.Since(cand.pending.CreatedAt) < 10*time.Second {
				return cand.id, cand.pending, true
			}
			if ctx.Err() != nil {
				break // no time left to ask about the others
			}
			continue
		}
		switch st.Status {
		case "pending":
			return cand.id, cand.pending, true
		case "denied", "expired":
			markPushFinal(cand.id, st.Status)
		}
	}

	return "", pendingPushAuth{}, false
}

// verifyBoundPushAuth accepts an approved push request at most once, and only
// for the user and purpose it was created for (the ProIdentity Cloud docs:
// treat "approved" as valid only for a request you created, and only once).
// The request is claimed before asking the cloud, so two concurrent calls can't
// both see "approved"; it is released only while the person hasn't answered
// yet, so they can retry.
//
// An error means that ProIdentity couldn't say whether it was approved: answer
// with notChecked. It is never a reason to let anyone in.
func verifyBoundPushAuth(pc *pushauth.Client, requestID, userID, purpose string) (approved bool, err error) {
	pushPendingMu.Lock()
	pending, ok := pushPending[requestID]
	if !ok || pending.Consuming || pending.Final != "" ||
		pending.UserID != userID || pending.Purpose != purpose || time.Now().After(pending.ExpiresAt) {
		pushPendingMu.Unlock()
		return false, nil
	}
	pending.Consuming = true
	pushPending[requestID] = pending
	pushPendingMu.Unlock()

	release := func(final string) {
		pushPendingMu.Lock()
		if p, ok := pushPending[requestID]; ok {
			p.Consuming = false
			if final != "" {
				p = finished(p, final)
			}
			pushPending[requestID] = p
		}
		pushPendingMu.Unlock()
	}
	// Not tied to the caller's connection, or an approval could be read and lost.
	ctx, cancel := context.WithTimeout(context.Background(), answerLimit)
	defer cancel()
	st, err := pc.PollStatus(ctx, requestID)
	if apiErr, refused := pushauth.AsAPIError(err); refused && apiErr.Status == http.StatusNotFound && apiErr.Code == "not_found" {
		// An answer after all: ProIdentity has no such request, and never will.
		release("expired")
		return false, nil
	}
	if err != nil {
		release("")
		log.Printf("push approval of user %s (%s) could not be read: %s", userID, purpose, describe(err))
		return false, err
	}
	switch st.Status {
	case "approved":
		forgetPushAuth(requestID)
		return true, nil
	case "pending":
		release("")
	default:
		release(st.Status)
	}
	return false, nil
}

func lookupPendingPushAuth(requestID string) (pendingPushAuth, bool) {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()

	pending, ok := pushPending[requestID]
	if !ok || time.Now().After(pending.ExpiresAt) {
		return pendingPushAuth{}, false
	}
	return pending, true
}

// watchPushAuth follows one request to its end. A client that closes after the
// push is sent never asks again, and a denial is the clearest sign that someone
// else has the password, so it must not depend on anyone asking.
func (s *Server) watchPushAuth(pc *pushauth.Client, requestID string) {
	interval := pushWatchInterval
	go func() {
		for {
			time.Sleep(interval)
			pushPendingMu.Lock()
			p, ok := pushPending[requestID]
			pushPendingMu.Unlock()
			if !ok {
				return // used for a sign-in
			}
			if p.Consuming {
				continue
			}
			expired := time.Now().After(p.ExpiresAt)
			outcome := p.Final
			if outcome == "" {
				st, err := pc.PollStatus(context.Background(), requestID)
				switch {
				case err != nil && !expired:
					continue
				case err == nil && (st.Status == "denied" || st.Status == "expired"):
					outcome = st.Status
				case err == nil && st.Status == "approved":
					if !expired {
						continue // waiting for the client to use it
					}
				case expired:
					outcome = "expired"
				default:
					continue
				}
				if outcome != "" {
					markPushFinal(requestID, outcome)
				}
			}
			if outcome != "" {
				s.recordPushOutcome(p, outcome)
			}
			// Keep the answer readable for a client that is still polling.
			if wait := time.Until(p.ExpiresAt); wait > 0 {
				time.Sleep(wait)
			}
			forgetPushAuth(requestID)
			return
		}
	}()
}

// recordPushOutcome writes a denied or unanswered request to the audit log.
func (s *Server) recordPushOutcome(p pendingPushAuth, outcome string) {
	s.recordPushEvent("auth.push."+outcome, p.UserID, p.ClientIP, p.Context)
}

func (s *Server) recordPushEvent(action, userID, ip, detail string) {
	var username string
	_ = s.db.Get(&username, "SELECT username FROM users WHERE id=?", userID)
	s.audit.Log(audit.Entry{
		ActorUserID: userID, ActorUsername: username,
		Method: "-", Path: "proidentity",
		Action:     action,
		TargetType: "user", TargetID: userID, TargetLabel: username,
		StatusCode: http.StatusOK, Success: false,
		ErrorMessage: detail,
		IP:           ip,
	})
	s.alertPushOutcome(action, userID, ip, detail)
}

// pushSetupMessage is shown when a person's ProIdentity Cloud account was
// just set up on their first request.
const pushSetupMessage = "Your ProIdentity account was created. Install the ProIdentity app, finish its setup, then try again."

// pushFailure turns a refused request into what to tell the person, and the
// status to answer with. The service's own words go to the log only.
//
// linked: the person's codes are in the ProIdentity app, so ProIdentity checks
// them. When it doesn't answer or refuses this server, a code is no way out.
func pushFailure(err error, linked bool) *trouble {
	pick := func(local, inApp string) string {
		if linked {
			return inApp
		}
		return local
	}
	if pushauth.NeedsSetup(err) {
		return &trouble{message: pushSetupMessage, reason: "user_created_needs_setup", status: http.StatusConflict}
	}
	apiErr, ok := pushauth.AsAPIError(err)
	if !ok {
		return &trouble{reason: "unreachable", status: http.StatusBadGateway, message: pick(
			"ProIdentity can't be reached right now. Use a code from your authenticator, or try again.",
			"ProIdentity can't be reached right now. Try again in a few minutes.")}
	}
	if wait, limited := pushauth.RateLimited(err); limited {
		// Codes have a limit of their own.
		return &trouble{reason: "rate_limited", status: http.StatusTooManyRequests, retry: wait, message: pick(
			"Too many approval requests right now. Wait a minute and try again, or use a code from your authenticator.",
			"Too many approval requests right now. Wait a minute and try again, or use a code from the ProIdentity app.")}
	}
	switch {
	case apiErr.Code == "user_not_allowed":
		return &trouble{message: "ProIdentity doesn't allow push approval for your account. Ask your administrator.", reason: apiErr.Code, status: http.StatusConflict}
	case apiErr.Status == http.StatusNotFound:
		return &trouble{message: "Your email address isn't a member of the ProIdentity organisation. Ask your administrator.", reason: "not_member", status: http.StatusConflict}
	case apiErr.Code == "email_domain_not_trusted" || apiErr.Code == "autocreate_not_configured":
		return &trouble{message: "ProIdentity couldn't create an account for your email address. Ask your administrator.", reason: apiErr.Code, status: http.StatusConflict}
	case apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden:
		return &trouble{reason: "key_refused", status: http.StatusBadGateway, message: pick(
			"Push approval isn't set up correctly on this server. Use a code from your authenticator and tell your administrator.",
			"Push approval isn't set up correctly on this server. Tell your administrator.")}
	}
	return &trouble{reason: "service_error", status: http.StatusBadGateway, message: pick(
		"ProIdentity couldn't send the approval request. Use a code from your authenticator, or try again.",
		"ProIdentity couldn't send the approval request. Try again in a few minutes.")}
}

// pushDisplayName is the name ProIdentity Cloud gives an account it creates
// on a person's first request.
func pushDisplayName(first, last, username string) string {
	if name := strings.TrimSpace(strings.TrimSpace(first) + " " + strings.TrimSpace(last)); name != "" {
		return name
	}
	return username
}

// pushUser is what a request needs to know about the person.
type pushUser struct {
	Email     string `db:"email"`
	Username  string `db:"username"`
	FirstName string `db:"first_name"`
	LastName  string `db:"last_name"`
	Method    string `db:"totp_method"`
}

// pushDeviceSuffix names the device that is asking, when it proved who it is.
func (s *Server) pushDeviceSuffix(deviceID string) string {
	if deviceID == "" {
		return ""
	}
	if name := textsafe.Clean(s.deviceName(deviceID), 60); name != "" {
		return " from " + name
	}
	return ""
}

// connectDetail is the phone text for a VPN connection. The apps send their own
// wording, which isn't shown: anyone with a token could write anything there.
// The server it names is used only when it is one the person has.
func (s *Server) connectDetail(userID string, isAdmin bool, clientText, deviceID string) string {
	var names []string
	query := `SELECT s.name FROM wg_servers s JOIN user_server_access a ON a.server_id = s.id WHERE a.user_id = ? AND s.is_active = 1`
	args := []any{userID}
	if isAdmin {
		query, args = "SELECT name FROM wg_servers WHERE is_active = 1", nil
	}
	if err := s.db.Select(&names, query, args...); err != nil {
		log.Printf("warn: push detail: %v", err)
	}
	best := ""
	for _, name := range names {
		if len(name) > len(best) && strings.Contains(clientText, name) {
			best = name
		}
	}
	detail := "VPN connection"
	if best != "" {
		detail = "VPN connection to " + textsafe.Truncate(best, 80)
	}
	return detail + s.pushDeviceSuffix(deviceID)
}

// POST /api/v1/auth/push — create a push auth request for the current user
func (s *Server) handlePushAuthCreate(w http.ResponseWriter, r *http.Request) {
	if !s.pushAuthEnabled() {
		jsonError(w, http.StatusBadRequest, "push auth not enabled")
		return
	}
	pc := s.pushAuthClient()
	if pc == nil {
		jsonError(w, http.StatusInternalServerError, "push auth not configured")
		return
	}

	claims := claimsFrom(r)
	var u pushUser
	if err := s.db.Get(&u, "SELECT email, username, first_name, last_name, totp_method FROM users WHERE id=?", claims.UserID); err != nil {
		jsonError(w, http.StatusInternalServerError, "user not found")
		return
	}

	var req struct {
		Context string `json:"context"`
	}
	_ = decode(r, &req)
	detail := s.connectDetail(claims.UserID, claims.IsAdmin, req.Context, verifiedDeviceID(r))

	sent, problem := s.askPhone(r, pc, claims.UserID, u, pendingPushAuth{Purpose: "session", Context: detail}, detail)
	if problem != nil {
		problem.write(w)
		return
	}
	jsonOK(w, map[string]any{
		"request_id": sent.RequestID,
		"status":     sent.Status,
		"expires_at": sent.ExpiresAt,
	})
}

// writePushStatus answers a client's poll. Only the status is passed on.
func (s *Server) writePushStatus(w http.ResponseWriter, pc *pushauth.Client, requestID string, pending pendingPushAuth) {
	if pending.Final != "" {
		jsonOK(w, map[string]string{"status": pending.Final})
		return
	}
	st, err := pc.PollStatus(context.Background(), requestID)
	if err != nil {
		log.Printf("push auth status: %v", err)
		jsonError(w, http.StatusBadGateway, "ProIdentity can't be reached right now")
		return
	}
	if st.Status == "denied" || st.Status == "expired" {
		markPushFinal(requestID, st.Status)
	}
	jsonOK(w, map[string]string{"status": st.Status})
}

// GET /api/v1/auth/push/{id} — poll push auth status
func (s *Server) handlePushAuthPoll(w http.ResponseWriter, r *http.Request) {
	pc := s.pushAuthClient()
	if pc == nil {
		jsonError(w, http.StatusInternalServerError, "push auth not configured")
		return
	}
	reqID := chi.URLParam(r, "id")
	claims := claimsFrom(r)
	pending, ok := lookupPendingPushAuth(reqID)
	if !ok || pending.UserID != claims.UserID || (pending.Purpose != "session" && !strings.HasPrefix(pending.Purpose, "confirm:")) {
		jsonError(w, http.StatusNotFound, "push auth request not found")
		return
	}
	s.writePushStatus(w, pc, reqID, pending)
}

// GET /api/v1/auth/push-status/{id} — public poll used by login and mobile connect flows.
// The request ID must still exist in the local pending registry; final use is
// bound and consumed by verifyBoundPushAuth.
func (s *Server) handlePushAuthPollPublic(w http.ResponseWriter, r *http.Request) {
	pc := s.pushAuthClient()
	if pc == nil {
		jsonError(w, http.StatusInternalServerError, "push auth not configured")
		return
	}
	reqID := chi.URLParam(r, "id")
	pending, ok := lookupPendingPushAuth(reqID)
	if !ok {
		jsonError(w, http.StatusNotFound, "push auth request not found")
		return
	}
	s.writePushStatus(w, pc, reqID, pending)
}

// POST /api/v1/admin/settings/proidentity/test — checks the saved key.
func (s *Server) handleTestProIdentity(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out := map[string]pushauth.Capability{
		"push":          {Message: "No API key is saved."},
		"notifications": {Message: "No API key is saved."},
	}
	if pc := s.pushAuthClient(); pc != nil {
		out["push"] = pc.CheckKey(ctx, false)
	}
	if nc := s.notificationClient(); nc != nil {
		out["notifications"] = nc.CheckKey(ctx, true)
	}
	jsonOK(w, out)
}

// notificationClient uses the same key as push approval: one ProIdentity key
// has both capabilities. Alerts work whether or not push approval is on.
func (s *Server) notificationClient() *pushauth.Client {
	key := s.pushAPIKey()
	if key == "" {
		return nil
	}
	return pushauth.NewClientWithBaseURL(key, pushBaseURL(), nil)
}
