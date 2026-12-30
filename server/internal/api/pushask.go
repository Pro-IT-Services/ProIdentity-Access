package api

// Asking a person's phone for an approval: when a request is sent, and when not.
//
// ProIdentity may take seconds to answer, or not answer at all, so nothing is
// locked while waiting for it. A request takes its place among the open ones
// before it is sent, which keeps the limits when several are asked for at once.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"proidentity/internal/pushauth"
)

// answerLimit is how long ProIdentity may take while someone waits. The iPhone app
// gives up on this server after 10 seconds, the others after 12.
var answerLimit = 8 * time.Second

const (
	// Someone who has to deny requests has their password known by someone else,
	// who can ask again at once. After pushDenialLimit denials within
	// pushDenialWindow, only the person's own devices get requests sent, for
	// pushDenialPause. The pause is never made longer, by anything: whoever knows
	// the password can bring it about again, but can't stop approvals for good, and
	// codes, passkeys and own devices work all the time.
	pushDenialLimit  = 2
	pushDenialWindow = 15 * time.Minute
	pushDenialPause  = 15 * time.Minute

	// After pushOutageLimit requests in a row without an answer, none are sent for
	// pushOutagePause. Then one goes out to see whether ProIdentity is back.
	pushOutageLimit = 2
	pushOutagePause = 30 * time.Second
)

// pushDenials are the denied requests of one person.
type pushDenials struct {
	times       []time.Time // fewer than pushDenialLimit, within the window
	pausedUntil time.Time
}

// phoneAsk is one caller getting an approval request, until it is answered.
type phoneAsk struct {
	pendingPushAuth
	// sending: it is on its way to ProIdentity, and counts as an open request.
	sending bool
	done    chan struct{} // closed once sent or trouble is set
	sent    *pushauth.AuthRequest
	trouble *trouble
}

// All guarded by pushPendingMu. Each entry is gone soon: an ask when its caller
// is answered, denials when the window and the pause are over.
var (
	phoneAsks       = map[*phoneAsk]struct{}{}
	pushDenied      = map[string]*pushDenials{} // by user ID
	pushUnanswered  int                         // in a row
	pushOutageUntil time.Time
)

// askPhone gets the caller an approval request: the open one their device has
// already, or a new one. detail is shown on the phone, so it is always this
// server's own text. what is what the request is for (Purpose and Context).
func (s *Server) askPhone(r *http.Request, pc *pushauth.Client, userID string, u pushUser, what pendingPushAuth, detail string) (*pushauth.AuthRequest, *trouble) {
	linked := u.Method == totpMethodProIdentity
	what.UserID, what.ClientIP = userID, remoteAddr(r)
	what.Requester, what.Source, what.Trusted = s.pushRequester(r, userID)
	// A client that hangs up doesn't stop it: the phone may ring already.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), answerLimit)
	defer cancel()

	ask, mine := startPhoneAsk(what)
	if !mine {
		// This device asked a moment ago, and gets the same answer.
		select {
		case <-ask.done:
			return ask.sent, ask.trouble
		case <-ctx.Done():
			return nil, outageTrouble(linked)
		}
	}
	defer ask.finish(linked)
	ask.sent, ask.trouble = s.sendPushAuth(ctx, pc, ask, u, detail)
	return ask.sent, ask.trouble
}

// startPhoneAsk returns the ask to wait for if the same device has one under way
// for the same thing, or else a new one that the caller has to finish.
func startPhoneAsk(what pendingPushAuth) (ask *phoneAsk, mine bool) {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if what.Requester != "" {
		for a := range phoneAsks {
			if a.UserID == what.UserID && a.Purpose == what.Purpose && a.Context == what.Context && a.Requester == what.Requester {
				return a, false
			}
		}
	}
	ask = &phoneAsk{pendingPushAuth: what, done: make(chan struct{})}
	phoneAsks[ask] = struct{}{}
	return ask, true
}

func (a *phoneAsk) finish(linked bool) {
	pushPendingMu.Lock()
	delete(phoneAsks, a)
	pushPendingMu.Unlock()
	if a.sent == nil && a.trouble == nil { // it panicked
		a.trouble = outageTrouble(linked)
	}
	close(a.done)
}

func (s *Server) sendPushAuth(ctx context.Context, pc *pushauth.Client, ask *phoneAsk, u pushUser, detail string) (*pushauth.AuthRequest, *trouble) {
	linked := u.Method == totpMethodProIdentity
	userID := ask.UserID
	if proIdentityOut(time.Now()) {
		return nil, outageTrouble(linked)
	}
	// Half of the time, so that a new request can still be sent.
	pollCtx, cancel := context.WithTimeout(ctx, answerLimit/2)
	id, open, ok := findReusablePendingPushAuth(pollCtx, pc, userID, ask.Purpose, ask.Context, ask.Requester)
	cancel()
	if ok {
		return &pushauth.AuthRequest{RequestID: id, Status: "pending", ExpiresAt: open.ExpiresAt.Unix()}, nil
	}
	if refused := ask.takePlace(time.Now(), linked); refused != nil {
		return nil, refused
	}

	ar, err := pc.CreateAuthRequest(ctx, u.Email, pushDisplayName(u.FirstName, u.LastName, u.Username),
		"ProIdentity Access", detail, ask.ClientIP)
	noteProIdentityAnswer(err)
	if err != nil {
		pushPendingMu.Lock()
		ask.sending = false
		pushPendingMu.Unlock()
		s.notePushAccount(userID, u.Email, err)
		t := pushFailure(err, linked)
		log.Printf("push auth create failed for user %s (%s): %v", userID, t.reason, err)
		why := t.reason
		if why == "key_refused" { // something for an admin to do
			why = pushauth.Explain(err)
		}
		s.recordPushEvent("auth.push.create_failed", userID, ask.ClientIP, why)
		return nil, t
	}
	ttl := pushTTLSeconds
	if left := time.Until(time.Unix(ar.ExpiresAt, 0)); ar.ExpiresAt > 0 && left > 0 && left < pushTTLSeconds*time.Second {
		ttl = int(left.Seconds()) + 1
	}
	pushPendingMu.Lock()
	keepPushAuth(ar.RequestID, ask.pendingPushAuth, ttl)
	ask.sending = false
	pushPendingMu.Unlock()
	s.watchPushAuth(pc, ar.RequestID)
	s.notePushAccount(userID, u.Email, nil)
	return ar, nil
}

// takePlace counts the ask as an open request, or says why no request is sent.
func (a *phoneAsk) takePlace(now time.Time, linked bool) *trouble {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if d := pushDenied[a.UserID]; d != nil && !a.Trusted && now.Before(d.pausedUntil) {
		return deniedTrouble(d.pausedUntil.Sub(now), linked)
	}
	if tooManyOpenPushAuths(a.UserID, a.Source, a.Trusted) {
		return &trouble{message: pushTooManyMessage, reason: "too_many_open", status: http.StatusTooManyRequests, retry: pushTTLSeconds * time.Second}
	}
	if now.Before(pushOutageUntil) {
		return outageTrouble(linked)
	}
	if pushUnanswered >= pushOutageLimit {
		// The pause is over. This request finds out for everyone, and the others
		// don't wait for it. It is taken last, so one that isn't sent can't use it up.
		pushOutageUntil = now.Add(pushOutagePause)
	}
	a.sending = true
	return nil
}

// noteProIdentityAnswer keeps count of requests that nothing came back for. Any
// answer, a refusal too, shows that ProIdentity is there.
func noteProIdentityAnswer(err error) {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	if !errors.Is(err, pushauth.ErrNoAnswer) {
		pushUnanswered, pushOutageUntil = 0, time.Time{}
		return
	}
	pushUnanswered++
	if pushUnanswered >= pushOutageLimit {
		pushOutageUntil = time.Now().Add(pushOutagePause)
		log.Printf("push approval: ProIdentity didn't answer %d times in a row, no requests are sent for %s", pushUnanswered, pushOutagePause)
	}
}

func proIdentityOut(now time.Time) bool {
	pushPendingMu.Lock()
	defer pushPendingMu.Unlock()
	return now.Before(pushOutageUntil)
}

// notePushDenied counts a denied request. Those of the person's own devices don't
// count: nobody else sends them. Call it with pushPendingMu held.
func notePushDenied(p pendingPushAuth, now time.Time) {
	for id, d := range pushDenied {
		if !now.Before(d.pausedUntil) && (len(d.times) == 0 || now.Sub(d.times[len(d.times)-1]) > pushDenialWindow) {
			delete(pushDenied, id)
		}
	}
	if p.Trusted {
		return
	}
	d := pushDenied[p.UserID]
	if d == nil {
		d = &pushDenials{}
		pushDenied[p.UserID] = d
	}
	if now.Before(d.pausedUntil) {
		return // it was open already when the pause began
	}
	recent := d.times[:0]
	for _, t := range d.times {
		if now.Sub(t) <= pushDenialWindow {
			recent = append(recent, t)
		}
	}
	d.times = append(recent, now)
	if len(d.times) >= pushDenialLimit {
		d.times, d.pausedUntil = nil, now.Add(pushDenialPause)
		log.Printf("push approval: user %s denied %d requests, so only their own devices get any for %s", p.UserID, pushDenialLimit, pushDenialPause)
	}
}

func deniedTrouble(left time.Duration, linked bool) *trouble {
	code := "your authenticator"
	if linked {
		code = "the ProIdentity app"
	}
	return &trouble{reason: "denied_before", status: http.StatusTooManyRequests, retry: left,
		message: "Approval requests for this account were denied on the phone, so no new one is sent for " + minutes(left) +
			". Use a code from " + code + ". If you didn't start those sign-ins, someone knows your password: change it."}
}

func outageTrouble(linked bool) *trouble {
	return pushFailure(pushauth.ErrNoAnswer, linked)
}
