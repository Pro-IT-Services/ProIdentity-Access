package api

// Creating people's ProIdentity accounts ahead of their first sign-in.
//
// The ProIdentity API has no call to create or look up a person. Creating an
// approval request does create the account (when the key allows automatic
// accounts) without pushing anything, but for someone who already has an
// account it is a real request and their phone rings. So membership is looked
// up first with an authenticator enrolment, which ProIdentity answers without
// storing anything or contacting anyone, and only people who aren't members
// get the creating request. Each person is handled once: after that their
// status is kept, and restarting this server contacts nobody.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"proidentity/internal/pushauth"
)

// Statuses kept in users.push_auth_sync_status. The first two are final.
const (
	pushSyncMember     = "member"     // already in the ProIdentity organisation
	pushSyncCreated    = "created"    // account made here; the person sets up the app
	pushSyncNotMember  = "not_member" // not a member, and ProIdentity didn't create one
	pushSyncNotAllowed = "not_allowed"
	pushSyncNoEmail    = "no_email"
	pushSyncError      = "error"
)

// Spreads the lookups out. The limit itself is kept in the pushauth package.
var pushSyncPace = 7 * time.Second

var (
	pushSyncMu      sync.Mutex
	pushSyncRunning bool
	pushSyncQueued  = map[string]bool{}
)

// syncPushUsers queues people whose account isn't settled yet (all of them
// when ids is empty) and handles them one at a time in the background.
func (s *Server) syncPushUsers(ids ...string) {
	if s.db == nil || !s.pushAuthEnabled() || s.pushAuthClient() == nil {
		return
	}
	query := `SELECT id FROM users WHERE is_active=1
		AND (push_auth_sync_status IS NULL OR push_auth_sync_status NOT IN ('member','created'))`
	var pending []string
	if err := s.db.Select(&pending, query); err != nil {
		log.Printf("push sync: %v", err)
		return
	}
	if len(ids) > 0 {
		want := map[string]bool{}
		for _, id := range ids {
			want[id] = true
		}
		kept := pending[:0]
		for _, id := range pending {
			if want[id] {
				kept = append(kept, id)
			}
		}
		pending = kept
	}
	pushSyncMu.Lock()
	for _, id := range pending {
		pushSyncQueued[id] = true
	}
	start := !pushSyncRunning && len(pushSyncQueued) > 0
	pushSyncRunning = pushSyncRunning || start
	pushSyncMu.Unlock()
	if start {
		go s.runPushSync()
	}
}

func (s *Server) runPushSync() {
	first := true
	for {
		pushSyncMu.Lock()
		var id string
		for k := range pushSyncQueued {
			id = k
			break
		}
		if id == "" {
			pushSyncRunning = false
			pushSyncMu.Unlock()
			return
		}
		delete(pushSyncQueued, id)
		pushSyncMu.Unlock()
		if !first {
			time.Sleep(pushSyncPace)
		}
		first = false
		err := s.syncOnePushUser(id, true)
		if errors.Is(err, errPushSyncChanged) {
			pushSyncMu.Lock()
			pushSyncQueued[id] = true
			pushSyncMu.Unlock()
			continue
		}
		if wait, limited := pushauth.RateLimited(err); limited {
			// Nothing is wrong with this person's account: they go again later.
			pushSyncMu.Lock()
			pushSyncQueued[id] = true
			pushSyncMu.Unlock()
			log.Printf("push sync: ProIdentity has too many requests, waiting %s", wait.Round(time.Second))
			time.Sleep(wait)
		}
	}
}

// errPushSyncChanged: the person or the settings changed while ProIdentity was
// asked, so the answer is worth nothing. Ask again.
var errPushSyncChanged = errors.New("changed while ProIdentity was asked")

// syncOnePushUser settles one person's account and records how it went. An error
// means that ProIdentity gave no answer about the person. It is kept too, except
// for "too many requests", which says nothing about them. background: nobody
// waits for it.
func (s *Server) syncOnePushUser(userID string, background bool) error {
	pc := s.pushAuthClient()
	if pc == nil || !s.pushAuthEnabled() {
		return nil
	}
	var u struct {
		pushUser
		Active bool    `db:"is_active"`
		Status *string `db:"push_auth_sync_status"`
	}
	const read = "SELECT email, username, first_name, last_name, is_active, push_auth_sync_status FROM users WHERE id=?"
	if err := s.db.Get(&u, read, userID); err != nil || !u.Active {
		return nil
	}
	if u.Status != nil && (*u.Status == pushSyncMember || *u.Status == pushSyncCreated) {
		return nil
	}
	if strings.TrimSpace(u.Email) == "" {
		s.markPushSync(userID, u.Email, pushSyncNoEmail, "the account has no email address")
		return nil
	}
	failed := func(err error) error {
		if _, limited := pushauth.RateLimited(err); !limited {
			s.markPushSync(userID, u.Email, pushSyncError, errString(err))
		}
		return err
	}

	// No time limit here, as the turn for this call may take a while to come. Each
	// call has one of its own.
	member, err := pc.IsMember(context.Background(), u.Email, background)
	if err != nil {
		apiErr, _ := pushauth.AsAPIError(err)
		if apiErr != nil && apiErr.Code == "user_not_allowed" {
			s.markPushSync(userID, u.Email, pushSyncNotAllowed, "the API key's access list doesn't include this person")
			return nil
		}
		return failed(err)
	}
	if member {
		s.markPushSync(userID, u.Email, pushSyncMember, "")
		return nil
	}

	// The call may have waited minutes for its turn. Nobody who was blocked or got
	// another address meanwhile may be given an account by what was read before.
	before := u
	if err := s.db.Get(&u, read, userID); err != nil || !u.Active || !s.pushAuthEnabled() {
		return nil
	}
	if u.pushUser != before.pushUser || s.pushAuthClient() != pc {
		return errPushSyncChanged
	}

	// Not a member: this request creates the account and sends nothing. If it
	// comes back as a real request after all, the person was added meanwhile.
	ar, err := pc.CreateAuthRequest(context.Background(), u.Email, pushDisplayName(u.FirstName, u.LastName, u.Username),
		"ProIdentity Access", "Account setup", "")
	switch {
	case pushauth.NeedsSetup(err):
		s.markPushSync(userID, u.Email, pushSyncCreated, "")
		log.Printf("push sync: created the ProIdentity account of user %s", userID)
	case err == nil && ar != nil:
		s.markPushSync(userID, u.Email, pushSyncMember, "")
	default:
		apiErr, _ := pushauth.AsAPIError(err)
		switch {
		case apiErr != nil && (apiErr.Status == http.StatusNotFound || apiErr.Code == "email_domain_not_trusted" || apiErr.Code == "autocreate_not_configured"):
			s.markPushSync(userID, u.Email, pushSyncNotMember, notMemberReason(apiErr.Code))
		case apiErr != nil && apiErr.Code == "user_not_allowed":
			s.markPushSync(userID, u.Email, pushSyncNotAllowed, "the API key's access list doesn't include this person")
		default:
			return failed(err)
		}
	}
	return nil
}

func notMemberReason(code string) string {
	switch code {
	case "email_domain_not_trusted":
		return "not a member, and the email domain isn't a verified domain of the ProIdentity organisation"
	case "autocreate_not_configured":
		return "not a member; automatic accounts are on but have no role set for the API key"
	}
	return "not a member, and automatic accounts are off for the API key"
}

func errString(err error) string {
	if err == nil {
		return "unknown error"
	}
	return err.Error()
}

// markPushSync records what was found out about the person at this address. If
// they have another one by now, it says nothing about them.
func (s *Server) markPushSync(userID, email, status, detail string) {
	var errText any
	if detail != "" {
		if len(detail) > 500 {
			detail = detail[:500]
		}
		errText = detail
	}
	if _, err := s.db.Exec(`UPDATE users SET push_auth_synced_at=?, push_auth_sync_status=?, push_auth_sync_error=? WHERE id=? AND email=?`,
		time.Now().UTC(), status, errText, userID, email); err != nil {
		log.Printf("push sync: %v", err)
	}
}

// notePushAccount records what a real sign-in or connection showed about the
// person's account, so it isn't looked up again.
func (s *Server) notePushAccount(userID, email string, err error) {
	switch {
	case err == nil:
		s.markPushSync(userID, email, pushSyncMember, "")
	case pushauth.NeedsSetup(err):
		s.markPushSync(userID, email, pushSyncCreated, "")
	}
}

// POST /api/v1/admin/push-sync — handle everyone not settled yet, now.
func (s *Server) handlePushSync(w http.ResponseWriter, r *http.Request) {
	if !s.pushAuthEnabled() || s.pushAuthClient() == nil {
		jsonError(w, http.StatusBadRequest, "push approval is off or has no API key")
		return
	}
	s.syncPushUsers()
	s.handlePushSyncStatus(w, r)
}

// GET /api/v1/admin/push-sync — counts per status, and people with a problem.
func (s *Server) handlePushSyncStatus(w http.ResponseWriter, r *http.Request) {
	type row struct {
		Username string  `db:"username" json:"username"`
		Email    string  `db:"email" json:"email"`
		Status   *string `db:"push_auth_sync_status" json:"status"`
		Detail   *string `db:"push_auth_sync_error" json:"detail,omitempty"`
	}
	rows := []row{}
	if err := s.db.Select(&rows, "SELECT username, email, push_auth_sync_status, push_auth_sync_error FROM users WHERE is_active=1 ORDER BY username"); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read users")
		return
	}
	counts := map[string]int{}
	problems := []row{}
	for _, r := range rows {
		status := "pending"
		if r.Status != nil {
			status = *r.Status
		}
		counts[status]++
		if status != pushSyncMember && status != pushSyncCreated && status != "pending" {
			problems = append(problems, r)
		}
	}
	pushSyncMu.Lock()
	running := pushSyncRunning
	queued := len(pushSyncQueued)
	pushSyncMu.Unlock()
	jsonOK(w, map[string]any{"counts": counts, "problems": problems, "running": running, "queued": queued})
}
