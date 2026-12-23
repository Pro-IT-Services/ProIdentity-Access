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

// ProIdentity allows 10 enrolment lookups a minute from one address.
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
		s.syncOnePushUser(id)
	}
}

// syncOnePushUser settles one person's account and records how it went.
func (s *Server) syncOnePushUser(userID string) {
	pc := s.pushAuthClient()
	if pc == nil || !s.pushAuthEnabled() {
		return
	}
	var u struct {
		pushUser
		Active bool    `db:"is_active"`
		Status *string `db:"push_auth_sync_status"`
	}
	if err := s.db.Get(&u, "SELECT email, username, first_name, last_name, is_active, push_auth_sync_status FROM users WHERE id=?", userID); err != nil || !u.Active {
		return
	}
	if u.Status != nil && (*u.Status == pushSyncMember || *u.Status == pushSyncCreated) {
		return
	}
	if strings.TrimSpace(u.Email) == "" {
		s.markPushSync(userID, pushSyncNoEmail, "the account has no email address")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	member, err := pc.IsMember(ctx, u.Email)
	if err != nil {
		apiErr, _ := pushauth.AsAPIError(err)
		if apiErr != nil && apiErr.Code == "user_not_allowed" {
			s.markPushSync(userID, pushSyncNotAllowed, "the API key's access list doesn't include this person")
			return
		}
		s.markPushSync(userID, pushSyncError, err.Error())
		return
	}
	if member {
		s.markPushSync(userID, pushSyncMember, "")
		return
	}

	// Not a member: this request creates the account and sends nothing. If it
	// comes back as a real request after all, the person was added meanwhile.
	ar, err := pc.CreateAuthRequest(u.Email, pushDisplayName(u.FirstName, u.LastName, u.Username),
		"ProIdentity Access", "Account setup", "")
	switch {
	case pushauth.NeedsSetup(err):
		s.markPushSync(userID, pushSyncCreated, "")
		log.Printf("push sync: created the ProIdentity account of user %s", userID)
	case err == nil && ar != nil:
		s.markPushSync(userID, pushSyncMember, "")
	default:
		apiErr, _ := pushauth.AsAPIError(err)
		switch {
		case apiErr != nil && (apiErr.Status == http.StatusNotFound || apiErr.Code == "email_domain_not_trusted" || apiErr.Code == "autocreate_not_configured"):
			s.markPushSync(userID, pushSyncNotMember, notMemberReason(apiErr.Code))
		case apiErr != nil && apiErr.Code == "user_not_allowed":
			s.markPushSync(userID, pushSyncNotAllowed, "the API key's access list doesn't include this person")
		default:
			s.markPushSync(userID, pushSyncError, errString(err))
		}
	}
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

func (s *Server) markPushSync(userID, status, detail string) {
	var errText any
	if detail != "" {
		if len(detail) > 500 {
			detail = detail[:500]
		}
		errText = detail
	}
	if _, err := s.db.Exec(`UPDATE users SET push_auth_synced_at=?, push_auth_sync_status=?, push_auth_sync_error=? WHERE id=?`,
		time.Now().UTC(), status, errText, userID); err != nil {
		log.Printf("push sync: %v", err)
	}
}

// notePushAccount records what a real sign-in or connection showed about the
// person's account, so it isn't looked up again.
func (s *Server) notePushAccount(userID string, err error) {
	switch {
	case err == nil:
		s.markPushSync(userID, pushSyncMember, "")
	case pushauth.NeedsSetup(err):
		s.markPushSync(userID, pushSyncCreated, "")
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
