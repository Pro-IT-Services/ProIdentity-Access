package api

// Admin settings for alerts. Full admins only: whoever can change these can
// stop alerts about themselves.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"proidentity/internal/api/admin"
	"proidentity/internal/audit"
	"proidentity/internal/notify"
	"proidentity/internal/pushauth"
)

type notificationAdmin struct {
	ID       string `db:"id" json:"id"`
	Username string `db:"username" json:"username"`
	Email    string `db:"email" json:"email"`
	Selected bool   `db:"selected" json:"selected"`
}

type monitoredUser struct {
	ID         string `db:"id" json:"id"`
	Username   string `db:"username" json:"username"`
	IsAdmin    bool   `db:"is_admin" json:"is_admin"`
	Login      bool   `db:"notify_login" json:"login"`
	Connect    bool   `db:"notify_connect" json:"connect"`
	Disconnect bool   `db:"notify_disconnect" json:"disconnect"`
}

type notificationRow struct {
	ID        string     `db:"id" json:"id"`
	Event     string     `db:"event" json:"event"`
	Title     string     `db:"title" json:"title"`
	State     string     `db:"state" json:"state"`
	Extra     int        `db:"extra_count" json:"extra_count"`
	Error     *string    `db:"last_error" json:"error,omitempty"`
	CreatedAt time.Time  `db:"created_at" json:"created_at"`
	SentAt    *time.Time `db:"sent_at" json:"sent_at,omitempty"`
}

// GET /api/v1/admin/notifications
func (s *Server) handleAdminNotifications(w http.ResponseWriter, r *http.Request) {
	admins := []notificationAdmin{}
	if err := s.db.Select(&admins, `SELECT u.id, u.username, u.email, (r.user_id IS NOT NULL) AS selected
		FROM users u LEFT JOIN notification_recipients r ON r.user_id = u.id
		WHERE u.is_admin = 1 AND u.is_active = 1 ORDER BY u.username`); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read admins")
		return
	}
	users := []monitoredUser{}
	if err := s.db.Select(&users, `SELECT id, username, is_admin, notify_login, notify_connect, notify_disconnect
		FROM users WHERE is_active = 1 ORDER BY username`); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read users")
		return
	}
	recent := []notificationRow{}
	if err := s.db.Select(&recent, `SELECT id, event, title, state, extra_count, last_error, created_at, sent_at
		FROM notification_outbox ORDER BY created_at DESC LIMIT 50`); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not read recent alerts")
		return
	}
	lastError, unknown := s.notify.Status()
	jsonOK(w, map[string]any{
		"enabled":        s.notify.Enabled(),
		"key_configured": s.pushAuthClient() != nil,
		"admins":         admins,
		"users":          users,
		"recent":         recent,
		"last_error":     lastError,
		"unknown":        unknown,
	})
}

// PUT /api/v1/admin/notifications/recipients {"user_ids": [...]} plus a Proof.
func (s *Server) handleAdminSetRecipients(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserIDs []string `json:"user_ids"`
		admin.Proof
	}
	if err := decode(r, &req); err != nil || req.UserIDs == nil || len(req.UserIDs) > 100 {
		jsonError(w, http.StatusBadRequest, "user_ids required")
		return
	}
	var newEmails, names []string
	for _, id := range req.UserIDs {
		var u struct {
			Username string `db:"username"`
			Email    string `db:"email"`
		}
		if err := s.db.Get(&u, "SELECT username, email FROM users WHERE id=? AND is_admin=1 AND is_active=1", id); err != nil {
			jsonError(w, http.StatusBadRequest, "only active full admins can receive alerts")
			return
		}
		if strings.TrimSpace(u.Email) == "" {
			jsonError(w, http.StatusBadRequest, u.Username+" has no email address")
			return
		}
		newEmails = append(newEmails, u.Email)
		names = append(names, u.Username)
	}
	if !s.confirmAdmin(w, r, admin.ConfirmRecipients, req.Proof) {
		return
	}
	// Sent first, to the people on the list now and on the new one.
	note := "New recipients: " + strings.Join(names, ", ") + "."
	if len(names) == 0 {
		note = "All recipients were removed."
	}
	s.notify.SystemNow(r.Context(), notify.Event{Kind: notify.RecipientsChanged, Actor: claimsFrom(r).Username, IP: remoteAddr(r), Note: note}, newEmails...)

	tx, err := s.db.Beginx()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "could not save")
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM notification_recipients"); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not save")
		return
	}
	for _, id := range req.UserIDs {
		if _, err := tx.Exec("INSERT IGNORE INTO notification_recipients (user_id, created_at) VALUES (?, ?)", id, time.Now().UTC()); err != nil {
			jsonError(w, http.StatusInternalServerError, "could not save")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, http.StatusInternalServerError, "could not save")
		return
	}
	audit.Annotate(r, func(p *audit.PerRequest) {
		p.Action, p.TargetType, p.TargetID, p.Detail = "notifications.recipients", "setting", "recipients", note
	})
	jsonOK(w, map[string]bool{"ok": true})
}

type monitoringRequest struct {
	UserIDs       []string `json:"user_ids"`
	Login         bool     `json:"login"`
	Connect       bool     `json:"connect"`
	Disconnect bool     `json:"disconnect"`
	admin.Proof
}

// PUT /api/v1/admin/notifications/monitoring — the switches of one or more users.
func (s *Server) handleAdminSetMonitoring(w http.ResponseWriter, r *http.Request) {
	var req monitoringRequest
	if err := decode(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	if id := chi.URLParam(r, "id"); id != "" {
		req.UserIDs = []string{id}
	}
	if len(req.UserIDs) == 0 || len(req.UserIDs) > 500 {
		jsonError(w, http.StatusBadRequest, "choose between 1 and 500 users")
		return
	}
	on := req.Login || req.Connect || req.Disconnect

	type reduced struct {
		monitoredUser
		off []string // the alerts that were on and are being turned off
	}
	var reducing []reduced
	var names, turnedOffFor []string
	for _, id := range req.UserIDs {
		var u monitoredUser
		if err := s.db.Get(&u, "SELECT id, username, is_admin, notify_login, notify_connect, notify_disconnect FROM users WHERE id=?", id); err != nil {
			jsonError(w, http.StatusNotFound, "user not found")
			return
		}
		names = append(names, u.Username)
		var off []string
		if u.Login && !req.Login {
			off = append(off, "sign-in")
		}
		if u.Connect && !req.Connect {
			off = append(off, "connect")
		}
		if u.Disconnect && !req.Disconnect {
			off = append(off, "disconnect")
		}
		if len(off) > 0 {
			reducing = append(reducing, reduced{u, off})
			turnedOffFor = append(turnedOffFor, u.Username)
		}
	}
	// The label has no room for many names, so the detail has them all. Written
	// first, as an alert below refers to it.
	audit.Annotate(r, func(p *audit.PerRequest) {
		p.Action, p.TargetType, p.TargetLabel = "notifications.monitoring", "user", strings.Join(names, ", ")
		detail := map[string]any{"sign_in": req.Login, "connect": req.Connect, "disconnect": req.Disconnect, "users": names}
		if len(turnedOffFor) > 0 {
			detail["turned_off_for"] = turnedOffFor
		}
		p.Detail = detail
	})
	// Turning any of them off hides something. With all of them off, that
	// person's security alerts end too.
	if len(reducing) > 0 {
		if !s.confirmAdmin(w, r, admin.ConfirmMonitoring, req.Proof) {
			return
		}
		ev := notify.Event{Kind: notify.MonitoringOff, Actor: claimsFrom(r).Username, IP: remoteAddr(r)}
		if on {
			ev.Kind = notify.MonitoringReduced
		}
		const single = 20 // the rest share one message
		for i, u := range reducing {
			if i == single {
				// Long lists are cut in an alert, so it says where they are complete.
				more := turnedOffFor[single:]
				ev.UserID, ev.Note = "", fmt.Sprintf("Also for %d more users, all named in the audit log: %s.", len(more), strings.Join(more, ", "))
				s.notify.SystemNow(r.Context(), ev)
				break
			}
			ev.UserID = u.ID
			switch {
			case on:
				ev.Note = "Turned off: " + strings.Join(u.off, " and ") + " alerts. Other alerts for this user stay on."
			case u.IsAdmin:
				ev.Note = "Sign-in, connection and most security alerts for this user are now off. 2FA and passkey changes of a full admin are still reported."
			default:
				ev.Note = "Sign-in, connection and security alerts for this user are now off."
			}
			s.notify.SystemNow(r.Context(), ev)
		}
	}
	for _, id := range req.UserIDs {
		if _, err := s.db.Exec("UPDATE users SET notify_login=?, notify_connect=?, notify_disconnect=? WHERE id=?",
			req.Login, req.Connect, req.Disconnect, id); err != nil {
			jsonError(w, http.StatusInternalServerError, "could not save")
			return
		}
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// POST /api/v1/admin/notifications/test
func (s *Server) handleAdminTestNotification(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := s.notify.SendTest(ctx)
	if _, refused := pushauth.AsAPIError(err); refused || errors.Is(err, pushauth.ErrNoAnswer) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": pushauth.Explain(err)})
		return
	}
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	jsonOK(w, map[string]any{"recipients": res.Recipients, "unknown": res.Unknown})
}
