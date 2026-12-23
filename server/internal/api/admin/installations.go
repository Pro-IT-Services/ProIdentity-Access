package admin

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
)

type InstallationHandler struct {
	DB *sqlx.DB
	// EndDeviceSessions tears down a revoked device's live VPN sessions. Optional.
	EndDeviceSessions func(deviceID string)
}

type installationRow struct {
	ID         string     `db:"id"          json:"id"`
	DeviceName string     `db:"device_name" json:"device_name"`
	UserID     *string    `db:"user_id"     json:"user_id"`
	Username   string     `db:"username"    json:"username"`
	IsActive   bool       `db:"is_active"   json:"is_active"`
	LastSeen   *time.Time `db:"last_seen"   json:"last_seen"`
	CreatedAt  time.Time  `db:"created_at"  json:"created_at"`
}

func (h *InstallationHandler) List(w http.ResponseWriter, r *http.Request) {
	var insts []installationRow
	limit, offset := pageParams(r)
	h.DB.Select(&insts, `
		SELECT i.id, i.device_name, i.user_id, i.is_active, i.last_seen, i.created_at,
		       COALESCE(u.username, '') AS username
		FROM installations i
		LEFT JOIN users u ON u.id = i.user_id
		ORDER BY i.created_at DESC
		LIMIT ? OFFSET ?
	`, limit, offset)
	if insts == nil {
		insts = []installationRow{}
	}
	jsonOK(w, insts)
}

func (h *InstallationHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// Someone else's device needs the same rights as changing their account. One
	// that nobody signed in on yet belongs to no one.
	var owner *string
	if err := h.DB.Get(&owner, "SELECT user_id FROM installations WHERE id=?", id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		jsonError(w, 500, err.Error())
		return
	}
	if owner != nil && !CanManageItemsOf(h.DB, r, *owner) {
		jsonError(w, http.StatusForbidden, "not allowed to manage this account")
		return
	}
	if _, err := h.DB.Exec("UPDATE installations SET is_active=0 WHERE id=?", id); err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	// A revoked device also loses what it holds right now: its tunnels and any
	// WireGuard profile it has claimed.
	if h.EndDeviceSessions != nil {
		h.EndDeviceSessions(id)
	}
	h.DB.Exec(`UPDATE wireguard_profiles
		SET holder_user_id=NULL, holder_installation_id=NULL, holder_device_name=NULL, held_since=NULL, holder_seen=NULL
		WHERE holder_installation_id=?`, id)
	jsonOK(w, map[string]bool{"ok": true})
}
