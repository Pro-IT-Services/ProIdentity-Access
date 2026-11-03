package admin

import (
	"net/http"
	"strings"

	"github.com/jmoiron/sqlx"
	"proidentity/internal/auth"
)

type SettingsHandler struct{ DB *sqlx.DB }

const configuredSecretMarker = "__configured__"

var secretSettings = map[string]bool{
	"push_auth_api_key": true,
}

// guardedSettings decide where sign-in approvals and passkeys are verified.
// Changing them can send every user's sign-ins to another ProIdentity tenant
// or switch off push 2FA, so only a full admin may change them, and only
// after re-entering their password.
var guardedSettings = map[string]bool{
	"push_auth_enabled": true,
	"push_auth_api_key": true,
	"webauthn_rp_id":    true,
	"webauthn_origin":   true,
}

var visibleSettings = map[string]bool{
	"vpn_name":              true,
	"session_timeout":       true,
	"keepalive_interval":    true,
	"webauthn_rp_id":        true,
	"webauthn_rp_name":      true,
	"webauthn_origin":       true,
	"push_auth_enabled":     true,
	"push_auth_api_key":     true,
	"allow_personal_import": true,
}

// GET /api/v1/admin/settings
func (h *SettingsHandler) List(w http.ResponseWriter, r *http.Request) {
	rows, err := h.DB.Queryx("SELECT `key`, `value` FROM settings ORDER BY `key`")
	if err != nil {
		jsonError(w, 500, err.Error())
		return
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var k, v string
		rows.Scan(&k, &v)
		if !visibleSettings[k] {
			continue
		}
		if secretSettings[k] && strings.TrimSpace(v) != "" {
			v = configuredSecretMarker
		}
		result[k] = v
	}
	jsonOK(w, result)
}

// PUT /api/v1/admin/settings
// Body: setting key -> value, plus "admin_password" when a guarded setting
// changes. All values are written in one transaction.
func (h *SettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	adminPassword := req["admin_password"]
	delete(req, "admin_password")

	values := map[string]string{}
	guardedChange := false
	for k, v := range req {
		normalized, err := validateSettingValue(k, v)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		if secretSettings[k] && normalized == "" {
			continue
		}
		values[k] = normalized
		if guardedSettings[k] && normalized != h.currentValue(k) {
			guardedChange = true
		}
	}
	if guardedChange {
		claims := claimsFrom(r)
		if claims == nil || !claims.IsAdmin {
			jsonError(w, http.StatusForbidden, "only a full admin can change push authentication or passkey settings")
			return
		}
		var hash string
		if adminPassword == "" || h.DB.Get(&hash, "SELECT password_hash FROM users WHERE id=?", claims.UserID) != nil ||
			!auth.CheckPassword(hash, adminPassword) {
			jsonError(w, http.StatusUnauthorized, "enter your password to change push authentication or passkey settings")
			return
		}
	}

	tx, err := h.DB.Beginx()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to update settings")
		return
	}
	defer tx.Rollback()
	for k, v := range values {
		if _, err := tx.Exec("INSERT INTO settings (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=?", k, v, v); err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to update settings")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to update settings")
		return
	}

	// Turning push auth on (or changing its key) contacts nobody: the only
	// way the ProIdentity Cloud API can create an account is an approval
	// request, which would push to every enrolled user. Accounts are created
	// on each person's first real sign-in or connection instead.
	jsonOK(w, map[string]any{"ok": true})
}

// currentValue returns the stored value of key in normalized form, so a
// resubmitted unchanged value doesn't count as a change.
func (h *SettingsHandler) currentValue(key string) string {
	var v string
	_ = h.DB.Get(&v, "SELECT `value` FROM settings WHERE `key`=?", key)
	if n, err := validateSettingValue(key, v); err == nil {
		return n
	}
	return v
}
