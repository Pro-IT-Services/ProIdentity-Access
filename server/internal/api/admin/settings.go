package admin

import (
	"net/http"
	"sort"
	"strings"

	"github.com/jmoiron/sqlx"
	"proidentity/internal/notify"
	"proidentity/internal/storagekey"
)

type SettingsHandler struct {
	DB *sqlx.DB
	// Notify may be nil: its methods then do nothing.
	Notify *notify.Service
	// Key encrypts the settings that are secrets.
	Key *storagekey.Key
	// Confirm checks that a guarded change is really the admin's.
	Confirm ConfirmFunc
	// PushTurnedOn is told when push approval is switched on or gets a new key.
	PushTurnedOn func()
}

const configuredSecretMarker = "__configured__"

// secretSettings are stored encrypted, and never shown.
var secretSettings = map[string]bool{
	storagekey.PushAPIKey: true,
}

// guardedSettings decide where sign-in approvals and passkeys are verified.
// Changing them can send every user's sign-ins to another ProIdentity tenant
// or switch off push 2FA, so only a full admin may change them, and only
// after re-entering their password.
var guardedSettings = map[string]bool{
	"push_auth_enabled": true,
	// Switching it off lets new accounts sign in with a password alone.
	"require_2fa": true,
	"push_auth_api_key": true,
	"webauthn_rp_id":    true,
	"webauthn_origin":   true,
	"device_binding":    true,
	// How long a tunnel outlives a sign-out or a password reset.
	"session_timeout": true,
	// Whoever changes these can stop alerts or send them elsewhere.
	"notifications_enabled":   true,
	"notifications_admin_url": true,
	// These delete records, including evidence of what a delegate did.
	"retention_traffic_days":           true,
	"retention_denials_days":           true,
	"retention_unclaimed_device_days":  true,
	"retention_audit_days":             true,
	"retention_connection_events_days": true,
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
	"require_2fa":           true,
	"notifications_enabled":   true,
	"notifications_admin_url": true,
	"device_binding":        true,

	"retention_traffic_days":           true,
	"retention_denials_days":           true,
	"retention_unclaimed_device_days":  true,
	"retention_audit_days":             true,
	"retention_connection_events_days": true,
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
// Body: setting key -> value, plus a Proof (see confirm.go) when a guarded
// setting changes. All values are written in one transaction.
func (h *SettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := decode(r, &req); err != nil {
		jsonError(w, 400, "bad request")
		return
	}
	proof := Proof{Password: req["admin_password"], TOTPCode: req["admin_totp_code"], PushID: req["admin_push_id"]}
	delete(req, "admin_password")
	delete(req, "admin_totp_code")
	delete(req, "admin_push_id")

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
	requiring2FA := values["require_2fa"] == "true" && h.currentValue("require_2fa") != "true"
	if guardedChange {
		claims := claimsFrom(r)
		if claims == nil || !claims.IsAdmin {
			jsonError(w, http.StatusForbidden, "only a full admin can change push authentication, passkey, device, session timeout or retention settings")
			return
		}
		// An admin who can't set up 2FA themselves would be locked out with
		// everyone else, and only the database could undo it.
		if requiring2FA {
			var has2FA bool
			if err := h.DB.Get(&has2FA, "SELECT totp_enabled FROM users WHERE id=?", claims.UserID); err != nil {
				jsonError(w, http.StatusInternalServerError, "could not read your account")
				return
			}
			if !has2FA {
				jsonError(w, http.StatusConflict, "set up 2FA for your own account first, on your Profile page")
				return
			}
		}
		if !confirm(h.Confirm, w, r, ConfirmSettings, proof) {
			return
		}
	}

	// Said before it takes effect, so it goes out with the key and to the people
	// that are in place now.
	var changed []string
	turningOff := false
	pushOn := false
	for k, v := range values {
		if (k == "push_auth_enabled" || k == "push_auth_api_key") && v != h.currentValue(k) {
			pushOn = true
		}
		if guardedSettings[k] && v != h.currentValue(k) {
			changed = append(changed, k)
			if k == "notifications_enabled" && v != "true" {
				turningOff = true
			}
		}
	}
	if len(changed) > 0 {
		sort.Strings(changed)
		note := "Changed settings: " + strings.Join(changed, ", ") + "."
		if turningOff {
			note = "Alerts are being switched off. " + note
		}
		h.Notify.SystemNow(r.Context(), notify.Event{Kind: notify.SettingsChanged, Actor: actorName(r), Note: note})
	}

	tx, err := h.DB.Beginx()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to update settings")
		return
	}
	defer tx.Rollback()
	for k, v := range values {
		if secretSettings[k] {
			if v, err = h.Key.Seal(storagekey.Setting, k, []byte(v)); err != nil {
				jsonError(w, http.StatusInternalServerError, "failed to update settings")
				return
			}
		}
		if _, err := tx.Exec("INSERT INTO settings (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=?", k, v, v); err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to update settings")
			return
		}
	}
	// Whoever still has to set up 2FA may do so without a password, right after
	// signing in. Sign-ins from before the requirement end here, so that an old
	// stolen one can't link its own authenticator.
	if requiring2FA {
		if _, err := tx.Exec("UPDATE users SET token_version=token_version+1 WHERE setup_complete=0 AND totp_enabled=0"); err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to update settings")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to update settings")
		return
	}
	if turningOff {
		h.Notify.CancelPending()
	}
	// Only people not handled before are looked at: nobody is contacted twice.
	if pushOn && h.PushTurnedOn != nil {
		h.PushTurnedOn()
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
	if secretSettings[key] && v != "" {
		// One that can't be opened isn't what the admin entered, so any is a change.
		plain, err := h.Key.Open(storagekey.Setting, key, v)
		if err != nil {
			return ""
		}
		v = string(plain)
	}
	if n, err := validateSettingValue(key, v); err == nil {
		return n
	}
	return v
}
