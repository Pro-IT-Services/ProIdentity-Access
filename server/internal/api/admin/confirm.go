package admin

import "net/http"

// The changes an admin has to confirm.
const (
	ConfirmSettings     = "security_settings"
	ConfirmRecipients   = "alert_recipients"
	ConfirmMonitoring   = "stop_monitoring"
	ConfirmDisable2FA   = "disable_user_2fa"
	ConfirmAdminAccount = "admin_account"
	ConfirmLauncher     = "launcher"
)

// Proof is what an admin sends along with such a change: with 2FA on, a code or
// an approved phone request; without it, their password.
type Proof struct {
	Password string `json:"admin_password"`
	TOTPCode string `json:"admin_totp_code"`
	PushID   string `json:"admin_push_id"`
}

// ConfirmFunc checks a Proof for an action. It answers the request itself and
// returns false when the change must not happen.
type ConfirmFunc func(w http.ResponseWriter, r *http.Request, action string, proof Proof) bool

// confirm refuses when no check is wired in, rather than letting changes by.
func confirm(check ConfirmFunc, w http.ResponseWriter, r *http.Request, action string, proof Proof) bool {
	if check == nil {
		jsonError(w, http.StatusForbidden, "this change can't be confirmed here")
		return false
	}
	return check(w, r, action, proof)
}
