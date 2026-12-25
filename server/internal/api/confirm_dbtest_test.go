//go:build dbtest

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

const confirmSecret = "JBSWY3DPEHPK3PXP" // what pushUser enrols

func confirmCode(t *testing.T) string {
	t.Helper()
	code, err := totp.GenerateCode(confirmSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// confirmAdminSetup is a full admin with 2FA and push approval switched on.
func confirmAdminSetup(t *testing.T) (*harness, *fakeCloud, string) {
	t.Helper()
	h := newHarness(t)
	cloud := newFakeCloud(t)
	admin := h.pushUser("secure-admin", true, "admin-password")
	return h, cloud, admin
}

// guarded changes a setting that has to be confirmed.
func guarded(value string, proof map[string]string) map[string]string {
	body := map[string]string{"retention_audit_days": value}
	for k, v := range proof {
		body[k] = v
	}
	return body
}

func (h *harness) confirmPush(userID, action string) string {
	h.t.Helper()
	resp := h.expect(200, "POST", "/api/v1/admin/confirm/push", userID, map[string]string{"action": action})
	var out struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil || out.RequestID == "" {
		h.t.Fatalf("confirm push: %s", resp)
	}
	return out.RequestID
}

func TestWith2FATheAdminConfirmsWithACodeNotThePassword(t *testing.T) {
	h, _, admin := confirmAdminSetup(t)
	if resp := h.expect(200, "GET", "/api/v1/admin/confirm", admin, nil); !strings.Contains(resp, `"method":"2fa"`) || !strings.Contains(resp, `"push":true`) {
		t.Fatalf("methods = %s", resp)
	}
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", nil))
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_password": "admin-password"}))
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_totp_code": "000000"}))

	code := confirmCode(t)
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_totp_code": code}))
	// The same code doesn't work a second time.
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("200", map[string]string{"admin_totp_code": code}))
	var v string
	if err := h.db.Get(&v, "SELECT `value` FROM settings WHERE `key`='retention_audit_days'"); err != nil || v != "100" {
		t.Fatalf("setting = %q %v", v, err)
	}
}

func TestPhoneApprovalConfirmsOnlyWhatItWasAskedFor(t *testing.T) {
	h, cloud, admin := confirmAdminSetup(t)

	id := h.confirmPush(admin, "security_settings")
	if got, _ := cloud.created[len(cloud.created)-1]["context_detail"].(string); got != "Confirm: change security settings" {
		t.Fatalf("phone shows %q", got)
	}
	// Not answered yet.
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_push_id": id}))
	if resp := h.expect(200, "GET", "/api/v1/auth/push/"+id, admin, nil); !strings.Contains(resp, "pending") {
		t.Fatalf("status = %s", resp)
	}
	cloud.set(id, "approved")
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_push_id": id}))
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("200", map[string]string{"admin_push_id": id}))

	// Approved for one thing, used for another.
	resetPushAuthStateForTest()
	other := h.confirmPush(admin, "stop_monitoring")
	cloud.set(other, "approved")
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("200", map[string]string{"admin_push_id": other}))

	h.expect(400, "POST", "/api/v1/admin/confirm/push", admin, map[string]string{"action": "Your bank: approve now"})
}

// Approvals given to sign in or to connect can't confirm an admin change, and a
// confirmation can't sign anyone in.
func TestOtherApprovalsCannotConfirmAndTheReverse(t *testing.T) {
	h, cloud, admin := confirmAdminSetup(t)
	_, login := h.loginPush(`{"username":"secure-admin","password":"admin-password"}`, "x")
	loginID, _ := login["push_request_id"].(string)
	if loginID == "" {
		t.Fatalf("login = %v", login)
	}
	cloud.set(loginID, "approved")
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_push_id": loginID}))

	id := h.confirmPush(admin, "security_settings")
	cloud.set(id, "approved")
	code, out := h.loginPush(`{"username":"secure-admin","password":"admin-password","push_auth_request_id":"`+id+`"}`, "x")
	if code == 200 && out["token"] != nil {
		t.Fatal("a confirmation signed someone in")
	}
}

func TestSomeoneElsesApprovalCannotConfirm(t *testing.T) {
	h, cloud, admin := confirmAdminSetup(t)
	second := h.pushUser("second-admin", true, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(admin, confirmSecret), admin)
	id := h.confirmPush(second, "security_settings")
	cloud.set(id, "approved")
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_push_id": id}))
	h.expect(404, "GET", "/api/v1/auth/push/"+id, admin, nil)
}

func TestGuessingTheConfirmationCodeIsLimited(t *testing.T) {
	h, _, admin := confirmAdminSetup(t)
	last := 0
	for i := 0; i < 8; i++ {
		last, _ = h.call("PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_totp_code": "000000"}))
	}
	if last != 429 {
		t.Fatalf("after 8 wrong codes = %d, want 429", last)
	}
	if _, locked := loginLocked(secondFactorKey(admin)); locked {
		t.Error("wrong confirmation codes locked the codes used to connect")
	}
}

func TestTheOtherProtectedChangesUseTheSameCheck(t *testing.T) {
	h, cloud, admin := confirmAdminSetup(t)
	target := h.user("has-2fa", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=?, notify_login=1 WHERE id=?", h.sealTOTP(target, confirmSecret), target)

	path := "/api/v1/admin/users/" + target
	h.expect(401, "PUT", path, admin, map[string]any{"disable_totp": true, "admin_password": "admin-password"})
	id := h.confirmPush(admin, "disable_user_2fa")
	cloud.set(id, "approved")
	h.expect(200, "PUT", path, admin, map[string]any{"disable_totp": true, "admin_push_id": id})

	monitoring := "/api/v1/admin/users/" + target + "/monitoring"
	h.expect(401, "PUT", monitoring, admin, map[string]any{"admin_password": "admin-password"})
	h.expect(200, "PUT", monitoring, admin, map[string]any{"admin_totp_code": confirmCode(t)})

	resetPushAuthStateForTest()
	recipients := "/api/v1/admin/notifications/recipients"
	h.expect(401, "PUT", recipients, admin, map[string]any{"user_ids": []string{admin}, "admin_password": "admin-password"})
	id = h.confirmPush(admin, "alert_recipients")
	cloud.set(id, "approved")
	// A request that is wrong anyway doesn't use up the approval.
	h.expect(400, "PUT", recipients, admin, map[string]any{"user_ids": []string{target}, "admin_push_id": id})
	h.expect(200, "PUT", recipients, admin, map[string]any{"user_ids": []string{admin}, "admin_push_id": id})
}

func TestWithout2FAThePasswordStillConfirms(t *testing.T) {
	h := newHarness(t)
	admin := h.user("plain-admin", true, "admin-password")
	if resp := h.expect(200, "GET", "/api/v1/admin/confirm", admin, nil); !strings.Contains(resp, `"method":"password"`) {
		t.Fatalf("methods = %s", resp)
	}
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_totp_code": "123456"}))
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_password": "admin-password"}))
	h.expect(400, "POST", "/api/v1/admin/confirm/push", admin, map[string]string{"action": "security_settings"})
}
