//go:build dbtest

package api

import (
	"encoding/base64"
	"testing"

	"proidentity/internal/storagekey"
)

func storedProfileKey(t *testing.T, h *harness) string {
	t.Helper()
	return h.opened(storagekey.Setting, profileKeySetting, "SELECT `value` FROM settings WHERE `key`=?")
}

// The key encrypts every stored profile: replacing it loses them all.
func TestProfileKeyIsOnlyEverCreatedWhenMissing(t *testing.T) {
	h := newHarness(t)
	t.Setenv("PROIDENTITY_PROFILE_KEY", "")
	h.db.MustExec("DELETE FROM settings WHERE `key`=?", profileKeySetting)

	first, err := h.srv.openvpnProfileKey()
	if err != nil {
		t.Fatal(err)
	}
	if storedProfileKey(t, h) != base64.StdEncoding.EncodeToString(first) {
		t.Fatal("the returned key isn't the stored one")
	}
	again, err := h.srv.openvpnProfileKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(again) {
		t.Fatal("a second key was made")
	}

	// A damaged value stops here, leaving it for a restore from backup. So does a
	// readable one, which someone else put there.
	for _, damaged := range []string{h.sealSetting(profileKeySetting, "not-a-key"), base64.StdEncoding.EncodeToString(first)} {
		h.db.MustExec("UPDATE settings SET `value`=? WHERE `key`=?", damaged, profileKeySetting)
		if _, err := h.srv.openvpnProfileKey(); err == nil {
			t.Fatal("a damaged key was accepted")
		}
		var now string
		if err := h.db.Get(&now, "SELECT `value` FROM settings WHERE `key`=?", profileKeySetting); err != nil || now != damaged {
			t.Fatalf("a damaged key was overwritten (%v)", err)
		}
	}

	// An empty row counts as missing.
	h.db.MustExec("UPDATE settings SET `value`='' WHERE `key`=?", profileKeySetting)
	made, err := h.srv.openvpnProfileKey()
	if err != nil || len(made) != 32 {
		t.Fatalf("empty value: %v", err)
	}

	// A database failure is not "no key yet".
	h.db.MustExec("RENAME TABLE settings TO settings_gone")
	_, failErr := h.srv.openvpnProfileKey()
	h.db.MustExec("RENAME TABLE settings_gone TO settings")
	if failErr == nil {
		t.Fatal("expected an error while the database is failing")
	}
	if got := storedProfileKey(t, h); got != base64.StdEncoding.EncodeToString(made) {
		t.Fatal("the key changed during the failure")
	}
}
