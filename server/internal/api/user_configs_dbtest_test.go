//go:build dbtest

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"proidentity/internal/auth"
	"proidentity/internal/storagekey"
)

// profileCall runs one handler of the stored profiles as this person, without
// the sign-in checks before it, which also read from the database.
func (h *harness) profileCall(handler http.HandlerFunc, userID, id string) (int, map[string]string) {
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	r := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(r.Context(), auth.ClaimsCtxKey, &auth.Claims{UserID: userID})
	w := httptest.NewRecorder()
	handler(w, r.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rc)))
	out := map[string]string{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// A person's devices that ask for the first time at the same moment get the same
// key, and it is the stored one. Otherwise what one of them stores is lost.
func TestDevicesAskingAtOnceGetTheSameProfileKey(t *testing.T) {
	h := newHarness(t)
	for round := 0; round < 10; round++ {
		u := h.user("twodevices"+uuid.New().String()[:8], false, "pw")
		keys := make([]string, 8)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if code, out := h.profileCall(h.srv.handleGetConfigKey, u, ""); code == 200 {
					keys[i] = out["key"]
				}
			}()
		}
		close(start)
		wg.Wait()
		stored := h.opened(storagekey.ConfigKey, u, "SELECT encrypted_key FROM user_config_keys WHERE user_id=?")
		if len(stored) != 32 {
			t.Fatalf("stored key: %d bytes", len(stored))
		}
		for i, k := range keys {
			if k != base64.StdEncoding.EncodeToString([]byte(stored)) {
				t.Fatalf("round %d: device %d didn't get the stored key", round, i)
			}
		}
	}
}

// A failed read is not "no key yet" and not "deleted": the key stays, and the
// apps hear about a fault instead of a missing profile.
func TestAFailedReadLosesNoStoredProfile(t *testing.T) {
	h := newHarness(t)
	u := h.user("unlucky", false, "pw")
	id := uuid.New().String()
	h.db.MustExec("INSERT INTO user_configs (id, user_id, name, encrypted_content) VALUES (?, ?, 'home', 'sealed')", id, u)
	code, before := h.profileCall(h.srv.handleGetConfigKey, u, "")
	if code != 200 || before["key"] == "" {
		t.Fatalf("first key = %d", code)
	}
	if code, _ := h.profileCall(h.srv.handleDownloadUserConfig, u, uuid.New().String()); code != 404 {
		t.Errorf("a profile that doesn't exist = %d, want 404", code)
	}

	// On one connection, reading finds nothing while writing still works.
	h.db.SetMaxOpenConns(1)
	h.db.MustExec("SET SESSION sql_select_limit=0")
	code, out := h.profileCall(h.srv.handleGetConfigKey, u, "")
	h.db.MustExec("SET SESSION sql_select_limit=DEFAULT")
	h.db.SetMaxOpenConns(0)
	if code != 500 || out["key"] != "" {
		t.Errorf("a key that couldn't be read = %d, want 500 and no key", code)
	}

	h.db.MustExec("RENAME TABLE user_configs TO user_configs_away")
	for name, handler := range map[string]http.HandlerFunc{"list": h.srv.handleListUserConfigs, "content": h.srv.handleDownloadUserConfig} {
		if code, _ := h.profileCall(handler, u, id); code != 500 {
			t.Errorf("%s while the table can't be read = %d, want 500", name, code)
		}
	}
	h.db.MustExec("RENAME TABLE user_configs_away TO user_configs")

	if code, after := h.profileCall(h.srv.handleGetConfigKey, u, ""); code != 200 || after["key"] != before["key"] {
		t.Errorf("the key changed (%d)", code)
	}
}
