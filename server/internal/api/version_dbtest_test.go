//go:build dbtest

package api

import (
	"strings"
	"testing"

	"proidentity"
	"proidentity/internal/auth"
)

func TestOnlyFullAdminsSeeTheVersionOfTheServer(t *testing.T) {
	h := newHarness(t)
	admin, user, delegate := h.user("admin", true, "pw"), h.user("bob", false, "pw"), h.user("delegate", false, "pw")
	h.member(delegate, h.role("settings", auth.PermSystemSettings))
	want := `{"date":"` + proidentity.Date + `","version":"` + proidentity.Version + `"}`
	if got := h.expect(200, "GET", "/api/v1/admin/version", admin, nil); strings.TrimSpace(got) != want {
		t.Errorf("an admin gets %s, not %s", got, want)
	}
	h.expect(403, "GET", "/api/v1/admin/version", user, nil)
	h.expect(403, "GET", "/api/v1/admin/version", delegate, nil)
	h.expect(401, "GET", "/api/v1/admin/version", "", nil)
	if info := h.expect(200, "GET", "/api/v1/info", "", nil); strings.Contains(info, proidentity.Version) || strings.Contains(info, proidentity.Date) {
		t.Errorf("everybody can see the version: %s", info)
	}
}
