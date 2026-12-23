//go:build dbtest

package api

import (
	"strings"
	"testing"

	"proidentity/internal/auth"
)

// The groups table has a permissions column the Group struct doesn't hold;
// selecting * into it failed silently, so roles looked empty everywhere.
func TestRoleMembersAreListed(t *testing.T) {
	h := newHarness(t)
	admin := h.user("roles-admin", true, "pw-roles-admin-1")
	member := h.user("roles-member", false, "pw-roles-member-1")
	roleID := h.role("Roles Test", auth.PermUsersManage)

	h.expect(200, "POST", "/api/v1/admin/users/"+member+"/groups", admin, map[string]string{"group_id": roleID})

	got := h.expect(200, "GET", "/api/v1/admin/users/"+member+"/groups", admin, nil)
	if !strings.Contains(got, roleID) || !strings.Contains(got, "Roles Test") {
		t.Fatalf("the person's roles don't include the one just given: %s", got)
	}
	got = h.expect(200, "GET", "/api/v1/admin/groups/"+roleID, admin, nil)
	if !strings.Contains(got, "Roles Test") {
		t.Fatalf("reading the role failed: %s", got)
	}
	got = h.expect(200, "PUT", "/api/v1/admin/groups/"+roleID, admin, map[string]string{"description": "changed"})
	if !strings.Contains(got, "changed") {
		t.Fatalf("renaming the role returned no role: %s", got)
	}
}
