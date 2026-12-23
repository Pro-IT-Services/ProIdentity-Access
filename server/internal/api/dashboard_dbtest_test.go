//go:build dbtest

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"strings"
	"testing"

	"github.com/google/uuid"
	"proidentity/internal/auth"
	"proidentity/internal/dashboard"
)

type dashView struct {
	Dashboards []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Items    []dashboard.ViewItem
		Sections []dashboard.Section
	} `json:"dashboards"`
	Images  map[string]string `json:"images"`
	Servers map[string]string `json:"servers"`
	Version string            `json:"version"`
}

func myDashboards(h *harness, user string) dashView {
	h.t.Helper()
	var v dashView
	if err := json.Unmarshal([]byte(h.expect(200, "GET", "/api/v1/dashboards", user, nil)), &v); err != nil {
		h.t.Fatal(err)
	}
	return v
}

func makeID(h *harness, resp string) string {
	h.t.Helper()
	var x struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(resp), &x); err != nil || x.ID == "" {
		h.t.Fatalf("no id in %s", resp)
	}
	return x.ID
}

func pngDataURL(w, hgt int) string {
	var b bytes.Buffer
	png.Encode(&b, image.NewRGBA(image.Rect(0, 0, w, hgt)))
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestDashboardsShowOnlyWhenAssigned(t *testing.T) {
	h := newHarness(t)
	admin := h.user("dashadmin", true, "admin-password")
	alice := h.user("alice", false, "pw")
	bob := h.user("bob", false, "pw")
	staff := h.role("staff")
	h.member(bob, staff)

	// Nothing assigned: no dashboards.
	if v := myDashboards(h, alice); len(v.Dashboards) != 0 {
		t.Fatalf("unassigned = %+v", v)
	}

	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Company"}))
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "dashboard", "owner_id": d, "kind": "heading", "title": "Everyday"})
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "dashboard", "owner_id": d, "kind": "link", "title": "Intranet", "url": "https://intranet.example.test", "icon": "globe", "color": "blue"})
	if v := myDashboards(h, alice); len(v.Dashboards) != 0 {
		t.Fatal("dashboard shown before it was assigned")
	}

	// Directly to alice, and to bob through his role.
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}, "group_ids": []string{staff}})
	for _, u := range []string{alice, bob} {
		v := myDashboards(h, u)
		if len(v.Dashboards) != 1 || len(v.Dashboards[0].Items) != 2 || v.Dashboards[0].Items[1].URL != "https://intranet.example.test" {
			t.Fatalf("assigned view = %+v", v)
		}
	}
	// Removing the role assignment removes it for bob only.
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}})
	if v := myDashboards(h, bob); len(v.Dashboards) != 0 {
		t.Fatal("still shown to bob")
	}
}

func TestDashboardShowsTilesOfReachableResources(t *testing.T) {
	h := newHarness(t)
	admin := h.user("dashadmin", true, "admin-password")
	alice := h.user("alice", false, "pw")
	srv := uuid.New().String()
	h.db.MustExec(`INSERT INTO wg_servers (id, name, endpoint, port, interface_name, private_key, public_key, subnet, external, is_active, created_at)
		VALUES (?, 'Office', 'vpn.example.test', 51820, 'wg9', '', 'pub', '10.250.0.0/24', 1, 1, NOW())`, srv)
	bundle, other := uuid.New().String(), uuid.New().String()
	h.db.MustExec("INSERT INTO resource_groups (id, name) VALUES (?, 'Finance'), (?, 'Labs')", bundle, other)
	res := uuid.New().String()
	h.db.MustExec("INSERT INTO resources (id, name, ip_address) VALUES (?, 'ERP', '10.1.0.5')", res)
	h.db.MustExec("INSERT INTO resource_group_members (resource_group_id, resource_id) VALUES (?, ?)", bundle, res)
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", alice, srv)
	h.db.MustExec("INSERT INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)", srv, bundle)
	h.db.MustExec("INSERT INTO user_bundle_access (user_id, server_id, bundle_id) VALUES (?, ?, ?)", alice, srv, bundle)

	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "resource", "owner_id": res, "kind": "link", "title": "ERP", "url": "https://erp.internal", "needs_vpn": true})
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "resource", "owner_id": res, "kind": "launch", "title": "ERP share", "url": `\\erp\docs`, "needs_vpn": true, "admin_password": "admin-password"})
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "bundle", "owner_id": other, "kind": "link", "title": "Lab wiki", "url": "https://labs.internal"})

	// Without a dashboard nothing shows, even with resource tiles.
	if v := myDashboards(h, alice); len(v.Dashboards) != 0 {
		t.Fatal("resource tiles shown without a dashboard")
	}
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Mine"}))
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}})
	v := myDashboards(h, alice)
	secs := v.Dashboards[0].Sections
	if len(secs) != 1 || secs[0].Name != "ERP" || len(secs[0].Items) != 2 {
		t.Fatalf("sections = %+v (only ERP's tiles: Labs isn't reachable)", secs)
	}
	if got := secs[0].Items[0].ServerIDs; len(got) != 1 || got[0] != srv || v.Servers[srv] != "Office" {
		t.Fatalf("connect-first server = %v %v", got, v.Servers)
	}

	// The dashboard can leave them out.
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d, admin, map[string]any{"show_resource_items": false})
	if v := myDashboards(h, alice); len(v.Dashboards[0].Sections) != 0 {
		t.Fatal("sections shown although turned off")
	}

	// Detaching the bundle from the server takes its tiles away too.
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d, admin, map[string]any{"show_resource_items": true})
	h.db.MustExec("DELETE FROM server_bundle_access WHERE bundle_id=?", bundle)
	if v := myDashboards(h, alice); len(v.Dashboards[0].Sections) != 0 {
		t.Fatal("tiles of a bundle no longer reachable")
	}

	// Deleting the resource deletes its tiles.
	h.expect(200, "DELETE", "/api/v1/admin/resources/"+res, admin, nil)
	var n int
	h.db.Get(&n, "SELECT COUNT(*) FROM dashboard_items WHERE owner_id=?", res)
	if n != 0 {
		t.Fatalf("%d tiles left of a deleted resource", n)
	}
}

func TestDashboardItemRules(t *testing.T) {
	h := newHarness(t)
	admin := h.user("dashadmin", true, "admin-password")
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Rules"}))
	item := func(kind, url string) map[string]any {
		return map[string]any{"owner_type": "dashboard", "owner_id": d, "kind": kind, "title": "x", "url": url}
	}
	for _, bad := range []map[string]any{
		item("link", "javascript:alert(1)"),
		item("link", "ftp://files.example"),
		item("link", "intranet"),
		item("launch", "javascript:alert(1)"),
		item("launch", "data:text/html,hi"),
		item("launch", "notes"),
		item("launch", `search-ms:query=x&crumb=location:\\evil\s`),
		item("launch", "ms-msdt:/id PCWDiagnostic"),
		item("launch", "file:///C:/Windows/System32/cmd.exe"),
		{"owner_type": "dashboard", "owner_id": d, "kind": "link", "title": "x", "url": "https://a.example", "icon": "skull"},
		{"owner_type": "dashboard", "owner_id": uuid.New().String(), "kind": "heading", "title": "x"},
	} {
		h.expect(400, "POST", "/api/v1/admin/dashboard-items", admin, bad)
	}
	for _, good := range []map[string]any{
		item("link", "mailto:help@example.test"),
		item("launch", `\\files\public`),
		item("launch", `C:\Program Files\App\app.exe`),
		item("launch", "rdp://full%20address=s:host"),
		item("launch", "ms-teams:/l/chat/0/0"),
		item("launch", "/Applications/Calculator.app"),
	} {
		h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, withFields(good, "admin_password", "admin-password"))
	}

	// Images: re-encoded, size-checked, and put on a tile.
	h.expect(400, "POST", "/api/v1/admin/dashboard-images", admin, map[string]string{"data_url": pngDataURL(600, 20)})
	h.expect(400, "POST", "/api/v1/admin/dashboard-images", admin, map[string]string{"data_url": "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="})
	img := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboard-images", admin, map[string]string{"data_url": pngDataURL(64, 64)}))
	tile := map[string]any{"owner_type": "dashboard", "owner_id": d, "kind": "link", "title": "Logo", "url": "https://a.example", "image_id": img}
	id := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, tile))
	alice := h.user("alice", false, "pw")
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}})
	if v := myDashboards(h, alice); !strings.HasPrefix(v.Images[img], "data:image/png;base64,") {
		t.Fatalf("image not sent with the dashboard: %v", v.Images)
	}
	// The image goes when its tile does.
	h.expect(200, "DELETE", "/api/v1/admin/dashboard-items/"+id, admin, nil)
	var n int
	h.db.Get(&n, "SELECT COUNT(*) FROM dashboard_images WHERE id=?", img)
	if n != 0 {
		t.Fatal("unused image kept")
	}
}

func TestDashboardsNeedTheirPermission(t *testing.T) {
	h := newHarness(t)
	helper := h.user("helper", false, "pw")
	h.member(helper, h.role("helpdesk", auth.PermUsersManage))
	h.expect(403, "GET", "/api/v1/admin/dashboards", helper, nil)
	h.expect(403, "POST", "/api/v1/admin/dashboards", helper, map[string]any{"name": "x"})

	editor := h.user("editor", false, "pw")
	h.member(editor, h.role("dash", auth.PermDashboardsManage))
	dash := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", editor, map[string]any{"name": "x"}))
	// Links yes; launchers start programs, so they need a full admin.
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", editor, map[string]any{
		"owner_type": "dashboard", "owner_id": dash, "kind": "link", "title": "x", "url": "https://a.example"})
	h.expect(403, "POST", "/api/v1/admin/dashboard-items", editor, map[string]any{
		"owner_type": "dashboard", "owner_id": dash, "kind": "launch", "title": "x", "url": `\\files\public`})
	// Seeing what someone else gets reveals their access: that needs users.manage too.
	h.expect(403, "GET", "/api/v1/admin/dashboards/preview?user_id="+helper, editor, nil)
}

func TestDashboardLeavesOutTilesThatNoLongerPass(t *testing.T) {
	h := newHarness(t)
	admin := h.user("dashadmin", true, "admin-password")
	alice := h.user("alice", false, "pw")
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Old"}))
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}})
	h.expect(200, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{
		"owner_type": "dashboard", "owner_id": d, "kind": "launch", "title": "ok", "url": "rdp://host", "admin_password": "admin-password"})
	// Stored before the rules got stricter.
	h.db.MustExec(`INSERT INTO dashboard_items (id, owner_type, owner_id, kind, title, url) VALUES (?, 'dashboard', ?, 'launch', 'bad', 'ms-msdt:/id x')`, uuid.New().String(), d)
	v := myDashboards(h, alice)
	if len(v.Dashboards[0].Items) != 1 || v.Dashboards[0].Items[0].Title != "ok" {
		t.Fatalf("items = %+v", v.Dashboards[0].Items)
	}
}
