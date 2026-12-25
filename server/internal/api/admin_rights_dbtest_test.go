//go:build dbtest

package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"proidentity/internal/auth"
	"proidentity/internal/devcrypto"
	"proidentity/internal/storagekey"
)

// withFields returns body plus more, for a request that also carries a proof.
func withFields(body map[string]any, more ...any) map[string]any {
	out := map[string]any{}
	for k, v := range body {
		out[k] = v
	}
	for i := 0; i < len(more); i += 2 {
		out[more[i].(string)] = more[i+1]
	}
	return out
}

func (h *harness) countRows(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.Get(&n, query, args...); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *harness) officeServer(name string) string {
	id := uuid.New().String()
	h.db.MustExec(`INSERT INTO wg_servers (id, name, endpoint, port, interface_name, private_key, public_key, subnet, external, is_active, created_at)
		VALUES (?, ?, 'vpn.example.test', 51820, 'wg9', '', 'pub', '10.250.0.0/24', 1, 1, NOW())`, id, name)
	return id
}

// A11: someone who may manage resources can't widen a bundle they have.
func TestResourceDelegateCantWidenTheirOwnAccess(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "pw")
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, h.role("resources", auth.PermResourcesManage))
	srv := h.officeServer("Office")
	newBundle := func(name string) string {
		return makeID(h, h.expect(200, "POST", "/api/v1/admin/resource-groups", admin, map[string]any{"name": name}))
	}
	mine, theirs := newBundle("mine"), newBundle("theirs")
	h.db.MustExec("INSERT INTO user_server_access (user_id, server_id) VALUES (?, ?)", delegate, srv)
	h.db.MustExec("INSERT INTO server_bundle_access (server_id, bundle_id) VALUES (?, ?)", srv, mine)
	h.db.MustExec("INSERT INTO user_bundle_access (user_id, server_id, bundle_id) VALUES (?, ?, ?)", delegate, srv, mine)

	host := map[string]any{"name": "ERP", "ip_address": "10.1.0.5", "type": "host", "mask": nil, "ports": "443"}
	inMine := makeID(h, h.expect(200, "POST", "/api/v1/admin/resources", delegate, host))
	other := makeID(h, h.expect(200, "POST", "/api/v1/admin/resources", delegate, withFields(host, "name", "NAS")))
	h.expect(200, "POST", "/api/v1/admin/resource-groups/"+mine+"/resources", admin, map[string]any{"resource_id": inMine})

	// Adding to the own bundle, and changing what is in it.
	h.expect(403, "POST", "/api/v1/admin/resource-groups/"+mine+"/resources", delegate, map[string]any{"resource_id": other})
	path := "/api/v1/admin/resources/" + inMine
	for _, change := range []map[string]any{
		withFields(host, "ip_address", "10.1.0.6"),
		withFields(host, "type", "network", "mask", 16),
		withFields(host, "ports", "1-65535"),
		withFields(host, "ports", ""),
		{"ports": "22"},
		withFields(host, "name", "renamed", "ip_address", "10.9.9.9"),
	} {
		h.expect(403, "PUT", path, delegate, change)
	}
	var now struct {
		Name  string  `db:"name"`
		IP    string  `db:"ip_address"`
		Type  string  `db:"type"`
		Ports *string `db:"ports"`
	}
	if err := h.db.Get(&now, "SELECT name, ip_address, type, ports FROM resources WHERE id=?", inMine); err != nil ||
		now.Name != "ERP" || now.IP != "10.1.0.5" || now.Type != "host" || now.Ports == nil || *now.Ports != "443" {
		t.Fatalf("resource after refused changes = %+v %v", now, err)
	}
	if n := h.countRows("SELECT COUNT(*) FROM resource_group_members WHERE resource_group_id=?", mine); n != 1 {
		t.Fatalf("own bundle has %d resources, want 1", n)
	}

	// Its name and description, with the rest unchanged, as the form sends it.
	h.expect(200, "PUT", path, delegate, withFields(host, "name", "ERP server", "description", "Finance"))
	// Everything else goes on as before: other bundles, and taking away.
	h.expect(200, "POST", "/api/v1/admin/resource-groups/"+theirs+"/resources", delegate, map[string]any{"resource_id": other})
	h.expect(200, "PUT", "/api/v1/admin/resources/"+other, delegate, withFields(host, "name", "NAS", "ip_address", "10.1.0.7", "ports", "445"))
	h.expect(200, "DELETE", "/api/v1/admin/resource-groups/"+mine+"/resources/"+inMine, delegate, nil)
	// A full admin isn't limited.
	h.expect(200, "POST", "/api/v1/admin/resource-groups/"+mine+"/resources", admin, map[string]any{"resource_id": other})
	h.expect(200, "PUT", "/api/v1/admin/resources/"+other, admin, withFields(host, "ip_address", "10.1.0.8"))
}

func TestVeryWideNetworksNeedAFullAdmin(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "pw")
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, h.role("resources", auth.PermResourcesManage))
	network := func(ip string, mask int) map[string]any {
		return map[string]any{"name": ip, "ip_address": ip, "type": "network", "mask": mask}
	}
	h.expect(403, "POST", "/api/v1/admin/resources", delegate, network("0.0.0.0", 1))
	h.expect(403, "POST", "/api/v1/admin/resources", delegate, network("128.0.0.0", 1))
	h.expect(403, "POST", "/api/v1/admin/resources", delegate, network("10.0.0.0", 7))
	small := makeID(h, h.expect(200, "POST", "/api/v1/admin/resources", delegate, network("10.0.0.0", 8)))
	h.expect(403, "PUT", "/api/v1/admin/resources/"+small, delegate, map[string]any{"mask": 1})
	if n := h.countRows("SELECT COUNT(*) FROM resources WHERE mask < 8"); n != 0 {
		t.Fatalf("%d wide networks stored", n)
	}

	wide := makeID(h, h.expect(200, "POST", "/api/v1/admin/resources", admin, network("0.0.0.0", 1)))
	bundle := makeID(h, h.expect(200, "POST", "/api/v1/admin/resource-groups", delegate, map[string]any{"name": "b"}))
	h.expect(403, "POST", "/api/v1/admin/resource-groups/"+bundle+"/resources", delegate, map[string]any{"resource_id": wide})
	h.expect(403, "PUT", "/api/v1/admin/resources/"+wide, delegate, map[string]any{"ports": "80"})
	h.expect(200, "PUT", "/api/v1/admin/resources/"+wide, delegate, withFields(network("0.0.0.0", 1), "name", "Everything"))
	h.expect(200, "POST", "/api/v1/admin/resource-groups/"+bundle+"/resources", admin, map[string]any{"resource_id": wide})
}

// A12: what a launcher opens is decided by a full admin who confirms it.
func TestLauncherTargetsNeedAFullAdminAndConfirmation(t *testing.T) {
	h, cloud, admin := confirmAdminSetup(t)
	settings := h.user("settings", false, "pw")
	h.member(settings, h.role("two limited roles", auth.PermDashboardsManage, auth.PermSystemSettings))
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Apps"}))
	items := "/api/v1/admin/dashboard-items"
	launcher := map[string]any{"owner_type": "dashboard", "owner_id": d, "kind": "launch", "title": "Files", "url": `\\files\public`}
	link := withFields(launcher, "kind", "link", "title", "Intranet", "url", "https://intranet.example.test")

	h.expect(403, "POST", items, settings, withFields(launcher, "admin_password", "pw"))
	h.expect(401, "POST", items, admin, launcher)
	h.expect(401, "POST", items, admin, withFields(launcher, "admin_totp_code", "000000"))
	if n := h.countRows("SELECT COUNT(*) FROM dashboard_items"); n != 0 {
		t.Fatalf("%d tiles after refusals", n)
	}
	// Approved on the phone, for this and nothing else.
	id := h.confirmPush(admin, "launcher")
	if got, _ := cloud.created[len(cloud.created)-1]["context_detail"].(string); got != "Confirm: add or change an app launcher" {
		t.Fatalf("phone shows %q", got)
	}
	cloud.set(id, "approved")
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, guarded("100", map[string]string{"admin_push_id": id}))
	id = h.confirmPush(admin, "launcher")
	cloud.set(id, "approved")
	// A refused target doesn't use the approval up.
	h.expect(400, "POST", items, admin, withFields(launcher, "url", `\\files\public\tool.exe`, "admin_push_id", id))
	tile := makeID(h, h.expect(200, "POST", items, admin, withFields(launcher, "admin_push_id", id)))

	// Turning a link into a launcher and changing the target are the same thing.
	linkID := makeID(h, h.expect(200, "POST", items, settings, link))
	h.expect(403, "PUT", items+"/"+linkID, settings, launcher)
	h.expect(401, "PUT", items+"/"+linkID, admin, launcher)
	h.expect(403, "PUT", items+"/"+tile, settings, withFields(launcher, "url", `\\other\share`))
	h.expect(401, "PUT", items+"/"+tile, admin, withFields(launcher, "url", `\\other\share`))
	if n := h.countRows(`SELECT COUNT(*) FROM dashboard_items WHERE id=? AND url='\\\\files\\public'`, tile); n != 1 {
		t.Fatal("target changed without confirmation")
	}
	// Other edits need neither.
	h.expect(200, "PUT", items+"/"+tile, settings, withFields(launcher, "title", "Shared files", "color", "blue"))
	h.expect(200, "PUT", items+"/"+tile, admin, withFields(launcher, "title", "Files again"))
	h.expect(200, "PUT", items+"/"+linkID, settings, withFields(link, "url", "https://wiki.example.test"))

	h.expect(200, "PUT", items+"/"+tile, admin, withFields(launcher, "url", `\\other\share`, "admin_totp_code", confirmCode(t)))
	for user, want := range map[string]string{admin: `"may_add_launchers":true`, settings: `"may_add_launchers":false`} {
		if resp := h.expect(200, "GET", "/api/v1/admin/dashboards/options", user, nil); !strings.Contains(resp, want) || !strings.Contains(resp, `"may_edit_launchers":true`) {
			t.Errorf("options = %s", resp)
		}
	}
}

// Launchers and links made by earlier versions stay on the dashboards, can be
// edited, and reach the apps encoded.
func TestTilesFromEarlierVersionsKeepWorking(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "admin-password")
	editor := h.user("editor", false, "pw")
	h.member(editor, h.role("editor", auth.PermDashboardsManage, auth.PermSystemSettings))
	alice := h.user("alice", false, "pw")
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Old"}))
	h.expect(200, "PUT", "/api/v1/admin/dashboards/"+d+"/assignments", admin, map[string]any{"user_ids": []string{alice}})
	old := []struct{ kind, stored, sent string }{
		{"launch", `\\files\apps\tool.exe`, `\\files\apps\tool.exe`},
		{"launch", `rdp://full address=s:host`, `rdp://full%20address=s:host`},
		{"link", `mailto:it@example.test?subject=x" /a "C:/f`, `mailto:it@example.test?subject=x%22%20/a%20%22C:/f`},
		{"link", `https://h.example.test/a b?q="<`, `https://h.example.test/a%20b?q=%22%3C`},
	}
	ids := make([]string, len(old))
	for i, o := range old {
		ids[i] = uuid.New().String()
		h.db.MustExec(`INSERT INTO dashboard_items (id, owner_type, owner_id, kind, title, url, sort_order) VALUES (?, 'dashboard', ?, ?, 'old', ?, ?)`, ids[i], d, o.kind, o.stored, i)
	}
	check := func(when string) {
		t.Helper()
		items := myDashboards(h, alice).Dashboards[0].Items
		if len(items) != len(old) {
			t.Fatalf("%s: %d tiles, want %d", when, len(items), len(old))
		}
		for i, o := range old {
			if items[i].URL != o.sent {
				t.Errorf("%s: sent %q, want %q", when, items[i].URL, o.sent)
			}
		}
	}
	check("stored by an earlier version")

	// A new title doesn't count as a new target, and saving stores the encoded form.
	for i, o := range old {
		h.expect(200, "PUT", "/api/v1/admin/dashboard-items/"+ids[i], editor, map[string]any{
			"owner_type": "dashboard", "owner_id": d, "kind": o.kind, "title": "new title", "url": o.stored})
		var stored string
		if err := h.db.Get(&stored, "SELECT url FROM dashboard_items WHERE id=?", ids[i]); err != nil || stored != o.sent {
			t.Errorf("stored %q %v, want %q", stored, err, o.sent)
		}
	}
	check("after an edit")
}

// The column holds 2048 characters, also once spaces are written as %20.
func TestALinkThatGetsTooLongIsRefusedClearly(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "admin-password")
	d := makeID(h, h.expect(200, "POST", "/api/v1/admin/dashboards", admin, map[string]any{"name": "Long"}))
	h.expect(400, "POST", "/api/v1/admin/dashboard-items", admin, map[string]any{"owner_type": "dashboard", "owner_id": d,
		"kind": "link", "title": "x", "url": "https://h.example.test/?q=" + strings.Repeat("a ", 1000)})
}

// A14: adding an interface someone else set up takes a full admin.
func TestExternalServersNeedAFullAdmin(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "pw")
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, h.role("servers", auth.PermServersManage))
	body := map[string]any{"name": "Site", "endpoint": "vpn.example.test", "interface_name": "wg7", "subnet": "10.77.0.0/24",
		"external": true, "public_key": base64.StdEncoding.EncodeToString(make([]byte, 32))}
	h.expect(403, "POST", "/api/v1/admin/servers", delegate, body)
	// There is no such interface here, so nobody can add it.
	if resp := h.expect(409, "POST", "/api/v1/admin/servers", admin, body); !strings.Contains(resp, "wg7") {
		t.Errorf("unclear message: %s", resp)
	}
	if n := h.countRows("SELECT COUNT(*) FROM wg_servers"); n != 0 {
		t.Fatalf("%d servers added", n)
	}
}

// V8 and E8: what someone who may only manage servers does with their users.
func TestServersDelegateAndTheUsersOfAServer(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "pw")
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, h.role("servers", auth.PermServersManage))
	alice := h.user("alice", false, "pw")
	srv := h.officeServer("Office")
	path := "/api/v1/admin/servers/" + srv + "/users"

	// To the database all of these are the delegate's ID.
	for _, self := range []string{delegate, strings.ToUpper(delegate), delegate + " "} {
		h.expect(403, "POST", path, delegate, map[string]string{"user_id": self})
	}
	h.expect(404, "POST", path, delegate, map[string]string{"user_id": uuid.New().String()})
	// Someone else is stored as the users table has them, so reports find them.
	h.expect(200, "POST", path, delegate, map[string]string{"user_id": strings.ToUpper(alice)})
	if n := h.countRows("SELECT COUNT(*) FROM user_server_access WHERE BINARY user_id=?", alice); n != 1 {
		t.Errorf("%d rows with alice's exact ID, want 1", n)
	}
	h.expect(200, "POST", path, admin, map[string]string{"user_id": admin})
	h.expect(403, "DELETE", path+"/"+admin, delegate, nil)
	if n := h.countRows("SELECT COUNT(*) FROM user_server_access WHERE server_id=? AND user_id IN (?, ?)", srv, admin, delegate); n != 1 {
		t.Fatalf("%d of admin and delegate have access, want only the admin", n)
	}

	var list []map[string]any
	if err := json.Unmarshal([]byte(h.expect(200, "GET", path, delegate, nil)), &list); err != nil || len(list) != 2 {
		t.Fatalf("users = %v %v", list, err)
	}
	for _, u := range list {
		for key := range u {
			switch key {
			case "id", "username", "email", "first_name", "last_name":
			default:
				t.Errorf("the list shows %q", key)
			}
		}
		if u["id"] == "" || u["username"] == "" || u["email"] == "" {
			t.Errorf("incomplete: %v", u)
		}
	}

	h.expect(200, "DELETE", path+"/"+alice, delegate, nil)
	h.expect(200, "DELETE", path+"/"+admin, admin, nil)
}

// V10: a longer timeout keeps a tunnel up after a sign-out or password reset.
func TestSessionTimeoutIsAGuardedSetting(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "admin-pw")
	delegate := h.user("delegate", false, "pw")
	h.member(delegate, h.role("settings", auth.PermSystemSettings))
	h.expect(403, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"session_timeout": "86400"})
	h.expect(401, "PUT", "/api/v1/admin/settings", admin, map[string]string{"session_timeout": "120"})
	// The panel sends every setting: an unchanged one is fine.
	h.expect(200, "PUT", "/api/v1/admin/settings", delegate, map[string]string{"session_timeout": "90", "vpn_name": "Corp"})
	h.expect(200, "PUT", "/api/v1/admin/settings", admin, map[string]string{"session_timeout": "120", "admin_password": "admin-pw"})
}

// C6: a profile can't use the computer's own certificates. One stored before
// that rule gives a clear answer when it is saved or downloaded.
func TestProfilesUsingTheComputersCertificates(t *testing.T) {
	h := newHarness(t)
	admin := h.user("admin", true, "pw")
	const old = "client\nremote vpn.example.test 1194\ncryptoapicert \"SUBJ:laptop\"\n"
	profiles := "/api/v1/admin/openvpn/profiles"
	upload := map[string]any{"name": "Old", "config": base64.StdEncoding.EncodeToString([]byte(old))}
	if resp := h.expect(400, "POST", profiles, admin, upload); !strings.Contains(resp, "computer's own store") {
		t.Errorf("unclear message: %s", resp)
	}

	id := uuid.New().String()
	blob, err := h.srv.encryptProfile(storagekey.OpenVPNProfile, id, old)
	if err != nil {
		t.Fatal(err)
	}
	h.db.MustExec(`INSERT INTO openvpn_profiles (id, name, config_encrypted, requires_totp, auth_user_pass, dev_type, allow_custom_ip, created_by)
		VALUES (?, 'Old', ?, 0, 0, 'tun', 0, ?)`, id, blob, admin)
	h.expect(400, "PUT", profiles+"/"+id, admin, upload)
	// The admin can still read it, to repair it, and save it without the option.
	h.expect(200, "POST", profiles+"/"+id+"/config", admin, nil)

	alice := h.user("alice", false, "pw")
	h.expect(200, "POST", profiles+"/"+id+"/assignments", admin, map[string]string{"user_id": alice})
	_, clientPub, _ := devcrypto.GenerateKeyPair()
	serverPriv, serverPub, _ := devcrypto.GenerateKeyPair()
	device := uuid.New().String()
	h.db.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, is_active)
		VALUES (?, 'laptop', ?, ?, ?, ?, 1)`, device, clientPub, h.sealDevice(device, serverPriv), serverPub, alice)
	bound := h.issue(alice, auth.TokenBinding{DeviceID: device})
	download := func() int {
		code, _ := h.send("GET", "/api/v1/openvpn/profiles/"+id+"/config", bound, map[string]string{"X-Device-ID": device}, "")
		return code
	}
	if code := download(); code != 422 {
		t.Errorf("download of the old profile = %d, want 422", code)
	}
	h.expect(200, "PUT", profiles+"/"+id, admin, map[string]any{"name": "Old",
		"config": base64.StdEncoding.EncodeToString([]byte("client\nremote vpn.example.test 1194\n"))})
	if code := download(); code != 200 {
		t.Errorf("download after the repair = %d, want 200", code)
	}
}
