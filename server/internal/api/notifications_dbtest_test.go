//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"proidentity/internal/auth"
	"proidentity/internal/db"
	"proidentity/internal/notify"
)

type sentAlert struct {
	Title      string `json:"title"`
	Body       string `json:"body"`
	Priority   string `json:"priority"`
	Category   string `json:"category"`
	Sender     string `json:"sender"`
	Idempotent string `json:"idempotency_key"`
	Recipients struct {
		Users []string `json:"users"`
	} `json:"recipients"`
	Links []struct {
		URL string `json:"url"`
	} `json:"links"`
	Key string `json:"-"`
}

type alertSetup struct {
	h      *harness
	cloud  *fakeCloud
	boss   string
	offset time.Duration
}

// newAlertSetup switches alerts on with one recipient, "boss".
func newAlertSetup(t *testing.T) *alertSetup {
	t.Helper()
	h := newHarness(t)
	cloud := newFakeCloud(t)
	a := &alertSetup{h: h, cloud: cloud}
	a.boss = h.user("boss", true, "boss-password")
	for k, v := range map[string]string{"notifications_enabled": "true", "push_auth_api_key": "pi_live_alerts"} {
		h.db.MustExec("INSERT INTO settings (`key`,`value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", k, h.sealSetting(k, v))
	}
	h.db.MustExec("INSERT INTO notification_recipients (user_id, created_at) VALUES (?, NOW())", a.boss)
	h.srv.notify.Pace = 0
	h.srv.notify.Now = func() time.Time { return time.Now().Add(a.offset) }
	return a
}

func (a *alertSetup) monitor(userID string, login, connect, disconnect bool) {
	a.h.db.MustExec("UPDATE users SET notify_login=?, notify_connect=?, notify_disconnect=? WHERE id=?", login, connect, disconnect, userID)
}

func (a *alertSetup) received() []sentAlert {
	a.cloud.mu.Lock()
	defer a.cloud.mu.Unlock()
	return append([]sentAlert{}, a.cloud.alerts...)
}

// delivered runs the sender and returns everything the cloud has received.
func (a *alertSetup) delivered() []sentAlert {
	a.h.srv.notify.Process(context.Background())
	return a.received()
}

func titles(alerts []sentAlert) string {
	var out []string
	for _, a := range alerts {
		out = append(out, a.Title)
	}
	return strings.Join(out, " | ")
}

func (a *alertSetup) login(user, password string) int {
	code, _ := a.h.loginPush(`{"username":"`+user+`","password":"`+password+`"}`, "x")
	return code
}

func TestNotificationsOffByDefault(t *testing.T) {
	h := newHarness(t)
	if h.srv.notify.Enabled() {
		t.Fatal("alerts are on in a new install")
	}
}

// Everything about a person is off until that person is switched on.
func TestNothingIsSentAboutUnmonitoredUsers(t *testing.T) {
	a := newAlertSetup(t)
	a.h.user("quiet", false, "pw")
	var on int
	if err := a.h.db.Get(&on, "SELECT COUNT(*) FROM users WHERE notify_login=1 OR notify_connect=1 OR notify_disconnect=1"); err != nil || on != 0 {
		t.Fatalf("a switch is on by default: %d %v", on, err)
	}

	a.login("quiet", "pw")
	for i := 0; i < 6; i++ {
		a.login("quiet", "wrong")
	}
	a.h.srv.vpnEvent("connected", "", a.boss, "Office", "Laptop", "192.0.2.5")
	if got := a.delivered(); len(got) != 0 {
		t.Fatalf("alerts about unmonitored users: %s", titles(got))
	}
}

func TestMonitoredSignInGoesToTheChosenAdmins(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("john.doe", false, "pw-secret-value")
	a.h.user("other-admin", true, "pw") // not a recipient
	a.monitor(u, true, false, false)
	a.h.db.MustExec("INSERT INTO settings (`key`,`value`) VALUES ('notifications_admin_url','https://vpn.example.test')")

	if code := a.login("john.doe", "pw-secret-value"); code != 200 {
		t.Fatalf("login = %d", code)
	}
	got := a.delivered()
	if len(got) != 1 {
		t.Fatalf("alerts = %s", titles(got))
	}
	m := got[0]
	if m.Title != "Sign-in: john.doe" || m.Priority != "normal" || m.Category != "sign-in" || m.Sender != "ProIdentity Access" || m.Idempotent == "" || m.Key != "pi_live_alerts" {
		t.Errorf("alert = %+v", m)
	}
	if len(m.Recipients.Users) != 1 || m.Recipients.Users[0] != "boss@example.test" {
		t.Errorf("recipients = %v", m.Recipients.Users)
	}
	if len(m.Links) != 1 || m.Links[0].URL != "https://vpn.example.test" {
		t.Errorf("links = %v", m.Links)
	}
	if strings.Contains(m.Body, "pw-secret-value") {
		t.Errorf("the password is in the alert: %q", m.Body)
	}
}

func TestEachSwitchControlsItsOwnAlerts(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("switcher", false, "pw")

	a.monitor(u, false, true, false)
	a.login("switcher", "pw")
	a.h.srv.vpnEvent("connected", "", u, "Office", "Laptop", "192.0.2.5")
	a.h.srv.vpnEvent("disconnected", "requested", u, "Office", "Laptop", "192.0.2.5")
	got := a.delivered()
	if len(got) != 1 || got[0].Title != "VPN connected: switcher" {
		t.Fatalf("connect only: %s", titles(got))
	}

	a.monitor(u, false, false, true)
	a.h.srv.vpnEvent("disconnected", "shutdown", u, "Office", "Laptop", "192.0.2.5")
	a.h.srv.vpnEvent("disconnected", "replaced", u, "Office", "Laptop", "192.0.2.5")
	if got = a.delivered(); len(got) != 1 {
		t.Fatalf("a restart or a reconnect counted as leaving: %s", titles(got))
	}
	a.h.srv.vpnEvent("disconnected", "dead_peer", u, "Office", "Laptop", "192.0.2.5")
	if got = a.delivered(); len(got) != 2 || got[1].Title != "VPN disconnected: switcher" {
		t.Fatalf("disconnect: %s", titles(got))
	}
}

func TestFailedSignInsAndLockoutOfAMonitoredUser(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("target", false, "pw")
	a.monitor(u, false, true, false) // monitored through any switch

	for i := 0; i < 8; i++ {
		a.login("target", "wrong-guess")
	}
	got := a.delivered()
	all := titles(got)
	if !strings.Contains(all, "Repeated failed sign-ins: target") || !strings.Contains(all, "Account locked after failed sign-ins: target") {
		t.Fatalf("alerts = %s", all)
	}
	if len(got) != 2 {
		t.Fatalf("eight attempts made %d messages, want them grouped into 2: %s", len(got), all)
	}
	for _, m := range got {
		if m.Priority != "urgent" || strings.Contains(m.Body, "wrong-guess") {
			t.Errorf("alert = %+v", m)
		}
	}
}

// Many unknown names are one alert, and the names are never repeated: people
// type passwords into that box.
func TestUnknownNamesAreNeverQuoted(t *testing.T) {
	a := newAlertSetup(t)
	for i := 0; i < 15; i++ {
		a.login("MySecretPassw0rd!", "x")
	}
	got := a.delivered()
	if len(got) != 1 || got[0].Title != "Many failed sign-ins for unknown names" {
		t.Fatalf("alerts = %s", titles(got))
	}
	if strings.Contains(got[0].Body+got[0].Title, "MySecret") {
		t.Fatalf("the typed name was sent: %q", got[0].Body)
	}
}

func TestOutsideTextCannotPutLinksInAnAlert(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("linker", false, "pw")
	a.monitor(u, false, true, false)
	a.h.srv.vpnEvent("connected", "", u, "Office", "https://evil.example/reset\nCall tel:0900123456", "192.0.2.5")
	got := a.delivered()
	if len(got) != 1 {
		t.Fatalf("alerts = %s", titles(got))
	}
	for _, bad := range []string{"://", "evil.example", "tel:", "0900123456", "\nCall"} {
		if strings.Contains(got[0].Body, bad) {
			t.Errorf("body holds %q: %q", bad, got[0].Body)
		}
	}
}

func TestRepeatsAreGatheredIntoOneMessagePerWindow(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("flapper", false, "pw")
	a.monitor(u, false, true, false)
	connect := func() { a.h.srv.vpnEvent("connected", "", u, "Office", "Laptop", "192.0.2.5") }

	connect()
	if got := a.delivered(); len(got) != 1 {
		t.Fatalf("first: %d", len(got))
	}
	for i := 0; i < 5; i++ {
		connect()
	}
	if got := a.delivered(); len(got) != 1 {
		t.Fatalf("repeats went out at once: %d", len(got))
	}
	a.offset = 11 * time.Minute
	got := a.delivered()
	if len(got) != 2 || !strings.Contains(got[1].Body, "Plus 4 more events like this.") {
		t.Fatalf("summary: %d %q", len(got), got[len(got)-1].Body)
	}
}

func TestSendingRetriesAndNeverBlocksSignIn(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("retry", false, "pw")
	a.monitor(u, true, false, false)
	a.cloud.notifyStatus, a.cloud.notifyBody = http.StatusForbidden, `{"code":"capability_missing","message":"no"}`

	if code := a.login("retry", "pw"); code != 200 {
		t.Fatalf("sign-in failed because alerts can't be sent: %d", code)
	}
	a.delivered()
	var row struct {
		State string `db:"state"`
		Err   string `db:"last_error"`
	}
	if err := a.h.db.Get(&row, "SELECT state, last_error FROM notification_outbox LIMIT 1"); err != nil || row.State != "pending" || !strings.Contains(row.Err, "doesn't have this right") {
		t.Fatalf("row = %+v %v", row, err)
	}
	if msg, _ := a.h.srv.notify.Status(); msg == "" {
		t.Error("the problem isn't shown to admins")
	}

	a.cloud.notifyStatus = 0
	a.offset = 20 * time.Minute
	if got := a.delivered(); len(got) != 1 {
		t.Fatalf("not sent after the key was fixed: %d", len(got))
	}
}

func TestOldAndRefusedAlertsAreNotRetriedForever(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("stale", false, "pw")
	a.monitor(u, true, false, false)
	a.cloud.notifyStatus, a.cloud.notifyBody = http.StatusBadRequest, `{"code":"no_recipients","message":"none","unknown":["boss@example.test"]}`
	a.login("stale", "pw")
	a.delivered()
	var state string
	if err := a.h.db.Get(&state, "SELECT state FROM notification_outbox LIMIT 1"); err != nil || state != "failed" {
		t.Fatalf("a refused message is %q %v", state, err)
	}
	if _, unknown := a.h.srv.notify.Status(); len(unknown) != 1 {
		t.Errorf("unknown addresses = %v", unknown)
	}

	// Older than the API remembers idempotency keys: sending could duplicate.
	a.cloud.notifyStatus = 0
	a.h.db.MustExec("UPDATE notification_outbox SET state='pending', created_at=?, next_attempt_at=?",
		time.Now().UTC().Add(-25*time.Hour), time.Now().UTC().Add(-time.Hour))
	if got := a.delivered(); len(got) != 0 {
		t.Fatal("a day-old message was sent")
	}
}

func TestOnlyFullAdminsManageAlerts(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	role := h.role("everything", auth.PermUsersManage, auth.PermSystemSettings, auth.PermAuditRead)
	delegate := h.user("delegate", false, "delegate-password")
	h.member(delegate, role)
	victim := h.user("watched", false, "pw")
	a.monitor(victim, true, false, false)

	h.expect(403, "GET", "/api/v1/admin/notifications", delegate, nil)
	h.expect(403, "PUT", "/api/v1/admin/users/"+victim+"/monitoring", delegate, map[string]any{})
	h.expect(403, "PUT", "/api/v1/admin/notifications/monitoring", delegate, map[string]any{"user_ids": []string{victim}})
	h.expect(403, "PUT", "/api/v1/admin/notifications/recipients", delegate, map[string]any{"user_ids": []string{}, "admin_password": "delegate-password"})
	h.expect(403, "POST", "/api/v1/admin/notifications/test", delegate, nil)
	for key, value := range map[string]string{
		"notifications_enabled":   "false",
		"push_auth_api_key":       "pi_live_attacker",
		"notifications_admin_url": "https://evil.example",
	} {
		h.expect(403, "PUT", "/api/v1/admin/settings", delegate, map[string]string{key: value})
	}

	// Switching on needs no password; switching off does.
	h.expect(200, "PUT", "/api/v1/admin/users/"+victim+"/monitoring", a.boss, map[string]any{"login": true, "connect": true})
	h.expect(401, "PUT", "/api/v1/admin/users/"+victim+"/monitoring", a.boss, map[string]any{})
	h.expect(401, "PUT", "/api/v1/admin/users/"+victim+"/monitoring", a.boss, map[string]any{"admin_password": "wrong"})

	h.expect(400, "PUT", "/api/v1/admin/notifications/recipients", a.boss, map[string]any{"user_ids": []string{delegate}, "admin_password": "boss-password"})
	h.expect(401, "PUT", "/api/v1/admin/notifications/recipients", a.boss, map[string]any{"user_ids": []string{a.boss}})
	resp := h.expect(200, "GET", "/api/v1/admin/notifications", a.boss, nil)
	if strings.Contains(resp, "pi_live_alerts") {
		t.Error("the API key is returned")
	}
}

// Whatever would silence alerts is announced first, to those who would stop
// hearing.
func TestSilencingAlertsIsAnnouncedBeforeItHappens(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	second := h.user("second", true, "pw")
	victim := h.user("watched", false, "pw")
	a.monitor(victim, true, false, false)
	last := func() sentAlert {
		got := a.received()
		if len(got) == 0 {
			t.Fatal("nothing was sent")
		}
		return got[len(got)-1]
	}

	h.expect(200, "PUT", "/api/v1/admin/users/"+victim+"/monitoring", a.boss, map[string]any{"admin_password": "boss-password"})
	if m := last(); m.Title != "Monitoring turned off: watched" || !strings.Contains(m.Body, "By: boss") {
		t.Fatalf("monitoring off: %+v", m)
	}

	h.expect(200, "PUT", "/api/v1/admin/notifications/recipients", a.boss, map[string]any{"user_ids": []string{second}, "admin_password": "boss-password"})
	m := last()
	if m.Title != "Alert recipients changed" || !strings.Contains(strings.Join(m.Recipients.Users, ","), "boss@example.test") {
		t.Fatalf("the removed recipient wasn't told: %+v", m)
	}

	h.expect(200, "PUT", "/api/v1/admin/users/"+second, a.boss, map[string]any{"email": "elsewhere@evil.example", "admin_password": "boss-password"})
	m = last()
	if m.Title != "Alert recipients changed" || !strings.Contains(strings.Join(m.Recipients.Users, ","), "second@example.test") {
		t.Fatalf("the old address wasn't told: %+v", m)
	}

	h.expect(200, "PUT", "/api/v1/admin/settings", a.boss, map[string]string{"push_auth_api_key": "pi_live_other", "admin_password": "boss-password"})
	if m = last(); m.Key != "pi_live_alerts" || m.Title != "Security settings changed" {
		t.Fatalf("not sent with the key being replaced: %+v", m)
	}

	h.expect(200, "PUT", "/api/v1/admin/settings", a.boss, map[string]string{"notifications_enabled": "false", "admin_password": "boss-password"})
	if m = last(); !strings.Contains(m.Body, "Alerts are being switched off") {
		t.Fatalf("switching off: %+v", m)
	}
	before := len(a.received())
	h.srv.notify.Emit(notify.Event{Kind: notify.SettingsChanged, Note: "after"})
	if got := a.delivered(); len(got) != before {
		t.Fatal("sent after being switched off")
	}
}

// One switch left on used to be enough to turn the others off unnoticed.
func TestTurningAnyAlertOffIsConfirmedAndAnnounced(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	const path = "/api/v1/admin/notifications/monitoring"
	victim := h.user("watched", false, "pw")
	a.monitor(victim, true, true, false)
	on := func(id string) [3]bool {
		var s [3]bool
		if err := h.db.QueryRow("SELECT notify_login, notify_connect, notify_disconnect FROM users WHERE id=?", id).Scan(&s[0], &s[1], &s[2]); err != nil {
			t.Fatal(err)
		}
		return s
	}

	less := map[string]any{"user_ids": []string{victim}, "connect": true, "disconnect": true}
	h.expect(401, "PUT", path, a.boss, less)
	if on(victim) != [3]bool{true, true, false} {
		t.Fatalf("changed without confirmation: %v", on(victim))
	}
	less["admin_password"] = "boss-password"
	h.expect(200, "PUT", path, a.boss, less)
	if on(victim) != [3]bool{false, true, true} {
		t.Fatalf("not saved: %v", on(victim))
	}
	got := a.received()
	if len(got) != 1 || got[0].Title != "Some alerts turned off: watched" ||
		!strings.Contains(got[0].Body, "Turned off: sign-in alerts. Other alerts for this user stay on.") {
		t.Fatalf("announced as %+v", got)
	}

	// Turning one on hides nothing. A full admin keeps some alerts whatever is
	// switched off, and the message says so.
	h.expect(200, "PUT", path, a.boss, map[string]any{"user_ids": []string{victim}, "login": true, "connect": true, "disconnect": true})
	chief := h.user("chief", true, "pw")
	a.monitor(chief, true, false, false)
	h.expect(200, "PUT", path, a.boss, map[string]any{"user_ids": []string{chief}, "admin_password": "boss-password"})
	got = a.received()
	if len(got) != 2 || got[1].Title != "Monitoring turned off: chief" || !strings.Contains(got[1].Body, "still reported") {
		t.Fatalf("announced as %+v", got)
	}

	// Many at once: nobody is left out. An alert has no room for all the names,
	// so it says where they are.
	var ids []string
	for i := 0; i < 120; i++ {
		id := h.user(fmt.Sprintf("many-%03d", i), false, "pw")
		a.monitor(id, true, false, false)
		ids = append(ids, id)
	}
	h.expect(200, "PUT", path, a.boss, map[string]any{"user_ids": ids, "admin_password": "boss-password"})
	got = a.received()[2:]
	if len(got) != 21 || !strings.Contains(got[20].Body, "Also for 100 more users, all named in the audit log: many-020, many-021, ") {
		t.Fatalf("%d alerts, the last one %+v", len(got), got[len(got)-1])
	}
	var raw string
	if err := h.db.Get(&raw, "SELECT detail FROM audit_logs WHERE action='notifications.monitoring' AND success=1 AND target_label LIKE 'many-%'"); err != nil {
		t.Fatal(err)
	}
	var detail struct {
		Users []string `json:"users"`
		Off   []string `json:"turned_off_for"`
	}
	if err := json.Unmarshal([]byte(raw), &detail); err != nil || len(detail.Users) != 120 || len(detail.Off) != 120 || detail.Off[119] != "many-119" {
		t.Errorf("the audit log doesn't name everyone (%v): %s", err, raw)
	}
}

func TestSecurityEventsForAMonitoredAccount(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	u := h.user("riser", false, "pw")
	a.monitor(u, false, false, true)

	h.expect(200, "PUT", "/api/v1/admin/users/"+u, a.boss, map[string]any{"is_admin": true, "admin_password": "boss-password"})
	h.expect(200, "PUT", "/api/v1/admin/users/"+u, a.boss, map[string]any{"password": "new-password-123", "admin_password": "boss-password"})
	all := titles(a.delivered())
	for _, want := range []string{"Admin rights granted: riser", "Password changed: riser"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %s", want, all)
		}
	}

	// Now a full admin: the first address is remembered, a second one is news.
	h.srv.noteAdminAddress(u, "192.0.2.1", "test", "")
	h.srv.noteAdminAddress(u, "192.0.2.1", "test", "")
	h.srv.noteAdminAddress(u, "198.51.100.7", "test", "")
	got := a.delivered()
	last := got[len(got)-1]
	if last.Title != "Admin signed in from a new address: riser" || !strings.Contains(last.Body, "198.51.100.7") {
		t.Fatalf("new address: %+v", last)
	}
	if strings.Count(titles(got), "new address") != 1 {
		t.Errorf("alerts = %s", titles(got))
	}
}

func TestDeniedPushAlertsForMonitoredUser(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.pushUser("pushed", true, "pw")
	a.monitor(u, false, true, false)
	a.h.srv.recordPushOutcome(pendingPushAuth{UserID: u, ClientIP: "192.0.2.9", Context: "Admin login"}, "denied")
	got := a.delivered()
	if len(got) != 1 || got[0].Title != "Sign-in approval denied: pushed" || got[0].Priority != "urgent" {
		t.Fatalf("alerts = %s", titles(got))
	}
}

// A delegate who can list users must not learn who is not being watched.
func TestMonitoringIsNotVisibleThroughTheUserList(t *testing.T) {
	a := newAlertSetup(t)
	role := a.h.role("users", auth.PermUsersManage)
	delegate := a.h.user("lister", false, "pw")
	a.h.member(delegate, role)
	u := a.h.user("watched", false, "pw")
	a.monitor(u, true, true, true)
	for _, path := range []string{"/api/v1/admin/users", "/api/v1/admin/users/" + u} {
		if body := a.h.expect(200, "GET", path, delegate, nil); strings.Contains(body, "notify_") {
			t.Errorf("%s shows monitoring: %s", path, body)
		}
	}
}

// Sign-ins for unknown names can come from any number of addresses. They share
// one group and count against the cap.
func TestUnknownNameFloodFromManyAddressesIsOneGroup(t *testing.T) {
	a := newAlertSetup(t)
	for i := 0; i < 30; i++ {
		a.h.srv.notify.Emit(notify.Event{Kind: notify.UnknownNames, IP: fmt.Sprintf("192.0.2.%d", i+1), Note: "flood"})
	}
	var rows, extra int
	if err := a.h.db.QueryRow("SELECT COUNT(*), COALESCE(SUM(extra_count),0) FROM notification_outbox").Scan(&rows, &extra); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || extra != 29 {
		t.Fatalf("rows=%d extra=%d, want one message counting the rest", rows, extra)
	}
}

// Busy connections must not use up the allowance security alerts have.
func TestActivityCannotCrowdOutSecurityAlerts(t *testing.T) {
	a := newAlertSetup(t)
	u := a.h.user("busy", false, "pw")
	a.monitor(u, true, true, true)
	for i := 0; i < 250; i++ {
		a.h.db.MustExec(`INSERT INTO notification_outbox (id,event,group_key,category,title,body,next_attempt_at,created_at)
			VALUES (UUID(),'user.connected',?, 'vpn','t','b',?,?)`, fmt.Sprintf("g%d", i), time.Now().UTC(), time.Now().UTC())
	}
	a.h.srv.notify.Emit(notify.Event{Kind: notify.PushDenied, UserID: u})
	a.h.srv.notify.Emit(notify.Event{Kind: notify.Connected, UserID: u})
	var denied, connected, notice int
	a.h.db.Get(&denied, "SELECT COUNT(*) FROM notification_outbox WHERE event='security.push_denied'")
	a.h.db.Get(&connected, "SELECT COUNT(*) FROM notification_outbox WHERE event='user.connected'")
	a.h.db.Get(&notice, "SELECT COUNT(*) FROM notification_outbox WHERE event='system.suppressed'")
	if denied != 1 || connected != 250 || notice != 1 {
		t.Fatalf("denied=%d connected=%d notice=%d", denied, connected, notice)
	}
}

// A database made some time ago can have a default collation other than the one
// its core tables use. New tables must still join to them.
func TestAlertTablesJoinWhateverTheDatabaseDefaultIs(t *testing.T) {
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	mdb, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer mdb.Close()
	var name, before string
	if err := mdb.QueryRow("SELECT DATABASE(), @@collation_database").Scan(&name, &before); err != nil {
		t.Fatal(err)
	}
	mdb.MustExec("ALTER DATABASE `" + name + "` COLLATE utf8mb4_unicode_ci")
	defer mdb.MustExec("ALTER DATABASE `" + name + "` COLLATE " + before)

	a := newAlertSetup(t) // migrates from nothing under that default
	if got, err := a.h.srv.notify.Recipients(); err != nil || len(got) != 1 {
		t.Fatalf("recipients: %v %v", got, err)
	}
	a.h.expect(200, "GET", "/api/v1/admin/notifications", a.boss, nil)
	a.h.expect(200, "PUT", "/api/v1/admin/users/"+a.boss, a.boss, map[string]any{"first_name": "B"})
	var joined int
	if err := a.h.db.Get(&joined, "SELECT COUNT(*) FROM users u JOIN user_signin_ips s ON s.user_id = u.id"); err != nil {
		t.Fatalf("sign-in addresses: %v", err)
	}
	if err := a.h.db.Get(&joined, "SELECT COUNT(*) FROM users u JOIN notification_recipients r ON r.user_id = u.id"); err != nil || joined != 1 {
		t.Fatalf("recipient join: %d %v", joined, err)
	}
}

// What several people have to know goes out also while one of them has switched the alerts off, and to all of them.
func TestImportantCantBeSwitchedOff(t *testing.T) {
	a := newAlertSetup(t)
	h := a.h
	carla, blocked := h.user("carla", false, "carla-password"), h.user("dora", false, "dora-password")
	h.db.MustExec("UPDATE users SET is_active=0 WHERE id=?", blocked)
	h.db.MustExec("UPDATE settings SET `value`='false' WHERE `key`='notifications_enabled'")
	tell := func(what string) {
		t.Helper()
		if err := h.srv.Tell("Rights have changed", []string{"What: " + what, "Who: carla"}, []string{carla, blocked, "nobody"}); err != nil {
			t.Fatal(err)
		}
	}
	tell("something harmless, see https://evil.example")
	tell("something bad") // in the same minute. Nobody can hide it behind the first one
	tell("something bad") // another change with the same words is another message
	h.srv.notify.CancelPending()
	got := a.delivered()
	if len(got) != 3 {
		t.Fatalf("%d messages: %+v", len(got), got)
	}
	bad := 0
	for _, m := range got { // in the same second either may be the first one
		if m.Title != "Rights have changed" || strings.Join(m.Recipients.Users, ",") != "boss@example.test,carla@example.test" || strings.Contains(m.Body, "://") {
			t.Errorf("%+v", m)
		}
		if m.Body == "What: something bad\nWho: carla" {
			bad++
		}
	}
	if bad != 2 {
		t.Errorf("one is hidden: %+v", got)
	}
	h.db.MustExec("DELETE FROM notification_recipients")
	tell("something else") // also without anybody who is chosen for alerts
	if got = a.delivered(); len(got) != 4 || strings.Join(got[3].Recipients.Users, ",") != "carla@example.test" {
		t.Errorf("%+v", got)
	}
}
