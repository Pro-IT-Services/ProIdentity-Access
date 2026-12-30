//go:build dbtest

package api

// What people notice of the storage key: nothing. And what someone who can write
// to the database gets out of it: no way in.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/auth"
	"proidentity/internal/devcrypto"
	"proidentity/internal/storagekey"
)

// oldData is what a server without a storage key has stored.
type oldData struct {
	alice, boss       string // alice has 2FA here, boss in the ProIdentity app
	device            string
	deviceKey         []byte // what alice's device encrypts with
	serverPriv        string
	configKey         []byte
	profileKey        []byte
	ovpn, wg, wgServe string
	passkey           *softKey
}

const oldAPIKey = "pi_live_from_before"

func (o *oldData) fill(t *testing.T, d *sqlx.DB) {
	h := &harness{t: t, db: d, srv: &Server{}} // for its helpers that only write rows
	o.alice, o.boss = h.user("alice", false, "alice-password"), h.user("boss", true, "boss-password")
	o.configKey, o.profileKey = []byte(strings.Repeat("\xff\x00k\x80", 8)), []byte(strings.Repeat("P", 32))
	d.MustExec("UPDATE users SET totp_enabled=1, totp_secret=?, config_key=? WHERE id=?", confirmSecret, o.configKey, o.alice)
	d.MustExec("UPDATE users SET totp_enabled=1, totp_method='proidentity' WHERE id=?", o.boss)
	_, o.passkey = h.passkey(o.alice, "Laptop")

	serverPriv, serverPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, err := devcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if o.deviceKey, err = devcrypto.DeriveSharedKey(clientPriv, serverPub); err != nil {
		t.Fatal(err)
	}
	o.device, o.serverPriv = uuid.New().String(), serverPriv
	d.MustExec(`INSERT INTO installations (id, device_name, client_public_key, server_private_key, server_public_key, user_id, is_active)
		VALUES (?, 'laptop', ?, ?, ?, ?, 1)`, o.device, clientPub, serverPriv, serverPub, o.alice)

	for k, v := range map[string]string{"push_auth_enabled": "true", "push_auth_api_key": oldAPIKey, "openvpn_profile_key": base64.StdEncoding.EncodeToString(o.profileKey)} {
		d.MustExec("INSERT INTO settings (`key`, `value`) VALUES (?, ?)", k, v)
	}
	o.ovpn, o.wg = uuid.New().String(), uuid.New().String()
	for table, id := range map[string]string{"openvpn": o.ovpn, "wireguard": o.wg} {
		blob, err := devcrypto.Encrypt(o.profileKey, []byte("the "+table+" profile"), []byte(id))
		if err != nil {
			t.Fatal(err)
		}
		d.MustExec("INSERT INTO "+table+"_profiles (id, name, config_encrypted) VALUES (?, 'Office', ?)", id, []byte(blob))
		d.MustExec("INSERT INTO "+table+"_profile_assignments (id, profile_id, user_id) VALUES (UUID(), ?, ?)", id, o.alice)
	}
	o.wgServe = h.vpnServer(o.alice)
}

// asDevice sends a request the way alice's app does.
func (o *oldData) asDevice(h *harness, method, path, token string, body any) (int, string) {
	h.t.Helper()
	sent := ""
	if body != nil {
		plain, _ := json.Marshal(body)
		ct, err := devcrypto.Encrypt(o.deviceKey, plain, []byte(o.device))
		if err != nil {
			h.t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"ct": ct})
		sent = string(b)
	}
	code, resp := h.send(method, path, token, map[string]string{"X-Device-ID": o.device}, sent)
	var env struct {
		CT string `json:"ct"`
	}
	_ = json.Unmarshal([]byte(resp), &env)
	if plain, err := devcrypto.Decrypt(o.deviceKey, env.CT, []byte(o.device)); err == nil {
		resp = string(plain)
	}
	return code, resp
}

// works goes through all that needs a secret. token is a sign-in from before.
func (o *oldData) works(h *harness, cloud *fakeCloud, token string) {
	t := h.t
	t.Helper()
	resetTOTPUse()
	resetPushAuthStateForTest()

	if code, resp := o.asDevice(h, "GET", "/api/v1/auth/me", token, nil); code != 200 || !strings.Contains(resp, `"username":"alice"`) {
		t.Errorf("a sign-in from before = %d %s", code, resp)
	}
	login := map[string]string{"username": "alice", "password": "alice-password", "totp_code": mustCode(t, confirmSecret)}
	if code, resp := o.asDevice(h, "POST", "/api/v1/auth/login", "", login); code != 200 || !strings.Contains(resp, `"token"`) {
		t.Errorf("sign-in with a 2FA code in the app = %d %s", code, resp)
	}
	// No server runs here, so 500 is what comes after the right code.
	connect := map[string]string{"server_id": o.wgServe, "client_public_key": base64.StdEncoding.EncodeToString(make([]byte, 32)), "totp_code": "000000"}
	if code, _ := o.asDevice(h, "POST", "/api/v1/sessions", token, connect); code != 401 {
		t.Errorf("connecting with a wrong code = %d", code)
	}
	connect["totp_code"] = mustCode(t, confirmSecret)
	if code, resp := o.asDevice(h, "POST", "/api/v1/sessions", token, connect); code != 500 {
		t.Errorf("connecting with the right code = %d %s", code, resp)
	}

	wa, err := auth.NewWebAuthn(testRPID, "Test", testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.wa = wa
	challenge, loginID := h.beginPasskey("alice")
	if code, resp := h.finishPasskey("alice", loginID, o.passkey.answer(t, challenge)); code != 200 {
		t.Errorf("passkey sign-in = %d %s", code, resp)
	}

	for _, c := range []struct {
		method, path string
		body         any
		want         string
	}{
		{"GET", "/api/v1/user/config-key", nil, base64.StdEncoding.EncodeToString(o.configKey)},
		{"GET", "/api/v1/openvpn/profiles/" + o.ovpn + "/config", nil, "the openvpn profile"},
		{"POST", "/api/v1/wireguard/profiles/" + o.wg + "/claim", map[string]any{}, "the wireguard profile"},
	} {
		if code, resp := o.asDevice(h, c.method, c.path, token, c.body); code != 200 || !strings.Contains(resp, c.want) {
			t.Errorf("%s = %d %s", c.path, code, resp)
		}
	}

	used := ""
	cloud.answer(func(_ http.ResponseWriter, r *http.Request) bool {
		used = r.Header.Get("X-API-Key")
		return false
	})
	defer cloud.answer(nil)
	h.expect(200, "POST", "/api/v1/auth/login", "", map[string]string{"username": "boss", "password": "boss-password", "totp_code": linkedCode})
	if used != oldAPIKey {
		t.Errorf("ProIdentity was asked with the key %q", used)
	}
	if resp := h.expect(200, "GET", "/api/v1/admin/settings", o.boss, nil); !strings.Contains(resp, `"push_auth_api_key":"__configured__"`) {
		t.Errorf("settings = %s", resp)
	}
}

func TestNobodyNoticesTheUpdateNorGoingBackAndForward(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.linked = map[string]string{"boss@example.test": linkedCode}
	t.Setenv("PROIDENTITY_PROFILE_KEY", "")
	var o oldData
	token := ""
	h := newHarnessWith(t, func(d *sqlx.DB) {
		o.fill(t, d)
		token = (&harness{t: t, db: d}).issue(o.alice, auth.TokenBinding{DeviceID: o.device})
	})
	ctx := context.Background()
	o.works(h, cloud, token)

	h.srv.key.Close()
	h.start() // a restart
	o.works(h, cloud, token)

	h.srv.key.Close()
	storagekey.Settle = 0
	if err := storagekey.Decrypt(ctx, h.db, h.keyFile, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Exactly what the older version knows.
	var row struct {
		Secret string `db:"totp_secret"`
		Key    []byte `db:"config_key"`
	}
	if err := h.db.Get(&row, "SELECT totp_secret, config_key FROM users WHERE id=?", o.alice); err != nil || row.Secret != confirmSecret || string(row.Key) != string(o.configKey) {
		t.Errorf("after going back: %+v %v", row, err)
	}
	var blob, apiKey, device string
	_ = h.db.Get(&blob, "SELECT config_encrypted FROM openvpn_profiles WHERE id=?", o.ovpn)
	_ = h.db.Get(&apiKey, "SELECT `value` FROM settings WHERE `key`='push_auth_api_key'")
	_ = h.db.Get(&device, "SELECT server_private_key FROM installations WHERE id=?", o.device)
	if plain, err := devcrypto.Decrypt(o.profileKey, blob, []byte(o.ovpn)); err != nil || string(plain) != "the openvpn profile" {
		t.Errorf("profile after going back: %q %v", plain, err)
	}
	if apiKey != oldAPIKey || device != o.serverPriv {
		t.Error("the API key or the device's key isn't what it was")
	}

	h.start()
	o.works(h, cloud, token)
}

// Whatever the server stores from now on is encrypted.
func TestNewSecretsAreStoredEncrypted(t *testing.T) {
	h := newHarness(t)
	t.Setenv("PROIDENTITY_PROFILE_KEY", "")
	boss := h.user("boss", true, "pw")

	var setup struct{ Secret string }
	_ = json.Unmarshal([]byte(h.expect(200, "POST", "/api/v1/auth/totp/setup", boss, map[string]string{"password": "pw"})), &setup)
	if got := h.opened(storagekey.TOTPPendingSecret, boss, "SELECT totp_pending_secret FROM users WHERE id=?"); got != setup.Secret {
		t.Error("the staged secret isn't the one handed out")
	}
	other := h.user("other", false, "pw")
	h.expect(200, "POST", "/api/v1/auth/totp/setup", other, map[string]string{"password": "pw"}) // stays staged
	h.expect(200, "POST", "/api/v1/auth/totp/confirm", boss, map[string]string{"code": mustCode(t, setup.Secret), "password": "pw"})
	if got := h.opened(storagekey.TOTPSecret, boss, "SELECT totp_secret FROM users WHERE id=?"); got != setup.Secret {
		t.Error("the confirmed secret isn't the staged one")
	}

	_, clientPub, _ := devcrypto.GenerateKeyPair()
	h.expect(200, "POST", "/api/v1/register", "", map[string]string{"device_name": "PC", "client_public_key": clientPub})
	if code, _ := h.profileCall(h.srv.handleGetConfigKey, boss, ""); code != 200 {
		t.Fatalf("key of personal profiles = %d", code)
	}
	conf := "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " +
		clientPub + "\nEndpoint = vpn.example.test:51820\nAllowedIPs = 10.0.0.0/24\n"
	for path, config := range map[string]string{"wireguard": conf, "openvpn": "client\nremote vpn.example.test 1194\n"} {
		profiles := "/api/v1/admin/" + path + "/profiles"
		body := map[string]any{"name": "Office", "config": base64.StdEncoding.EncodeToString([]byte(config))}
		var made struct{ ID string }
		_ = json.Unmarshal([]byte(h.expect(200, "POST", profiles, boss, body)), &made)
		var read struct{ Config string }
		_ = json.Unmarshal([]byte(h.expect(200, "POST", profiles+"/"+made.ID+"/config", boss, nil)), &read)
		if read.Config != config {
			t.Errorf("%s: read back %q", path, read.Config)
		}
		h.expect(200, "PUT", profiles+"/"+made.ID, boss, body)
	}
	resetTOTPUse()
	h.expect(200, "PUT", "/api/v1/admin/settings", boss, map[string]string{"push_auth_api_key": "pi_live_new", "admin_totp_code": mustCode(t, setup.Secret)})
	if got := h.srv.pushAccount().APIKey; got != "pi_live_new" {
		t.Errorf("API key = %q", got)
	}
	// The same one again is no change, so nothing has to be confirmed.
	h.expect(200, "PUT", "/api/v1/admin/settings", boss, map[string]string{"push_auth_api_key": "pi_live_new"})

	var out strings.Builder
	if err := storagekey.Check(context.Background(), h.db, h.keyFile, &out); err != nil || !strings.Contains(out.String(), " all 8 encrypted values ") {
		t.Errorf("check: %v\n%s", err, out.String())
	}
}

// Someone who can write to the database puts in values of their own, or moves
// those of others. None of them is used, and nobody gets in.
func TestForeignValuesInTheDatabaseAreNotUsed(t *testing.T) {
	h := newHarness(t)
	t.Setenv("PROIDENTITY_PROFILE_KEY", "")
	cloud := newFakeCloud(t)
	const foreign = "KRSXG5CTMVRXEZLU"
	victim := h.pushUser("victim", true, "stolen-password")
	own := h.user("intruder", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(own, foreign), own)

	said := logged(t)
	for name, put := range map[string]string{
		"a readable secret":       "UPDATE users SET totp_secret='" + foreign + "' WHERE id=?",
		"the intruder's own":      "UPDATE users v JOIN users i ON i.id='" + own + "' SET v.totp_secret=i.totp_secret WHERE v.id=?",
		"a mark before a secret":  "UPDATE users SET totp_secret='enc:v1:" + foreign + "' WHERE id=?",
		"the mark before garbage": "UPDATE users SET totp_secret='enc:v1:" + strings.Repeat("A", 60) + "' WHERE id=?",
	} {
		h.db.MustExec(put, victim)
		resetTOTPUse()
		w := h.reply("POST", "/api/v1/auth/login", "", "192.0.2.20", map[string]string{"username": "victim", "password": "stolen-password", "totp_code": mustCode(t, foreign)})
		if w.Code != 503 || !strings.Contains(w.Body.String(), "Tell your administrator") || strings.Contains(w.Body.String(), "token") {
			t.Errorf("%s: sign-in = %d %s", name, w.Code, w.Body)
		}
		if code, _ := h.call("POST", "/api/v1/auth/totp/disable", victim, map[string]string{"code": mustCode(t, foreign)}); code != 503 {
			t.Errorf("%s: turning 2FA off = %d", name, code)
		}
	}
	if !strings.Contains(said(), "users.totp_secret of "+victim) || strings.Contains(said(), foreign) {
		t.Errorf("the log doesn't name the place, or it has the value: %s", said())
	}

	// A staged secret would become the active one.
	h.db.MustExec("UPDATE users SET totp_enabled=0, totp_secret=NULL, totp_pending_secret=? WHERE id=?", foreign, victim)
	if code, _ := h.call("POST", "/api/v1/auth/totp/confirm", victim, map[string]string{"code": mustCode(t, foreign), "password": "stolen-password"}); code != 500 {
		t.Errorf("confirming a foreign secret = %d", code)
	}

	// An API key of their own would let them approve everyone's sign-ins.
	h.db.MustExec("UPDATE settings SET `value`='pi_live_intruder' WHERE `key`='push_auth_api_key'")
	if h.srv.pushAuthClient() != nil || h.srv.pushAuthClient() != nil {
		t.Error("a foreign API key is used")
	}
	before := cloud.count("auth-requests")
	h.webSignIn("intruder", "pw", "192.0.2.21")
	if cloud.count("auth-requests") != before {
		t.Error("ProIdentity was asked with a foreign key")
	}

	// The key of personal profiles: neither used nor replaced.
	h.db.MustExec("UPDATE users SET config_key=? WHERE id=?", []byte(strings.Repeat("k", 32)), victim)
	if code, out := h.profileCall(h.srv.handleGetConfigKey, victim, ""); code != 500 || out["key"] != "" {
		t.Errorf("a foreign key of personal profiles = %d %v", code, out)
	}
	if n := h.count("SELECT COUNT(*) FROM users WHERE id=? AND LENGTH(config_key)=32 AND id NOT IN (SELECT user_id FROM user_config_keys)", victim); n != 1 {
		t.Error("a key that can't be read was replaced")
	}
	// Who has a key goes on with it, also while there is another one from an older
	// version that ran without "decrypt".
	_, first := h.profileCall(h.srv.handleGetConfigKey, own, "")
	h.db.MustExec("UPDATE users SET config_key=? WHERE id=?", []byte(strings.Repeat("k", 32)), own)
	if code, out := h.profileCall(h.srv.handleGetConfigKey, own, ""); code != 200 || first["key"] == "" || out["key"] != first["key"] {
		t.Errorf("the first key next to a foreign one = %d", code)
	}

	// A device whose key they know, and a profile from the other table.
	private, _, _ := devcrypto.GenerateKeyPair()
	device, _, _ := h.device(victim)
	h.db.MustExec("UPDATE installations SET server_private_key=? WHERE id=?", private, device)
	if code, _ := h.send("GET", "/api/v1/info", "", map[string]string{"X-Device-ID": device}, ""); code != 500 {
		t.Errorf("a foreign device key = %d", code)
	}
	id := uuid.New().String()
	blob, err := h.srv.encryptProfile(storagekey.WireGuardProfile, id, "from the other table")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.decryptProfile(storagekey.OpenVPNProfile, id, blob); err == nil {
		t.Error("a WireGuard profile opens as an OpenVPN one")
	}
}

// Neither the key nor a secret shows up in the panel, a report, the audit log or
// the server's log.
func TestSecretsShowUpNowhere(t *testing.T) {
	said := logged(t)
	cloud := newFakeCloud(t)
	cloud.linked = map[string]string{"boss@example.test": linkedCode}
	t.Setenv("PROIDENTITY_PROFILE_KEY", "")
	var o oldData
	token := ""
	h := newHarnessWith(t, func(d *sqlx.DB) {
		o.fill(t, d)
		token = (&harness{t: t, db: d}).issue(o.alice, auth.TokenBinding{DeviceID: o.device})
	})
	o.works(h, cloud, token)
	text, err := os.ReadFile(h.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(string(text))
	secrets := map[string]string{
		"the storage key": words[len(words)-1], "an encrypted value": "enc:v1:", "a 2FA secret": confirmSecret, "the API key": oldAPIKey,
		"a device's key": o.serverPriv, "the profile key": base64.StdEncoding.EncodeToString(o.profileKey), "a profile": "the openvpn profile",
		"a key of personal profiles": base64.StdEncoding.EncodeToString(o.configKey),
	}
	look := func(where, text string) {
		t.Helper()
		for name, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s is in %s", name, where)
			}
		}
	}

	// Every page of the panel, also the ones added later.
	pages := 0
	err = chi.Walk(h.srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet || !strings.HasPrefix(route, "/api/v1/") || strings.Contains(route, "client-updates") || strings.Contains(route, "config-key") {
			return nil
		}
		for _, id := range []string{o.alice, o.device, o.ovpn, o.wg, o.wgServe} {
			path := strings.NewReplacer("{id}", id, "{sid}", o.wgServe).Replace(route)
			_, resp := h.call("GET", path, o.boss, nil)
			look(path, resp)
			pages++
		}
		return nil
	})
	if err != nil || pages < 100 {
		t.Fatalf("%d pages, %v", pages, err)
	}
	for _, report := range []string{"access", "connections"} {
		look(report+" report", h.expect(200, "POST", "/api/v1/admin/reports/"+report, o.boss, map[string]string{"format": "csv", "from": "2026-01-01", "to": "2026-01-31"}))
	}
	var audit []string
	if err := h.db.Select(&audit, "SELECT CONCAT_WS(' ', path, target_label, error_message, detail) FROM audit_logs"); err != nil || len(audit) == 0 {
		t.Fatalf("%d audit rows, %v", len(audit), err)
	}
	look("the audit log", strings.Join(audit, "\n"))
	look("the server's log", said())
	if !strings.Contains(said(), "storage key: made "+h.keyFile) {
		t.Error("the log doesn't say that there is a new key to keep")
	}
}
