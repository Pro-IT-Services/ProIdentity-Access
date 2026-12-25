//go:build dbtest

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"proidentity/internal/auth"
)

const (
	testRPID   = "vpn.example.test"
	testOrigin = "https://vpn.example.test"
)

// softKey stands in for the authenticator that holds a passkey.
type softKey struct {
	priv *ecdsa.PrivateKey
	id   []byte
	uses uint32
}

// passkey stores a passkey for the user and returns the key that signs for it.
func (h *harness) passkey(userID, name string) (string, *softKey) {
	h.t.Helper()
	wa, err := auth.NewWebAuthn(testRPID, "Test", testOrigin)
	if err != nil {
		h.t.Fatal(err)
	}
	h.srv.wa = wa
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	k := &softKey{priv: priv, id: []byte("credential-" + uuid.New().String())}
	// COSE key: EC2, ES256, P-256, x, y.
	public := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, priv.X.FillBytes(make([]byte, 32))...)
	public = append(append(public, 0x22, 0x58, 0x20), priv.Y.FillBytes(make([]byte, 32))...)
	id := uuid.New().String()
	h.db.MustExec("INSERT INTO passkeys (id, user_id, name, credential_id, public_key) VALUES (?, ?, ?, ?, ?)", id, userID, name, k.id, public)
	return id, k
}

// answer signs a sign-in challenge the way a browser sends it.
func (k *softKey) answer(t *testing.T, challenge string) string {
	t.Helper()
	b64url := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": testOrigin})
	k.uses++
	rp := sha256.Sum256([]byte(testRPID))
	data := binary.BigEndian.AppendUint32(append(rp[:], 0x05), k.uses) // user present and verified
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"id": b64url(k.id), "rawId": b64url(k.id), "type": "public-key",
		"response": map[string]string{"authenticatorData": b64url(data), "clientDataJSON": b64url(client), "signature": b64url(sig)},
	})
	return string(b)
}

// beginPasskey asks for a challenge. loginID is what the sign-in is finished with.
func (h *harness) beginPasskey(name string) (challenge, loginID string) {
	h.t.Helper()
	resp := h.expect(200, "POST", "/api/v1/auth/passkey/login/begin", "", map[string]string{"username": name})
	var out struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
		LoginID string `json:"login_id"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil || out.PublicKey.Challenge == "" {
		h.t.Fatalf("begin: %s", resp)
	}
	return out.PublicKey.Challenge, out.LoginID
}

func (h *harness) finishPasskey(name, loginID, body string) (int, string) {
	h.t.Helper()
	return h.send("POST", "/api/v1/auth/passkey/login/finish?username="+url.QueryEscape(name)+"&login_id="+url.QueryEscape(loginID), "", nil, body)
}

// A passkey needs neither the password nor 2FA, so resetting those is no help
// against whoever holds one.
func TestAnAdminResetRemovesThePersonsPasskeys(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "boss-password")
	user := h.user("holder", false, "pw")
	h.db.MustExec("UPDATE users SET totp_enabled=1, totp_secret=? WHERE id=?", h.sealTOTP(user, confirmSecret), user)
	left := func(id string) int { return h.count("SELECT COUNT(*) FROM passkeys WHERE user_id=?", id) }

	for _, body := range []map[string]any{
		{"password": "new-password"},
		{"disable_totp": true, "admin_password": "boss-password"},
	} {
		_, key := h.passkey(user, "Laptop")
		challenge, loginID := h.beginPasskey("holder")
		h.expect(200, "PUT", adminUsers+"/"+user, boss, map[string]any{"first_name": "Other"})
		if left(user) != 1 {
			t.Fatal("an ordinary edit removed the passkey")
		}
		h.expect(200, "PUT", adminUsers+"/"+user, boss, body)
		if left(user) != 0 {
			t.Errorf("%v left the passkey working", body)
		}
		if code, resp := h.finishPasskey("holder", loginID, key.answer(t, challenge)); code == 200 {
			t.Errorf("signed in with a removed passkey: %s", resp)
		}
	}

	// Admins changing their own password here keep theirs.
	h.passkey(boss, "Boss laptop")
	h.expect(200, "PUT", adminUsers+"/"+boss, boss, map[string]any{"password": "boss-password-2", "admin_password": "boss-password"})
	if left(boss) != 1 {
		t.Error("an admin's own password change removed their passkeys")
	}
}

// Asking for a passkey sign-in is open to everyone. It must not tell which names
// exist, and must not disturb the person's own.
func TestPasskeySignInTellsAndBreaksNothing(t *testing.T) {
	h := newHarness(t)
	user := h.user("holder", false, "pw")
	h.user("without", false, "pw")
	_, key := h.passkey(user, "Laptop")
	_, otherKey := h.passkey(h.user("neighbour", false, "pw"), "Phone")

	begin := func(name string) string {
		code, resp := h.call("POST", "/api/v1/auth/passkey/login/begin", "", map[string]string{"username": name})
		if code == 200 {
			t.Errorf("%s was offered a passkey sign-in", name)
		}
		return strconv.Itoa(code) + " " + resp
	}
	if unknown, without := begin("nobody"), begin("without"); unknown != without {
		t.Errorf("an unknown name answers %q, an account without passkeys %q", unknown, without)
	}

	challenge, loginID := h.beginPasskey("holder")
	h.beginPasskey("holder") // a stranger
	if code, resp := h.finishPasskey("holder", loginID, key.answer(t, challenge)); code != 200 {
		t.Fatalf("sign-in after a stranger asked for the same name = %d %s", code, resp)
	}
	if code, _ := h.finishPasskey("holder", loginID, key.answer(t, challenge)); code == 200 {
		t.Error("one sign-in was finished twice")
	}

	// Another account's key, and an account disabled meanwhile.
	challenge, loginID = h.beginPasskey("holder")
	if code, _ := h.finishPasskey("holder", loginID, otherKey.answer(t, challenge)); code != 401 {
		t.Errorf("another account's passkey = %d, want 401", code)
	}
	challenge, loginID = h.beginPasskey("holder")
	h.db.MustExec("UPDATE users SET is_active=0 WHERE id=?", user)
	if code, _ := h.finishPasskey("holder", loginID, key.answer(t, challenge)); code == 200 {
		t.Error("a disabled account signed in")
	}
}

func TestAdminsSeeAndRemovePasskeys(t *testing.T) {
	h := newHarness(t)
	boss := h.user("boss", true, "pw")
	delegate := h.user("helper", false, "pw")
	h.member(delegate, h.role("helpdesk", auth.PermUsersManage))
	user := h.user("holder", false, "pw")
	id, key := h.passkey(user, "Lost laptop")
	bossKey, _ := h.passkey(boss, "Boss laptop")
	list := adminUsers + "/" + user + "/passkeys"

	if resp := h.expect(200, "GET", list, delegate, nil); !strings.Contains(resp, "Lost laptop") || strings.Contains(resp, "last_used") {
		t.Fatalf("list = %s", resp)
	}
	challenge, loginID := h.beginPasskey("holder")
	code, resp := h.finishPasskey("holder", loginID, key.answer(t, challenge))
	if code != 200 {
		t.Fatalf("passkey sign-in = %d %s", code, resp)
	}
	var in struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(resp), &in)
	var rows []struct {
		ID       string    `json:"id"`
		LastUsed time.Time `json:"last_used"`
	}
	if err := json.Unmarshal([]byte(h.expect(200, "GET", list, delegate, nil)), &rows); err != nil || len(rows) != 1 || rows[0].LastUsed.IsZero() {
		t.Fatalf("after a sign-in: %+v %v", rows, err)
	}

	// Not a full admin's, not one's own here, and only of the account named.
	h.expect(403, "GET", adminUsers+"/"+boss+"/passkeys", delegate, nil)
	h.expect(403, "DELETE", adminUsers+"/"+boss+"/passkeys/"+bossKey, delegate, nil)
	h.expect(404, "DELETE", list+"/"+bossKey, delegate, nil)
	h.expect(400, "DELETE", adminUsers+"/"+boss+"/passkeys/"+bossKey, boss, nil)
	if n := h.count("SELECT COUNT(*) FROM passkeys"); n != 2 {
		t.Fatalf("%d passkeys left, want 2", n)
	}

	h.expect(200, "DELETE", list+"/"+id, delegate, nil)
	if n := h.count("SELECT COUNT(*) FROM passkeys WHERE id=?", id); n != 0 {
		t.Fatal("not removed")
	}
	if code, _ := h.send("GET", "/api/v1/auth/me", in.Token, nil, ""); code != 401 {
		t.Errorf("the session made with it = %d, want 401", code)
	}
	if n := h.count("SELECT COUNT(*) FROM audit_logs WHERE action='user.passkey.remove' AND success=1 AND target_label='holder' AND detail LIKE '%Lost laptop%'"); n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
}
