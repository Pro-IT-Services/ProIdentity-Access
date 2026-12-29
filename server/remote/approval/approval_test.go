package approval_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

var (
	id    = vectors.ID
	hash  = func(name string) text.Hash { return vectors.Seed(name) }
	main  = vectors.Fingerprint("main key")
	maker = softkey.NewMaker("Maker")
)

func ptr[T any](v T) *T { return &v }

func hpkeKey(name string) text.HPKEKey {
	s := vectors.Seed(name)
	return lock.Public(vectors.Must(lock.ParseKey(s[:])))
}

func acceptDevice(value text.OneTimeValue) text.ApprovalAcceptDevice {
	return text.ApprovalAcceptDevice{KeyAgent: text.KeyAgent{MainKey: main, Keys: vectors.Pair("agent"), HPKE: hpkeKey("agent"), WireGuard: text.WireGuardKey(hash("tunnel"))},
		Name: "Účtovňa 1", Replaces: &text.Replaced{Agent: id("earlier"), Name: "Účtovňa"}, Group: id("group"), GroupName: "Büro", AlwaysAsk: true, Compared: true, OneTimeValue: value}
}

// all has one text for each purpose, with one and the same value in them.
func all(value text.OneTimeValue) []text.Approval {
	return []text.Approval{
		text.ApprovalRegisterKey{Server: id("server"), Person: "ann", Username: "Ann", OneTimeValue: value},
		text.ApprovalRegisterPhone{MainKey: main, Person: "ann", OneTimeValue: value},
		text.ApprovalConfirmKey{Server: id("server"), Person: "ann", Type: text.KeyTypeSecurityKey, Key: vectors.Pair("key").Classic, Credential: ptr([]byte("credential")), OneTimeValue: value},
		acceptDevice(value),
		text.ApprovalAcceptDevices{MainKey: main, Group: id("group"), GroupName: "Büro", Devices: []text.NamedAgent{{Name: "SRV-1", Keys: hash("1")}, {Name: "SRV-2", Keys: hash("2")}}, OneTimeValue: value},
		text.ApprovalChange{MainKey: main, ID: id("change"), Change: "Grant", For: `person "ann"`, Before: "nothing", After: "SSH", OneTimeValue: value},
		text.ApprovalRestoreList{MainKey: main, State: 9, Entries: []text.EntryHash{{Kind: "agent", ID: "1", Text: hash("a")}, {Kind: "agent", ID: "2", Text: hash("b")},
			{Kind: "agent", ID: "3", Text: hash("d")}, {Kind: "person", ID: "ann", Text: hash("c")}}, OneTimeValue: value},
		text.ApprovalSwitchOn{Server: id("server"), Accounts: []text.AccountToConfirm{{ID: "ann", Account: text.Account{Username: "Ann", TwoFactor: text.TwoFactorOff}, Admin: true}}, OneTimeValue: value},
		text.ApprovalAdoptMainKey{Server: id("server"), Keys: vectors.Pair("main key"), WorkingKeys: hash("w"), RecoveryKey: hash("r"), Parts: []text.PartHolder{{Part: 1, Holder: "ann", Halves: ptr(hash("h"))}}, OneTimeValue: value},
		text.ApprovalOpenPart{Server: id("server"), MainKey: &main, Part: 2, Texts: []text.Hash{hash("t")}, Words: []string{"New address"}, HPKE: hpkeKey("app"), OneTimeValue: value},
		text.ApprovalRefuse{Server: id("server"), MainKey: &main, Kind: "change", ID: id("change").String(), OneTimeValue: value},
		text.ApprovalConnection{MainKey: main, Session: id("session"), Agent: hash("agent"), Device: "SRV-DB01", Person: "ann", Username: "ann", App: hash("app"), Computer: "PC-ČITÁREŇ",
			Kind: text.SessionTerminal, Access: 3, Asked: 1798286380, Until: 1798286400, OneTimeValue: value},
	}
}

// noKeys are texts for new keys that aren't any, for both ways of confirming.
func noKeys() map[string]text.ApprovalConfirmKey {
	key := all(approval.NewValue())[2].(text.ApprovalConfirmKey)
	phone := key
	phone.Type, phone.Credential, phone.User, phone.Organisation = text.KeyTypePhone, nil, ptr("user"), ptr("organisation")
	out := map[string]text.ApprovalConfirmKey{}
	add := func(what string, v text.ApprovalConfirmKey, change func(*text.ApprovalConfirmKey)) {
		change(&v)
		out[what] = v
	}
	add("another type", key, func(v *text.ApprovalConfirmKey) { v.Type = "passkey" })
	add("a security key without a credential", key, func(v *text.ApprovalConfirmKey) { v.Credential = nil })
	add("a security key with a user at ProIdentity", key, func(v *text.ApprovalConfirmKey) { v.User = ptr("user") })
	add("a security key with an organisation", key, func(v *text.ApprovalConfirmKey) { v.Organisation = ptr("organisation") })
	add("a phone with a credential", phone, func(v *text.ApprovalConfirmKey) { v.Credential = ptr([]byte("credential")) })
	add("a phone without a user", phone, func(v *text.ApprovalConfirmKey) { v.User = nil })
	add("a phone without an organisation", phone, func(v *text.ApprovalConfirmKey) { v.Organisation = nil })
	add("bytes that are no key", key, func(v *text.ApprovalConfirmKey) { v.Key = text.P256Key{1} })
	add("a phone whose key is on no curve", phone, func(v *text.ApprovalConfirmKey) { v.Key[90] ^= 1 })
	return out
}

// misleading are texts with a value that could be taken for something else, for every purpose
// where our own words stand. Some of these purposes never go to a phone.
func misleading() map[string]text.Approval {
	texts := all(approval.NewValue())
	out := map[string]text.Approval{}
	critical := acceptDevice(approval.NewValue())
	critical.Critical = true
	for _, r := range []string{"no", "none", "192.0.2.0", "192.0.2.1/24", "192.0.2.0/24, 0.0.0.0/0", "192.0.2.0/24 only", "2001:DB8::/32", "::ffff:192.0.2.0/120", "::ffff:0.0.0.0/96"} {
		critical.Connector = []string{r}
		out["only the range "+r] = critical
		critical.Connector = []string{r, "198.51.100.7/32"}
		out["first the range "+r] = critical
		critical.Connector = []string{"198.51.100.7/32", r}
		out["last the range "+r] = critical
	}
	for what, s := range map[string]string{"two names": `SSH in group "Test", RDP in group "Büro"`, "our words behind a name": `group "אב", 5 devices`} {
		for field, set := range map[string]func(*text.ApprovalChange){
			"Change": func(v *text.ApprovalChange) { v.Change = s }, "For": func(v *text.ApprovalChange) { v.For = s },
			"Before": func(v *text.ApprovalChange) { v.Before = s }, "After": func(v *text.ApprovalChange) { v.After = s },
		} {
			v := texts[5].(text.ApprovalChange)
			set(&v)
			out[what+" in "+field] = v
		}
		v := texts[9].(text.ApprovalOpenPart)
		v.Words = []string{"New address", s}
		out[what+" in the words for a part"] = v
	}
	for _, s := range []string{"0ff", "Off", "none", "totp"} {
		account := text.Account{Username: "ann", Email: ptr("ann@example.com"), TwoFactor: s}
		change, on := texts[5].(text.ApprovalChange), texts[7].(text.ApprovalSwitchOn)
		change.FirstRights = []text.Account{account}
		on.Accounts = append(slices.Clone(on.Accounts), text.AccountToConfirm{ID: "ann", Account: account})
		out["2FA "+s+" for a first right"], out["2FA "+s+" when switching on"] = change, on
	}
	return out
}

func refused(t *testing.T, what string, keys []approval.Key, v text.Approval, s approval.Signature, want error) {
	t.Helper()
	k, secret, err := approval.Check(keys, v, s)
	if err == nil || k.Person != "" || secret {
		t.Errorf("%s: ACCEPTED %v", what, k.Person)
	} else if want != nil && !errors.Is(err, want) {
		t.Errorf("%s: refused for another reason: %v", what, err)
	}
}

func TestCheck(t *testing.T) {
	ann, bob := softkey.New(maker), softkey.New(maker)
	keys := []approval.Key{bob.Record("bob"), ann.Record("ann")}
	texts := all(approval.NewValue())
	for i, v := range texts {
		s, _ := ann.Sign(v, nil)
		if k, secret, err := approval.Check(keys, v, s); err != nil || k.Person != "ann" || secret {
			t.Fatalf("%s: %q, %v", text.Label(v), k.Person, err)
		}
		// Never for another purpose, also with the same value, and never with another value.
		for j, other := range texts {
			if i != j {
				refused(t, text.Label(v)+" as "+text.Label(other), keys, other, s, approval.ErrSignature)
			}
		}
		refused(t, text.Label(v)+" with another value", keys, all(approval.NewValue())[i], s, approval.ErrSignature)
	}

	v := acceptDevice(approval.NewValue())
	s, _ := ann.Sign(v, nil)
	for name, change := range map[string]func(*text.ApprovalAcceptDevice){
		"key of the device": func(v *text.ApprovalAcceptDevice) { v.Keys = vectors.Pair("other") },
		"HPKE key":          func(v *text.ApprovalAcceptDevice) { v.HPKE = hpkeKey("other") },
		"WireGuard key":     func(v *text.ApprovalAcceptDevice) { v.WireGuard[0] ^= 1 },
		"main key":          func(v *text.ApprovalAcceptDevice) { v.MainKey = vectors.Fingerprint("other") },
		"name":              func(v *text.ApprovalAcceptDevice) { v.Name = "Účtovňa 2" },
		"replaced device": func(v *text.ApprovalAcceptDevice) {
			v.Replaces = &text.Replaced{Agent: id("other"), Name: "Účtovňa"}
		},
		"nothing replaced": func(v *text.ApprovalAcceptDevice) { v.Replaces = nil },
		"group":            func(v *text.ApprovalAcceptDevice) { v.Group = id("other") },
		"compared":         func(v *text.ApprovalAcceptDevice) { v.Compared = false },
	} {
		x := v
		change(&x)
		refused(t, "another "+name, keys, x, s, approval.ErrSignature)
	}
	refused(t, "a text without contents", keys, text.ApprovalAcceptDevice{}, s, nil)
	// "I refuse" is never a yes, and the other way round.
	change, refuse := texts[5].(text.ApprovalChange), texts[10].(text.ApprovalRefuse)
	no, _ := ann.Sign(refuse, nil)
	refused(t, "a refusal as a yes", keys, change, no, approval.ErrSignature)
	refuse.ID = id("other").String()
	refused(t, "a refusal of another change", keys, refuse, no, approval.ErrSignature)
	for what, v := range noKeys() {
		s, _ := ann.Sign(v, nil)
		refused(t, what, keys, v, s, approval.ErrNewKey)
	}

	refused(t, "a key that isn't in the record", keys[:1], v, s, approval.ErrUnknownKey)
	refused(t, "no keys", nil, v, s, approval.ErrUnknownKey)
	as := s
	as.Key = vectors.Must(keys[0].ID())
	refused(t, "Ann's signature as Bob's", keys, v, as, approval.ErrSignature)
	broken := keys[1]
	broken.Public[90] ^= 1
	as.Key = vectors.Must(broken.ID())
	refused(t, "a record whose key isn't one", []approval.Key{broken}, v, as, nil)
}

func TestEveryBitCounts(t *testing.T) {
	ann := softkey.New(maker)
	keys, v := []approval.Key{ann.Record("ann")}, acceptDevice(approval.NewValue())
	s, _ := ann.Sign(v, nil)
	for name, part := range map[string]*[]byte{"authenticator data": &s.AuthData, "signature": &s.Signature} {
		good := *part
		for i := range len(good) * 8 {
			*part = bytes.Clone(good)
			(*part)[i/8] ^= 1 << (i % 8)
			refused(t, name, keys, v, s, nil)
		}
		for _, b := range [][]byte{nil, good[:len(good)-1], append(bytes.Clone(good), 0)} {
			*part = b
			refused(t, name+", cut off or longer", keys, v, s, nil)
		}
		*part = good
	}
	for i := range s.Key {
		x := s
		x.Key[i] ^= 1
		refused(t, "key ID", keys, v, x, approval.ErrUnknownKey)
	}
	if _, _, err := approval.Check(keys, v, s); err != nil {
		t.Fatal(err)
	}
}

func TestWhatTheKeySends(t *testing.T) {
	ann := softkey.New(maker)
	keys := []approval.Key{ann.Record("ann")}
	registration := append(append(make([]byte, 16), 0, 1, 9), softkey.Encode(map[int]any{1: 2, 3: -7, -1: 1, -2: keys[0].Public[27:59], -3: keys[0].Public[59:]})...)
	secret := func(n int) map[string]any { return map[string]any{"hmac-secret": make([]byte, n)} }
	v := acceptDevice(approval.NewValue())
	for _, c := range []struct {
		what    string
		flags   byte
		tail    []byte
		outputs map[string]any
		want    error
	}{
		{"touch only, like an old U2F sign-in", 0x01, nil, nil, approval.ErrNoPIN},
		{"PIN without touch", 0x04, nil, nil, approval.ErrNoTouch},
		{"a silent question", 0, nil, nil, approval.ErrNoTouch},
		{"passkey that can be copied", 0x0d, nil, nil, approval.ErrCopyable},
		{"passkey that was copied", 0x1d, nil, nil, approval.ErrCopyable},
		{"reserved flag", 0x07, nil, nil, approval.ErrUnexpected},
		{"bytes behind the end", 0x05, []byte{0}, nil, approval.ErrUnexpected},
		{"a registration", 0x45, registration, nil, approval.ErrUnexpected},
		{"recording secret where nobody asks for it", 0x05, nil, secret(48), approval.ErrUnexpected},
		{"another extension", 0x05, nil, map[string]any{"thirdPartyPayment": true}, approval.ErrUnexpected},
	} {
		refused(t, c.what, keys, v, ann.SignBytes(vectors.Must(text.Bytes(v)), c.flags, c.tail, c.outputs), c.want)
	}
	for _, name := range []string{approval.Names[1], "example.com", "proidentity-access:other", ""} {
		ann.Name = name
		s, _ := ann.Sign(v, nil)
		refused(t, "under the name "+name, keys, v, s, approval.ErrName)
	}
	ann.Name = approval.Names[0]

	// The secret: right after registering, and when a part of the main key is opened.
	for _, v := range all(approval.NewValue()) {
		s, _ := ann.Sign(v, make([]byte, 32))
		switch v.(type) {
		case text.ApprovalRegisterKey, text.ApprovalOpenPart:
			if k, secret, err := approval.Check(keys, v, s); err != nil || !secret || k.Person != "ann" {
				t.Errorf("%s with a secret: %v, %v", text.Label(v), secret, err)
			}
			if s, _ := ann.Sign(v, nil); true {
				if _, secret, err := approval.Check(keys, v, s); err != nil || secret {
					t.Errorf("%s without a secret: %v, %v", text.Label(v), secret, err)
				}
			}
			b := vectors.Must(text.Bytes(v))
			for _, n := range []int{32, 64, 80} {
				if _, secret, err := approval.Check(keys, v, ann.SignBytes(b, 5, nil, secret(n))); err != nil || !secret {
					t.Errorf("%s with %d bytes: %v", text.Label(v), n, err)
				}
			}
			for what, outputs := range map[string]map[string]any{"no secret": secret(0), "47 bytes": secret(47), "only yes": {"hmac-secret": true}, "nothing": {"hmac-secret": nil}, "48 numbers": {"hmac-secret": make([]uint16, 48)},
				"another extension": {"credBlob": make([]byte, 48)}, "two extensions": {"hmac-secret": make([]byte, 48), "credBlob": []byte{1}}} {
				refused(t, text.Label(v)+", "+what, keys, v, ann.SignBytes(b, 5, nil, outputs), approval.ErrUnexpected)
			}
		default:
			refused(t, text.Label(v)+" with a secret", keys, v, s, approval.ErrUnexpected)
		}
	}
}

// The worst case: a web page really runs under our name, knows the key, chooses the
// challenge, and the person touches the key. The browser still writes the client data.
func TestWebPage(t *testing.T) {
	ann := softkey.New(maker)
	keys, v := []approval.Key{ann.Record("ann")}, acceptDevice(approval.NewValue())
	b := vectors.Must(text.Bytes(v))
	sum := sha256.Sum256(b)
	for _, kind := range []string{"webauthn.get", "webauthn.create", "payment.get"} {
		for _, challenge := range [][]byte{b, sum[:]} {
			page := vectors.Must(json.Marshal(map[string]any{"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": "https://" + approval.Names[0], "crossOrigin": false}))
			refused(t, kind, keys, v, ann.SignBytes(page, 5, nil, nil), approval.ErrSignature)
			if _, err := text.Read[text.ApprovalAcceptDevice](page); err == nil {
				t.Error("what a browser writes can be read as one of our texts")
			}
		}
	}
	// And the other way: none of our texts signs anybody in on a web page.
	for _, v := range all(approval.NewValue()) {
		if b := vectors.Must(text.Bytes(v)); json.Valid(b) || !bytes.HasPrefix(b, []byte("proidentity-access/")) {
			t.Error(text.Label(v), "looks like client data")
		}
	}
}

// Newer browsers ask https://<name>/.well-known/webauthn whether other pages may use a name.
func TestNames(t *testing.T) {
	if _, err := url.Parse("https://" + approval.Names[0] + "/.well-known/webauthn"); err == nil {
		t.Error("the name in use is an address")
	}
	for _, name := range []string{"proidentity-access:443", "proidentity-access:"} { // why there is a word behind the colon
		if _, err := url.Parse("https://" + name + "/.well-known/webauthn"); err != nil {
			t.Error("the test itself is wrong: ", err)
		}
	}
	if !strings.HasSuffix(approval.Names[1], ".invalid") {
		t.Error("somebody could own the second name")
	}
}

func TestOneTime(t *testing.T) {
	if !approval.CountsSleep() {
		t.Error("the clock isn't the one that counts sleep")
	}
	ann, bob := softkey.New(maker), softkey.New(maker)
	keys := []approval.Key{ann.Record("ann"), bob.Record("bob")}
	var o approval.OneTime
	try := func(what string, v text.Approval, s approval.Signature, want error) {
		t.Helper()
		_, _, err := approval.Check(keys, v, s)
		if err == nil {
			err = o.Use(v)
		}
		if !errors.Is(err, want) || want == nil && err != nil {
			t.Errorf("%s: %v, expected %v", what, err, want)
		}
	}
	open := func() (text.ApprovalAcceptDevice, approval.Signature) {
		t.Helper()
		v, err := o.Open(acceptDevice)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := ann.Sign(v, nil)
		return v, s
	}

	v, s := open()
	if v2, _ := open(); v2.OneTime() == v.OneTime() {
		t.Error("a value that isn't random")
	}
	first := v
	old := func(text.OneTimeValue) text.ApprovalAcceptDevice { return first }
	if got, err := o.Open(old); !errors.Is(err, approval.ErrUsed) || got.Name != "" {
		t.Error("an open value opened again:", err)
	}
	// The value belongs to this text. A wrong attempt doesn't use it up.
	x := v
	x.Name = "Účtovňa 2"
	wrong, _ := ann.Sign(x, nil)
	try("the value in another text", x, wrong, approval.ErrUsed)
	other := all(v.OneTimeValue)[5]
	wrong, _ = ann.Sign(other, nil)
	try("the value for another purpose", other, wrong, approval.ErrUsed)
	try("right", v, s, nil)
	try("again", v, s, approval.ErrUsed)
	// Every signature has a second valid form, and another person signs the same text.
	twin := s
	var rs struct{ R, S *big.Int }
	vectors.Must(asn1.Unmarshal(s.Signature, &rs))
	rs.S.Sub(elliptic.P256().Params().N, rs.S)
	twin.Signature = vectors.Must(asn1.Marshal(rs))
	if _, _, err := approval.Check(keys, v, twin); err != nil || bytes.Equal(twin.Signature, s.Signature) {
		t.Fatal("this isn't the second form, so the test proves nothing:", err)
	}
	try("the second form of the signature", v, twin, approval.ErrUsed)
	second, _ := bob.Sign(v, nil)
	try("another person with the same value", v, second, approval.ErrUsed)
	if _, err := o.Open(old); !errors.Is(err, approval.ErrUsed) {
		t.Error("a used value opened again:", err)
	}
	try("after opening it again", v, s, approval.ErrUsed)

	invented := acceptDevice(approval.NewValue())
	s, _ = ann.Sign(invented, nil)
	try("a value nobody opened", invented, s, approval.ErrUsed)
	if _, err := o.Open(func(x text.OneTimeValue) text.ApprovalChange { return text.ApprovalChange{OneTimeValue: x} }); err == nil {
		t.Error("a value for a text without contents")
	}

	// A restart, or a new OneTime after a restore.
	v, s = open()
	o = approval.OneTime{}
	try("after a restart", v, s, approval.ErrUsed)

	// The computer sleeps.
	v, s = open()
	late, sLate := open()
	approval.Sleep(t, 15*time.Minute-10*time.Second)
	try("after nearly 15 minutes", v, s, nil)
	approval.Sleep(t, 10*time.Second)
	try("after 15 minutes", late, sLate, approval.ErrExpired)
	try("and again", late, sLate, approval.ErrUsed)
	// Months later the signature is still right. An app that looks at an old "accept-device"
	// compares keys and name with the device, and needs no one-time value.
	approval.Sleep(t, 90*24*time.Hour)
	if _, _, err := approval.Check(keys, v, s); err != nil {
		t.Error("months later:", err)
	}
	x = v
	x.Keys = vectors.Pair("other device")
	refused(t, "months later, for a device with other keys", keys, x, s, approval.ErrSignature)
}

// Values that ran out don't stay in memory for ever.
func TestForgotten(t *testing.T) {
	var o approval.OneTime
	vectors.Must(o.Open(acceptDevice))
	approval.Sleep(t, 15*time.Minute)
	vectors.Must(o.Open(acceptDevice))
	if n := reflect.ValueOf(&o).Elem().FieldByName("open").Len(); n != 1 {
		t.Errorf("%d values are kept", n)
	}
}

func TestUsedAtTheSameMoment(t *testing.T) {
	var o approval.OneTime
	v := vectors.Must(o.Open(acceptDevice))
	var wg sync.WaitGroup
	good := make(chan bool, 8)
	for range cap(good) {
		wg.Go(func() { good <- o.Use(v) == nil })
	}
	wg.Wait()
	close(good)
	n := 0
	for ok := range good {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Errorf("used %d times", n)
	}
}

func TestSecret(t *testing.T) {
	ann := softkey.New(maker)
	k := ann.Record("ann")
	one, two := vectors.Must(approval.Salt(text.Random(hash("item 1")))), vectors.Must(approval.Salt(text.Random(hash("item 2"))))
	v := all(approval.NewValue())[9]
	secret := func(salt text.Hash) [32]byte { _, s := ann.Sign(v, salt[:]); return [32]byte(s) }
	if one == two || secret(one) != secret(one) || secret(one) == secret(two) {
		t.Error("not one secret for each item")
	}
	if _, err := approval.Salt(text.Random{}); err == nil {
		t.Error("a salt without a random value")
	}
	a, err := approval.LockKey(secret(one), vectors.Must(k.ID()))
	if err != nil || len(a) != 32 {
		t.Fatal(err)
	}
	if b := vectors.Must(approval.LockKey(secret(one), hash("other key"))); bytes.Equal(a, b) {
		t.Error("two keys open the same lock")
	}
	if _, err := approval.LockKey([32]byte{}, vectors.Must(k.ID())); err == nil {
		t.Error("locked without a secret")
	}
	if _, err := approval.LockKey(secret(one), text.Hash{}); err == nil {
		t.Error("locked for no key")
	}

	// With another salt or lock key, nothing that is locked could ever be opened again. And a
	// salt of the form SHA-256("WebAuthn PRF", 0x00, …) could be asked for by a web page.
	var file struct{ SHA256 string }
	vectors.Load(t, "secret-salt", &file)
	if salt := vectors.Must(approval.Salt(text.Random(hash("salt")))); hex.EncodeToString(salt[:]) != file.SHA256 {
		t.Errorf("the salt isn't the SHA-256 of the text secret/salt: %x", salt)
	}
	fixed, key := hash("secret"), hash("key 1") // the key of secret-lock.json, whose text is the info
	vectors.Check(t, "secret-lock-key", lockKeyVector{hex.EncodeToString(fixed[:]), hex.EncodeToString(key[:]), hex.EncodeToString(vectors.Must(approval.LockKey(fixed, key)))})
}

// lockKeyVector shows how the recording secret of a security key becomes the key that locks.
type lockKeyVector struct {
	Secret  string `json:"secret"`
	KeyID   string `json:"key_id"`
	LockKey string `json:"lock_key"`
}

// One approval by a security key, for programs that aren't written in Go.
type keyVector struct {
	Name       string `json:"name"`
	Credential string `json:"credential"`
	Public     string `json:"public"`
	KeyID      string `json:"key_id"`
	ShortCode  string `json:"short_code"`
	Text       string `json:"text"` // approval-accept-device.json
	AuthData   string `json:"auth_data"`
	Signature  string `json:"signature"`
}

func TestVector(t *testing.T) {
	b64 := base64.RawURLEncoding
	var accept struct{ Text string }
	vectors.Load(t, "approval-accept-device", &accept)
	b := vectors.Must(b64.DecodeString(accept.Text))
	private := vectors.Key("security key").Classic
	k := approval.Key{Person: "ann", Credential: []byte("credential of the test key"), Public: vectors.Must(sign.P256Of(private.Public()))}
	name := sha256.Sum256([]byte(approval.Names[0]))
	data := binary.BigEndian.AppendUint32(append(name[:], 5), 7)
	digest := sha256.Sum256(approval.Message(data, b))
	id := vectors.Must(k.ID())
	vectors.Check(t, "security-key", keyVector{approval.Names[0], b64.EncodeToString(k.Credential), b64.EncodeToString(k.Public[:]), hex.EncodeToString(id[:]), text.ShortCode(id),
		accept.Text, b64.EncodeToString(data), b64.EncodeToString(vectors.Must(private.(*ecdsa.PrivateKey).Sign(nil, digest[:], crypto.SHA256)))})

	var file keyVector
	vectors.Load(t, "security-key", &file)
	s := approval.Signature{Key: text.Hash(vectors.Must(hex.DecodeString(file.KeyID))), AuthData: vectors.Must(b64.DecodeString(file.AuthData)), Signature: vectors.Must(b64.DecodeString(file.Signature))}
	if _, _, err := approval.Check([]approval.Key{k}, vectors.Must(text.Read[text.ApprovalAcceptDevice](b)), s); err != nil {
		t.Error(err)
	}
}

func FuzzCheck(f *testing.F) {
	ann := softkey.New(maker)
	keys, v := []approval.Key{ann.Record("ann")}, acceptDevice(approval.NewValue())
	s, _ := ann.Sign(v, nil)
	f.Add(s.AuthData, s.Signature)
	f.Fuzz(func(t *testing.T, data, signature []byte) {
		if _, _, err := approval.Check(keys, v, approval.Signature{Key: s.Key, AuthData: data, Signature: signature}); err == nil && !bytes.Equal(data, s.AuthData) {
			t.Fatal("accepted what nobody signed")
		}
	})
}
