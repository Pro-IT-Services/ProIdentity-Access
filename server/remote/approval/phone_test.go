package approval_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf16"

	"proidentity/remote/approval"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

var b64 = base64.RawURLEncoding

const (
	annAtProIdentity = "c1d5a1f4-93e2-4d6e-8f55-2f8f3d5c7b33"
	organisation     = "4f0f4a4e-6f0a-4a57-9d7a-0d7d1f3a1c11"
	client           = "8a4b6d1c-2c5e-4d0c-9a53-6b0f6f2f9e22"
	requestID        = "0baa2960-fb97-4ae7-8bc1-b8a736a96996"
)

// phone answers as ProIdentity's documentation describes it. It is written apart from the
// code that checks it.
type phone struct{ name string }

func (p phone) record() approval.PhoneKey {
	return approval.PhoneKey{Person: "ann", User: annAtProIdentity, Organisation: organisation, Public: vectors.Pair(p.name).Classic}
}

func (p phone) keyID() string {
	k := p.record()
	sum := sha256.Sum256(k.Public[:])
	return b64.EncodeToString(sum[:])
}

func (p phone) sign(payload string) approval.PhoneAnswer {
	digest := sha256.Sum256([]byte("proidentity-approval-v1\x00" + payload))
	return approval.PhoneAnswer{Payload: []byte(payload), Signatures: []approval.PhoneSignature{
		{KeyID: p.keyID(), Alg: "ES256", Signature: vectors.Must(vectors.Key(p.name).Classic.Sign(nil, digest[:], crypto.SHA256))}}}
}

// payload writes the text to sign. quote writes a string as JSON.
func (p phone) payload(decision string, r approval.PhoneRequest, quote func(string) string) string {
	var fields []string
	for _, f := range r.Fields {
		fields = append(fields, `{"label":`+quote(f.Label)+`,"value":`+quote(f.Value)+`}`)
	}
	return fmt.Sprintf(`{"v":1,"decision":"%s","request_id":"%s","organisation_id":"%s","client_id":"%s","user_id":"%s","key_id":"%s","challenge":"%s","title":%s,"fields":[%s],"created_at":1797960000,"expires_at":1797960120,"user_verification":"biometric"}`,
		decision, requestID, organisation, client, annAtProIdentity, p.keyID(), b64.EncodeToString(r.Challenge[:]), quote(r.Title), strings.Join(fields, ","))
}

func plain(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func forPhone(t *testing.T, v text.Approval, x approval.Extra) approval.PhoneRequest {
	t.Helper()
	r, err := approval.ForPhone(v, x)
	if err != nil {
		t.Fatalf("%s: %v", text.Label(v), err)
	}
	return r
}

var ann = approval.Extra{Username: "ann", Name: ptr("Ann Nováková"), Server: "Büro Bratislava", Critical: ptr(uint64(2))}

// Title, names of the fields, their order and their values, as in the table of section 9 of
// the security rules.
func TestForPhone(t *testing.T) {
	value := approval.NewValue()
	texts := all(value)
	list := func(v text.Approval) string { return text.ListCode(vectors.Must(text.Sum(v))) }
	device := acceptDevice(value)
	alone := device
	alone.Replaces, alone.Connector, alone.Compared = nil, []string{"192.0.2.0/24", "198.51.100.7/32"}, false
	code := text.ShortCode(vectors.Must(text.Sum(device.KeyAgent)))
	phoneKey := texts[2].(text.ApprovalConfirmKey)
	phoneKey.Type, phoneKey.Credential, phoneKey.User, phoneKey.Organisation = text.KeyTypePhone, nil, ptr(annAtProIdentity), ptr(organisation)
	keyCode := text.ShortCode(vectors.Must(text.Sum(text.KeySecurityKey{Name: "proidentity-access:approval", Credential: []byte("credential"), Key: phoneKey.Key})))
	phoneID := text.Hash(sha256.Sum256(phoneKey.Key[:]))
	first := texts[5].(text.ApprovalChange)
	first.FirstRights = []text.Account{{Username: "ann", Name: ptr("Ann"), Email: ptr("ann@example.com"), TwoFactor: text.TwoFactorApp}}
	firstUnnamed := first
	firstUnnamed.FirstRights = []text.Account{{Username: "ann", Email: ptr("ann@example.com"), TwoFactor: text.TwoFactorOff}}
	unnamed := ann
	unnamed.Name = nil
	of := func(kind string, abilities ...string) text.ApprovalConnection {
		v := texts[11].(text.ApprovalConnection)
		if v.Kind, v.Abilities = kind, abilities; kind == text.SessionWatch {
			v.Watched = ptr(id("watched"))
		}
		return v
	}
	behind := of(text.SessionWeb)
	behind.Target = &text.Target{Entry: hash("entry"), Name: "SWITCH-3"}
	why, longest := of(text.SessionTerminal), of(text.SessionDesktop, text.AbilityCopyTo)
	why.Why, longest.Why, longest.Target = ptr("Databáza je plná"), ptr("Databáza je plná"), behind.Target
	asked, colleague := unnamed, unnamed
	asked.Why, colleague.Why, colleague.Colleague = true, true, true
	connection := func(by string, rest ...string) []string {
		return append(append([]string{"Requested by", by, "From computer", "PC-ČITÁREŇ", "Code", text.ShortCode(hash("app"))}, rest...), "Until", "2026-12-26 12:00 UTC")
	}
	for _, c := range []struct {
		v     text.Approval
		x     approval.Extra
		title string
		want  []string
	}{
		{texts[1], ann, "Register phone", []string{"Person", "Ann Nováková", "Username", "ann", "Server", "Büro Bratislava"}},
		{texts[1], unnamed, "Register phone", []string{"Username", "ann", "Server", "Büro Bratislava"}},
		{texts[2], unnamed, "Confirm approval key", []string{"Username", "ann", "Type", "Security key", "Code", keyCode}},
		{texts[2], ann, "Confirm approval key", []string{"Person", "Ann Nováková", "Username", "ann", "Type", "Security key", "Code", keyCode}},
		{phoneKey, ann, "Confirm approval key", []string{"Person", "Ann Nováková", "Username", "ann", "Type", "Phone", "Code", text.ShortCode(phoneID)}},
		{device, ann, "Accept device", []string{"Device", "Účtovňa 1", "Replaces", "yes", "Replaced device", "Účtovňa", "Group", "Büro", "Critical", "no", "Compared", "yes", "Connector", "no", "Always ask", "yes", "Code", code}},
		{alone, ann, "Accept device", []string{"Device", "Účtovňa 1", "Replaces", "no", "Group", "Büro", "Critical", "no", "Compared", "no", "Connector", "192.0.2.0/24, 198.51.100.7/32", "Always ask", "yes", "Code", code}},
		{texts[4], ann, "Accept several devices", []string{"Group", "Büro", "Devices", "2", "Code", list(texts[4])}},
		{texts[5], ann, "Remote management change", []string{"Change", "Grant", "For", `person "ann"`, "Before", "nothing", "After", "SSH"}},
		{first, ann, "Remote management change", []string{"Change", "Grant", "For", `person "ann"`, "Before", "nothing", "After", "SSH", "Person", "Ann", "Email", "ann@example.com", "2FA", "authenticator app"}},
		{firstUnnamed, ann, "Remote management change", []string{"Change", "Grant", "For", `person "ann"`, "Before", "nothing", "After", "SSH", "Email", "ann@example.com", "2FA", "off"}},
		{texts[6], ann, "List after restore", []string{"Code", list(texts[6]), "Devices", "3", "People", "1", "Critical devices", "2"}},
		{texts[11], ann, "Remote connection", connection("Ann Nováková (ann)", "Device", "SRV-DB01", "Session", "Terminal", "Files", "no")},
		{of(text.SessionTerminal, text.AbilityCopyTo, text.AbilityCopyFrom), unnamed, "Remote connection", connection("ann", "Device", "SRV-DB01", "Session", "Terminal", "Files", "both ways")},
		{of(text.SessionScreen, text.AbilityCopyTo), unnamed, "Remote connection", connection("ann", "Device", "SRV-DB01", "Session", "See and control the screen", "Files", "to the device")},
		{of(text.SessionScreen, text.AbilityCopyFrom), unnamed, "Remote connection", connection("ann", "Device", "SRV-DB01", "Session", "See and control the screen", "Files", "from the device")},
		{of(text.SessionScreenView), unnamed, "Remote connection", connection("ann", "Device", "SRV-DB01", "Session", "Only see the screen")},
		{of(text.SessionWatch), unnamed, "Remote connection", connection("ann", "Device", "SRV-DB01", "Session", "Live view")},
		{behind, unnamed, "Remote connection", connection("ann", "Device", "SWITCH-3", "Through", "SRV-DB01", "Session", "Web page")},
		{why, asked, "Remote connection", append(connection("ann", "Device", "SRV-DB01", "Session", "Terminal", "Files", "no"), "Reason", "Databáza je plná")},
		{longest, colleague, "Let somebody else connect", append(connection("ann", "Device", "SWITCH-3", "Through", "SRV-DB01", "Session", "Remote desktop", "Files", "to the device"), "Reason", "Databáza je plná")},
	} {
		r := forPhone(t, c.v, c.x)
		if len(r.Fields) > 10 || slices.ContainsFunc(r.Fields, func(f approval.Field) bool { return len(f.Label) > 30 }) {
			t.Errorf("%s: more than ProIdentity shows", r.Title)
		}
		var got []string
		for _, f := range r.Fields {
			got = append(got, f.Label, f.Value)
		}
		if r.Title != c.title || !reflect.DeepEqual(got, c.want) || r.Challenge != sha512.Sum384(vectors.Must(text.Bytes(c.v))) {
			t.Errorf("%s\n%q\nexpected %s\n%q", r.Title, got, c.title, c.want)
		}
	}

	critical, long, hidden, mark, several, noEmail, role, other := device, device, texts[5].(text.ApprovalChange), texts[5].(text.ApprovalChange), first, first, first, first
	critical.Critical = true
	long.GroupName = strings.Repeat("ü", 41)
	hidden.After = "SSH\u202e"
	mark.After = "SSH in group \"\u20e0\""
	several.FirstRights = append(several.FirstRights, several.FirstRights[0])
	noEmail.FirstRights = []text.Account{{Username: "ann", TwoFactor: text.TwoFactorOff}}
	eve := text.Account{Username: "eve", Name: ptr("Eve Stranger"), Email: ptr("support@example.com"), TwoFactor: text.TwoFactorOff}
	role.For, role.FirstRights = `role "IT"`, []text.Account{eve}
	other.FirstRights = role.FirstRights
	nobody, uncounted := ann, ann
	nobody.Username, uncounted.Critical = "", nil
	for name, c := range map[string]struct {
		v    text.Approval
		x    approval.Extra
		want error
	}{
		"registering a security key": {texts[0], ann, approval.ErrNotOnPhone}, "switching on": {texts[7], ann, approval.ErrNotOnPhone},
		"bringing the main key": {texts[8], ann, approval.ErrNotOnPhone}, "opening a part of it": {texts[9], ann, approval.ErrNotOnPhone}, "refusing": {texts[10], ann, approval.ErrNotOnPhone},
		"a kind of session that nobody knows": {of("camera"), ann, approval.ErrNotOnPhone}, "an ability that nobody knows": {of(text.SessionTerminal, "run"), ann, approval.ErrNotOnPhone},
		"copying files while only watching": {of(text.SessionScreenView, text.AbilityCopyFrom), ann, approval.ErrNotOnPhone},
		"a critical device":                 {critical, ann, approval.ErrNotOnPhone}, "a value of 82 bytes": {long, ann, approval.ErrNotOnPhone},
		"a value with a hidden character": {hidden, ann, approval.ErrNotOnPhone}, "no server": {texts[1], approval.Extra{Username: "ann"}, approval.ErrNotOnPhone},
		"a first right for two people": {several, ann, approval.ErrNotOnPhone}, "a first right without an email": {noEmail, ann, approval.ErrNotOnPhone},
		"a first right through a role": {role, ann, approval.ErrNotOnPhone}, "a first right for somebody else than the phone shows": {other, ann, approval.ErrNotOnPhone},
		"a mark on our quotation mark": {mark, ann, approval.ErrNotOnPhone}, "a reason, for a critical device": {why, ann, approval.ErrNotOnPhone},
		"a new phone of nobody": {texts[1], nobody, approval.ErrNotOnPhone}, "a new key of nobody": {texts[2], nobody, approval.ErrNotOnPhone},
		"nobody has counted the critical devices": {texts[6], uncounted, approval.ErrNotOnPhone}, "a text without contents": {text.ApprovalChange{}, ann, nil},
	} {
		if r, err := approval.ForPhone(c.v, c.x); err == nil || c.want != nil && !errors.Is(err, c.want) || r.Title != "" {
			t.Errorf("%s: %q, %v", name, r.Title, err)
		}
	}
	for what, v := range noKeys() {
		if r, err := approval.ForPhone(v, ann); !errors.Is(err, approval.ErrNewKey) || r.Title != "" {
			t.Errorf("%s: %q, %v", what, r.Title, err)
		}
	}
}

// Whatever devices are called, "Replaces" says only yes or no, and it says the truth. A name
// or anything else that somebody has typed never stands where our own words can stand.
func TestNoNameLooksLikeOurWords(t *testing.T) {
	replaces := acceptDevice(approval.NewValue())
	nothing := replaces
	nothing.Replaces, nothing.Connector = nil, []string{"192.0.2.0/24", "2001:db8::/32"}
	names := []string{"no", "No", "NO", "n0", "N0", "no.", "n.o", "n-o", "n o", "no\u02cc", "no\u0332", "n\u1ecd", "n\u043e", "n\u03bf", "\u0578o", "\uff4e\uff4f", "\u2116", "\u2116.", "yes", "none", "nothing"}
	for r := range rune(unicode.MaxRune) {
		if name := "n" + string(r); r%97 == 0 && text.CheckName(name) == nil {
			names = append(names, name)
		}
	}
	for _, v := range []text.ApprovalAcceptDevice{replaces, nothing} {
		want := forPhone(t, v, ann).Fields
		for _, name := range names {
			v.Name, want[0].Value = name, name
			if v.Replaces != nil {
				v.Replaces = &text.Replaced{Agent: id("earlier"), Name: name}
				want[1], want[2] = approval.Field{Label: "Replaces", Value: "yes"}, approval.Field{Label: "Replaced device", Value: name}
			} else {
				want[1] = approval.Field{Label: "Replaces", Value: "no"}
			}
			if got := forPhone(t, v, ann).Fields; !slices.Equal(got, want) {
				t.Errorf("%q\nexpected %q", got, want)
			}
		}
	}
	for _, r := range names {
		nothing.Connector = []string{r}
		if got, err := approval.ForPhone(nothing, ann); !errors.Is(err, approval.ErrMisleading) {
			t.Errorf("the range %q: %q, %v", r, got.Fields, err)
		}
	}

	// A person's name never stands beside the username, and whatever is typed into a change
	// stands behind the first quotation mark, to the end.
	change := all(approval.NewValue())[5].(text.ApprovalChange)
	for _, name := range append(names, "Test”, RDP in group “Büro", "IT″, person ″Ann (ann)", "Ann Nováková (ann)", "\u05be(ann) Ann Nováková", "ann⎞ ⎛eve", `", 5 devices`, "אב", `CORP\ann`) {
		for _, x := range []approval.Extra{{Username: "eve", Name: &name, Server: "SRV"}, {Username: name, Name: ptr("Eve"), Server: "SRV"}} {
			want := []approval.Field{{Label: "Person", Value: *x.Name}, {Label: "Username", Value: x.Username}}
			for _, v := range all(approval.NewValue())[1:3] {
				if got := forPhone(t, v, x).Fields; !slices.Equal(got[:2], want) {
					t.Errorf("%q\nexpected %q", got, want)
				}
			}
		}
		change.For, change.After = "person "+strconv.Quote(name), "SSH in group "+strconv.Quote(name)
		change.FirstRights = []text.Account{{Username: name, Name: &name, Email: &name, TwoFactor: text.TwoFactorOff}}
		want := []approval.Field{{Label: "Change", Value: "Grant"}, {Label: "For", Value: change.For}, {Label: "Before", Value: "nothing"}, {Label: "After", Value: change.After},
			{Label: "Person", Value: name}, {Label: "Email", Value: name}, {Label: "2FA", Value: "off"}}
		if got := forPhone(t, change, ann).Fields; !slices.Equal(got, want) {
			t.Errorf("%q\nexpected %q", got, want)
		}
	}
}

// What could be taken for something else counts for no kind of key.
func TestMisleading(t *testing.T) {
	key := softkey.New(maker)
	keys := []approval.Key{key.Record("ann")}
	for what, v := range misleading() {
		s, _ := key.Sign(v, nil)
		refused(t, what, keys, v, s, approval.ErrMisleading)
		if d, ok := v.(text.ApprovalAcceptDevice); ok {
			d.Critical, v = false, d
		}
		if r, err := approval.ForPhone(v, ann); !errors.Is(err, approval.ErrMisleading) || r.Title != "" {
			t.Errorf("%s, by phone: %q, %v", what, r.Fields, err)
		}
	}
	for _, s := range []string{text.TwoFactorOff, text.TwoFactorApp, text.TwoFactorProIdentity} {
		texts := all(approval.NewValue())
		on, change := texts[7].(text.ApprovalSwitchOn), texts[5].(text.ApprovalChange)
		on.Accounts[0].TwoFactor = s
		change.FirstRights = []text.Account{{Username: "ann", Email: ptr("ann@example.com"), TwoFactor: s}}
		for _, v := range []text.Approval{on, change} {
			signed, _ := key.Sign(v, nil)
			if _, _, err := approval.Check(keys, v, signed); err != nil {
				t.Errorf("%s: %v", s, err)
			}
		}
		if r := forPhone(t, change, ann); r.Fields[len(r.Fields)-1] != (approval.Field{Label: "2FA", Value: s}) {
			t.Errorf("%s: %q", s, r.Fields)
		}
	}
}

func refusedPhone(t *testing.T, what string, keys []approval.PhoneKey, v text.Approval, a approval.PhoneAnswer, want error) {
	t.Helper()
	r, err := approval.CheckPhone(keys, v, ann, a)
	if err == nil {
		t.Errorf("%s: ACCEPTED", what)
	} else if !errors.Is(err, want) {
		t.Errorf("%s: refused for another reason: %v", what, err)
	}
	if want != approval.ErrDenied && r != (approval.PhoneResult{}) {
		t.Errorf("%s: a refused answer must not come back", what)
	}
}

func TestCheckPhone(t *testing.T) {
	mine, other := phone{"phone"}, phone{"second phone"}
	keys := []approval.PhoneKey{other.record(), mine.record()}
	v := acceptDevice(approval.NewValue())
	r := forPhone(t, v, ann)
	payload := mine.payload("approved", r, plain)
	good := mine.sign(payload)
	want := approval.PhoneResult{Key: mine.record(), Request: requestID, Client: client}
	if got, err := approval.CheckPhone(keys, v, ann, good); err != nil || got != want {
		t.Fatal(got, err)
	}
	// "Deny" counts too, but never as an approval.
	denied := mine.sign(mine.payload("denied", r, plain))
	if got, err := approval.CheckPhone(keys, v, ann, denied); !errors.Is(err, approval.ErrDenied) || got != want {
		t.Error(got, err)
	}

	// The phone has signed these, but they aren't what we asked for.
	fields := payload[strings.Index(payload, `[{`) : strings.Index(payload, `}]`)+2]
	part := strings.Split(fields[2:len(fields)-2], "},{")
	joined := func(p ...string) string { return "[{" + strings.Join(p, "},{") + "}]" }
	swapped := append([]string{part[1], part[0]}, part[2:]...)
	otherChallenge := sha512.Sum384([]byte("x"))
	for _, c := range []struct {
		what     string
		old, new string
		want     error
	}{
		{"another version", `"v":1`, `"v":2`, approval.ErrPhoneText},
		{"version as a text", `"v":1`, `"v":"1"`, approval.ErrPhoneText},
		{"another decision", `"approved"`, `"Approved"`, approval.ErrPhoneText},
		{"no decision", `"decision":"approved",`, ``, approval.ErrPhoneText},
		{"PIN of the phone", `"biometric"`, `"pin"`, approval.ErrPhoneText},
		{"no word about fingerprint or face", `,"user_verification":"biometric"`, ``, approval.ErrPhoneText},
		{"another person", annAtProIdentity, "a3c1d0f2-3e67-4b0a-8c55-1f7e2d9b6a10", approval.ErrOtherPerson},
		{"another organisation", organisation, "a3c1d0f2-3e67-4b0a-8c55-1f7e2d9b6a10", approval.ErrOtherPerson},
		{"key ID of the second phone in the text", mine.keyID(), other.keyID(), approval.ErrUnknownKey},
		{"another challenge", b64.EncodeToString(r.Challenge[:]), b64.EncodeToString(otherChallenge[:]), approval.ErrOtherText},
		{"another title", "Accept device", "Accept Device", approval.ErrOtherText},
		{"another device", "Účtovňa 1", "Účtovňa 2", approval.ErrOtherText},
		{"nothing replaced", `"Replaces","value":"yes"`, `"Replaces","value":"no"`, approval.ErrOtherText},
		{"another code", r.Fields[len(r.Fields)-1].Value, "0000-0000-0000-0000", approval.ErrOtherText},
		{"fields in another order", fields, joined(swapped...), approval.ErrOtherText},
		{"a field missing", fields, joined(part[:len(part)-1]...), approval.ErrOtherText},
		{"a field more", fields, joined(append(part, `"label":"Note","value":"x"`)...), approval.ErrOtherText},
		{"no fields", `"fields":` + fields + `,`, ``, approval.ErrOtherText},
		{"unknown member in a field", `"label":"Device"`, `"label":"Device","note":"x"`, approval.ErrPhoneText},
		{"a reason", `"created_at"`, `"detail":"Reason given by the requester: x","created_at"`, approval.ErrPhoneText},
		{"a reason that is nothing", `"created_at"`, `"detail":null,"created_at"`, approval.ErrPhoneText},
		{"unknown member", `"v":1`, `"v":1,"w":1`, approval.ErrPhoneText},
		{"member in capitals", `"title"`, `"Title"`, approval.ErrPhoneText},
		{"a member twice, the right one last", `"decision":"approved"`, `"decision":"denied","decision":"approved"`, approval.ErrPhoneText},
		{"a member twice, the right one first", `"title":`, `"title":"Accept device","title":`, approval.ErrPhoneText},
		{"no request", `"request_id":"` + requestID + `",`, ``, approval.ErrPhoneText},
		{"no client", `"client_id":"` + client + `",`, ``, approval.ErrPhoneText},
		{"no beginning", `"created_at":1797960000,`, ``, approval.ErrPhoneText},
		{"no end", `"expires_at":1797960120,`, ``, approval.ErrPhoneText},
		{"beginning is nothing", `1797960000`, `null`, approval.ErrPhoneText},
		{"bytes behind the end", `"biometric"}`, `"biometric"}{}`, approval.ErrPhoneText},
		{"not UTF-8", "Büro", "B\xffro", approval.ErrPhoneText},
		{"no JSON", payload, "approved", approval.ErrPhoneText},
	} {
		if strings.Count(payload, c.old) != 1 {
			t.Fatalf("the test itself is wrong: %s", c.what)
		}
		refusedPhone(t, c.what, keys, v, mine.sign(strings.Replace(payload, c.old, c.new, 1)), c.want)
		// Nobody but the phone can change it.
		changed := good
		changed.Payload = []byte(strings.Replace(payload, c.old, c.new, 1))
		refusedPhone(t, c.what+", without a new signature", keys, v, changed, approval.ErrSignature)
	}

	// A record with a gap must not fit an answer with the same gap.
	gap := mine.record()
	gap.User = ""
	refusedPhone(t, "nobody's answer", []approval.PhoneKey{gap}, v, mine.sign(strings.Replace(payload, `"user_id":"`+annAtProIdentity+`",`, "", 1)), approval.ErrPhoneText)
	gap = mine.record()
	gap.Organisation = ""
	refusedPhone(t, "answer without an organisation", []approval.PhoneKey{gap}, v, mine.sign(strings.Replace(payload, `"organisation_id":"`+organisation+`",`, "", 1)), approval.ErrPhoneText)

	refusedPhone(t, "a key that isn't in the record", keys[:1], v, good, approval.ErrUnknownKey)
	refusedPhone(t, "no signature", keys, v, approval.PhoneAnswer{Payload: good.Payload}, approval.ErrUnknownKey)
	digest := sha256.Sum256([]byte(payload))
	for name, change := range map[string]func(*approval.PhoneSignature){
		"another method":     func(s *approval.PhoneSignature) { s.Alg = "ES384" },
		"no method":          func(s *approval.PhoneSignature) { s.Alg = "" },
		"key ID in capitals": func(s *approval.PhoneSignature) { s.KeyID = strings.ToUpper(s.KeyID) },
	} {
		s := good.Signatures[0]
		change(&s)
		refusedPhone(t, name, keys, v, approval.PhoneAnswer{Payload: good.Payload, Signatures: []approval.PhoneSignature{s}}, approval.ErrUnknownKey)
	}
	for name, change := range map[string]func(*approval.PhoneSignature){
		"empty signature": func(s *approval.PhoneSignature) { s.Signature = nil },
		"signed without the beginning": func(s *approval.PhoneSignature) {
			s.Signature = vectors.Must(vectors.Key("phone").Classic.Sign(nil, digest[:], crypto.SHA256))
		},
		"signed by the second phone": func(s *approval.PhoneSignature) { s.Signature = other.sign(payload).Signatures[0].Signature },
	} {
		s := good.Signatures[0]
		change(&s)
		refusedPhone(t, name, keys, v, approval.PhoneAnswer{Payload: good.Payload, Signatures: []approval.PhoneSignature{s}}, approval.ErrSignature)
	}
	// One day there is a second method. Until we know it, it is passed over.
	both := good
	both.Signatures = append([]approval.PhoneSignature{{KeyID: mine.keyID(), Alg: "ML-DSA-65", Signature: []byte("x")}}, good.Signatures...)
	if _, err := approval.CheckPhone(keys, v, ann, both); err != nil {
		t.Error("with a signature of a method we don't know:", err)
	}
}

// A phone signature for one purpose is refused for every other, and for the same purpose
// with another one-time value. What isn't in the table is never accepted from a phone.
func TestPhonePurposes(t *testing.T) {
	mine := phone{"phone"}
	keys := []approval.PhoneKey{mine.record()}
	texts, later, sent := all(approval.NewValue()), all(approval.NewValue()), 0
	for i, v := range texts {
		r, err := approval.ForPhone(v, ann)
		if err != nil {
			// Somebody asks the phone all the same, and it answers.
			b := vectors.Must(text.Bytes(v))
			r = approval.PhoneRequest{Title: "Remote management change", Fields: []approval.Field{{Label: "Change", Value: "x"}}, Challenge: sha512.Sum384(b)}
			refusedPhone(t, text.Label(v), keys, v, mine.sign(mine.payload("approved", r, plain)), approval.ErrNotOnPhone)
			continue
		}
		sent++
		a := mine.sign(mine.payload("approved", r, plain))
		if _, err := approval.CheckPhone(keys, v, ann, a); err != nil {
			t.Errorf("%s: %v", text.Label(v), err)
		}
		for j, x := range texts {
			if _, err := approval.CheckPhone(keys, x, ann, a); (err == nil) != (i == j) {
				t.Errorf("%s as %s: %v", text.Label(v), text.Label(x), err)
			}
		}
		refusedPhone(t, text.Label(v)+" with another value", keys, later[i], a, approval.ErrOtherText)
	}
	if sent != 7 {
		t.Errorf("%d purposes can be confirmed by phone, the table has 7", sent)
	}

	// The value counts once, and it runs out during sleep, as with a security key.
	var o approval.OneTime
	v := vectors.Must(o.Open(acceptDevice))
	approval.Sleep(t, 15*time.Minute)
	if err := o.Use(v); !errors.Is(err, approval.ErrExpired) {
		t.Error(err)
	}
}

// Every way in which a phone's JSON library may write a character.
func TestNamesOnThePhone(t *testing.T) {
	escaped := func(s string) string {
		var b strings.Builder
		for _, u := range utf16.Encode([]rune(s)) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
		return `"` + b.String() + `"`
	}
	slashes := func(s string) string { return strings.ReplaceAll(plain(s), "/", `\/`) }
	golang := func(s string) string { return string(vectors.Must(json.Marshal(s))) }
	mine, security := phone{"phone"}, softkey.New(maker)
	for _, name := range []string{"Účtovňa ľ č ő ß", `the "old" server`, `C:\server\1`, "a/b & <c>", "Büro 😀", "名前の", "עִבְרִית", strings.Repeat("ľ", 40)} {
		v := acceptDevice(approval.NewValue())
		v.Name = name
		if err := text.CheckName(name); err != nil {
			t.Fatal(err)
		}
		r := forPhone(t, v, ann)
		for i, quote := range []func(string) string{plain, escaped, slashes, golang} {
			if _, err := approval.CheckPhone([]approval.PhoneKey{mine.record()}, v, ann, mine.sign(mine.payload("approved", r, quote))); err != nil {
				t.Errorf("%s, way %d: %v", name, i, err)
			}
		}
		s, _ := security.Sign(v, nil)
		if _, _, err := approval.Check([]approval.Key{security.Record("ann")}, v, s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// These are refused when they are saved, and here once more.
	for _, name := range []string{"a\u00a0b", "a\u200bb", "a\nb", "https://x", strings.Repeat("ľ", 41), strings.Repeat("S"+strings.Repeat("\u0333", 12), 3)} {
		v := acceptDevice(approval.NewValue())
		v.Name = name
		if _, err := approval.ForPhone(v, ann); !errors.Is(err, approval.ErrNotOnPhone) || text.CheckName(name) == nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	// The same letter in another form is another text.
	v := acceptDevice(approval.NewValue())
	r := forPhone(t, v, ann)
	refusedPhone(t, "decomposed letters", []approval.PhoneKey{mine.record()}, v,
		mine.sign(strings.Replace(mine.payload("approved", r, plain), "Účtovňa 1", "U\u0301c\u030ctovn\u030ca 1", 1)), approval.ErrOtherText)
}

// Both examples of ProIdentity's documentation.
func TestExamplesOfProIdentity(t *testing.T) {
	var file []struct {
		Decision  string `json:"decision"`
		PublicKey string `json:"public_key"`
		KeyID     string `json:"key_id"`
		ShortCode string `json:"short_code"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	vectors.Load(t, "phone", &file)
	if len(file) != 2 {
		t.Fatal(len(file))
	}
	for _, x := range file {
		payload := vectors.Must(b64.DecodeString(x.Payload))
		var signed struct {
			Organisation string `json:"organisation_id"`
			User         string `json:"user_id"`
			Request      string `json:"request_id"`
			Challenge    string
		}
		if err := json.Unmarshal(payload, &signed); err != nil {
			t.Fatal(err)
		}
		k := approval.PhoneKey{Person: "jana", User: signed.User, Organisation: signed.Organisation, Public: text.P256Key(vectors.Must(b64.DecodeString(x.PublicKey)))}
		id := k.ID()
		if b64.EncodeToString(id[:]) != x.KeyID || text.ShortCode(id) != x.ShortCode {
			t.Errorf("%s: key ID or short code", x.Decision)
		}
		want := approval.PhoneRequest{Title: "Remote connection", Challenge: [48]byte(vectors.Must(b64.DecodeString(signed.Challenge))),
			Fields: []approval.Field{{Label: "Device", Value: "SRV-DB-02"}, {Label: "Session", Value: "SSH"}, {Label: "Requested by", Value: "Jana Example"}}}
		a := approval.PhoneAnswer{Payload: payload, Signatures: []approval.PhoneSignature{{KeyID: x.KeyID, Alg: "ES256", Signature: vectors.Must(b64.DecodeString(x.Signature))}}}
		r, err := approval.CheckAnswer([]approval.PhoneKey{k}, want, a)
		if r.Key != k || r.Request != signed.Request || (x.Decision == "approved") != (err == nil) || (x.Decision == "denied") != errors.Is(err, approval.ErrDenied) {
			t.Errorf("%s: %+v, %v", x.Decision, r, err)
		}
		for i := range payload {
			c := a
			c.Payload = bytes.Clone(payload)
			c.Payload[i] ^= 1
			if _, err := approval.CheckAnswer([]approval.PhoneKey{k}, want, c); !errors.Is(err, approval.ErrSignature) {
				t.Errorf("%s with another character at %d: %v", x.Decision, i, err)
			}
		}
	}
}

func FuzzPhone(f *testing.F) {
	mine := phone{"phone"}
	k, v := mine.record(), acceptDevice(approval.NewValue())
	r, err := approval.ForPhone(v, ann)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(mine.payload("approved", r, plain))
	f.Fuzz(func(t *testing.T, payload string) {
		// The phone signs whatever it is given. Only the right contents may pass.
		if _, err := approval.CheckPhone([]approval.PhoneKey{k}, v, ann, mine.sign(payload)); err != nil {
			return
		}
		for _, s := range append([]string{"approved", "biometric", "Accept device", annAtProIdentity, organisation, b64.EncodeToString(r.Challenge[:])}, r.Fields[len(r.Fields)-1].Value) {
			var any map[string]any
			if json.Unmarshal([]byte(payload), &any) != nil || !strings.Contains(fmt.Sprint(any), s) {
				t.Fatalf("accepted without %s: %s", s, payload)
			}
		}
	})
}
