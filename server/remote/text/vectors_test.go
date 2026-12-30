package text_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// example is one text of every kind, with its reader.
type example struct {
	value text.Labeled
	read  func([]byte) (text.Labeled, error)
	open  func(text.Pair, text.Signed) (text.Labeled, error)
}

func ex[T text.Labeled](v T) example {
	return example{v,
		func(b []byte) (text.Labeled, error) { return text.Read[T](b) },
		func(k text.Pair, s text.Signed) (text.Labeled, error) { return sign.Open[T](k, s) }}
}

func ptr[T any](v T) *T { return &v }

var (
	id     = vectors.ID
	pair   = vectors.Pair
	hash   = func(name string) text.Hash { return vectors.Seed(name) }
	random = func(name string) text.Random { return vectors.Seed(name) }
	hpkeOf = func(name string) text.HPKEKey {
		s := vectors.Seed(name)
		return lock.Public(vectors.Must(lock.ParseKey(s[:])))
	}
	p256 = func(name string) text.P256Key { return pair(name).Classic }
	raw  = func(name string, n int) []byte { s := vectors.Seed(name); return bytes.Repeat(s[:], n/32+1)[:n] }
)

const (
	person = "5f0c2a5e-6b1d-4a53-9a2e-0d8f6c1b7e44"
	second = "a3c1d0f2-3e67-4b0a-8c55-1f7e2d9b6a10"
	noon   = 1798286400 // 2026-12-26 12:00 UTC
)

func sampleSigned(v text.Labeled, key string) text.Signed {
	k, b := vectors.Key(key), vectors.Must(text.Bytes(v))
	sum := sha256.Sum256(b)
	return text.Signed{Text: b, PQ: [3309]byte(vectors.Must(k.PQ.SignDeterministic(b, nil))),
		Classic: vectors.Must(k.Classic.Sign(nil, sum[:], crypto.SHA256))}
}

var examples = func() []example {
	main := vectors.Fingerprint("main key")
	stateNumber := text.SettingsStateNumber{MainKey: main, List: 3, State: 4711}
	question := text.QuestionHead{MainKey: main, Agent: ptr(id("agent")), Keys: hash("agent's keys"), Random: random("question"), List: 3,
		State: ptr(sampleSigned(stateNumber, "settings key"))}
	first := question // of a device that isn't accepted yet
	first.Agent, first.State = nil, nil
	answer := text.AnswerHead{MainKey: main, Keys: hash("agent's keys"), Random: random("question"), Time: noon, State: 4711, Result: "ok"}
	result := func(s string) text.AnswerHead { a := answer; a.Result = s; return a }
	paper := text.PaperHead{MainKey: main, Number: 3, Made: noon}
	address := text.PaperAddress{PaperHead: paper, Address: "https://access.example.com"}
	granted := &text.Certificates{PQ: raw("certificate", 5500), Classic: raw("classic certificate", 420), Relay: id("relay"), Control: id("control"),
		Addresses: []string{"192.0.2.10:7443", "[2001:db8::10]:7443"}}
	lockFor := text.LockFor{Server: id("server"), Recipient: hash("agent's keys"), Item: "tunnel-secret"}
	agent := text.KeyAgent{MainKey: main, Keys: pair("agent"), HPKE: hpkeOf("agent"), WireGuard: text.WireGuardKey(hash("agent's tunnel"))}
	once := text.OneTimeValue{Random: random("one-time value")}
	account := text.Account{Username: "jnovakova", Name: ptr("Jana Nováková"), Email: ptr("jana@example.com"), TwoFactor: text.TwoFactorApp}
	ticket := text.TicketSession{Abilities: []string{text.AbilityCopyTo, text.AbilityCopyFrom}, MainKey: main, List: 3, State: 4711, Session: id("session"), AgentValue: random("agent's value"), Agent: id("agent"), AgentKeys: hash("agent's keys"),
		Device: "SRV-DB01", App: id("app"), AppKeys: hash("app's keys"), Computer: "PC-ČITÁREŇ", Person: person, Username: "jnovakova", Kind: text.SessionTerminal,
		Access: 17, Asked: noon - 20, Made: noon, Until: noon + 8*3600}
	target := &text.Target{Entry: hash("target's entry"), Name: "Prepínač 3. posch."}
	found := text.Found{Entry: hash("target's entry"), Address: "192.0.2.7", SSH: &text.FoundSSH{HostKey: raw("target's host key", 51)},
		Web: []text.FoundWeb{{Port: 443, Certificate: ptr(hash("target's certificate")), Old: true}, {Port: 80}},
		RDP: &text.FoundRDP{Certificate: hash("target's RDP certificate")}, VNC: true}
	watch := ticket
	watch.Kind, watch.Watched, watch.Abilities, watch.Target = text.SessionWatch, ptr(id("watched session")), nil, target
	watch.For = ptr(id("session with files")) // never together, only so that the vector has both
	return []example{
		ex(text.KeyMain{Keys: pair("main key")}),
		ex(agent),
		ex(text.KeyApp{MainKey: main, Keys: pair("app")}),
		ex(text.KeySecurityKey{Name: "proidentity-access:approval", Credential: raw("credential", 48), Key: p256("security key")}),
		ex(text.KeyHalves{Server: id("server"), Person: person, ApprovalKeys: []text.Hash{hash("key 1"), hash("key 2")}, HPKE: hpkeOf("part 2"), FirstAdminKey: hash("key 0")}),
		ex(text.LockTunnelSecret{LockFor: lockFor}),
		ex(text.LockKeyPart{LockFor: lockFor}),
		ex(text.LockPartHandover{LockFor: lockFor}),
		ex(text.LockBackupKey{LockFor: lockFor}),
		ex(text.LinkProof{Side: "client", Role: "agent", Identity: id("agent"), Own: hash("own certificate"), Other: hash("other certificate"), Unique: random("connection")}),
		ex(text.PaperWorkingKeys{PaperHead: paper, PQAuthority: raw("authority", 5600), ClassicAuthority: raw("classic authority", 380), Tickets: pair("ticket key"),
			Settings: pair("settings key"), Rights: pair("rights key"), Control: id("control"), Relay: id("relay"), Tunnel: text.WireGuardKey(hash("tunnel")), FirstList: ptr(hash("list"))}),
		ex(text.PaperRecoveryKey{PaperHead: paper, Method: 1, Key: hpkeOf("recovery key")}),
		ex(address),
		ex(text.PaperSuccessor{PaperHead: paper, Keys: pair("main key 2"), Parts: []text.PartHolder{{Part: 1, Holder: person, Halves: ptr(hash("halves 1"))},
			{Part: 2, Holder: second, Halves: ptr(hash("halves 2"))}, {Part: 3, Holder: "paper"}}}),
		ex(text.PaperTest{PaperHead: paper, Random: random("test")}),
		ex(text.QuestionJoin{QuestionHead: first, Public: pair("agent"), HPKE: hpkeOf("agent"), WireGuard: text.WireGuardKey(hash("agent's tunnel")), Installer: id("installer"),
			CodeProof: hash("proof of the code"), Computer: "ÚČTOVŇA-01", System: "windows-amd64", SystemVersion: "10.0.26100", AgentVersion: "0.9.3",
			Serial: ptr("SN-0815"), Desktop: true, Way: "outside", LostKeys: true, EarlierAgent: ptr(id("earlier agent")), Group: ptr(id("group")), User: ptr("PRÍKLAD\\jnovakova"),
			Proof: ptr(hash("proof")), Scanner: true}),
		ex(text.QuestionStatus{QuestionHead: question, AgentVersion: "0.9.3"}),
		ex(text.QuestionCertificate{QuestionHead: question}),
		ex(text.QuestionTunnel{QuestionHead: question, Blocked: true, Proof: hash("proof")}),
		ex(text.QuestionVPN{QuestionHead: question, Address: "10.8.0.7"}),
		ex(text.QuestionPapers{QuestionHead: question, Newest: []text.PaperNumber{{Kind: text.PaperKind(text.PaperWorkingKeys{}), Number: 3}, {Kind: text.PaperKind(address), Number: 1}}}),
		ex(text.QuestionRelayCheck{QuestionHead: question, Way: "internal"}),
		ex(text.QuestionUpdate{QuestionHead: question, System: "linux-arm64", Version: "0.9.3", Trying: true, Lowest: "0.9.1", Back: &text.WentBack{Version: "0.9.4", Why: "crashed", At: noon - 3600}}),
		ex(text.QuestionGone{QuestionHead: question, Reason: "uninstalled"}),
		ex(text.QuestionAppCertificate{MainKey: &main, Person: person, Installation: second, Public: pair("app"), Random: random("question")}),
		ex(text.QuestionAppTunnel{MainKey: &main, Person: person, Installation: second, Public: pair("app"), HPKE: hpkeOf("app"), WireGuard: text.WireGuardKey(hash("app's tunnel")), Random: random("question"), Proof: hash("proof")}),
		ex(text.AnswerJoin{AnswerHead: result("waiting"), Agent: ptr(id("agent")), AskAgain: 10}),
		ex(text.AnswerStatus{AnswerHead: result("accepted"), AskAgain: 60, Acceptance: &text.Acceptance{Name: "Účtovňa 1", Group: "Büro", Connector: []string{"192.0.2.0/24"}, AlwaysAsk: true}, Works: true}),
		ex(text.AnswerCertificate{AnswerHead: answer, Granted: granted, StateNumber: ptr(sampleSigned(stateNumber, "settings key"))}),
		ex(text.AnswerTunnel{AnswerHead: answer, Tunnel: &text.Tunnel{Address: "vpn.example.com:51850",
			Own: "fd70:6900::1c2:3d4:5e6:7f8", Relay: "[fd70:6900::1]:7443", Secret: raw("locked", 1169)}}),
		ex(text.AnswerVPN{AnswerHead: answer}),
		ex(text.AnswerHere{AnswerHead: answer, Certificate: hash("https certificate")}),
		ex(text.AnswerPapers{AnswerHead: answer, Papers: []text.Signed{sampleSigned(address, "main key")}}),
		ex(text.AnswerRelayCheck{AnswerHead: result("works"), Since: noon - 600}),
		ex(text.AnswerUpdate{AnswerHead: result("offer"), Offer: &text.Offer{Release: []byte("proidentity-agent-release-v1\nversion:5:0.9.4\n"), Signatures: raw("signatures", 3400), Now: true, Hours: &text.Hours{From: 22, To: 5}}}),
		ex(text.AnswerGone{AnswerHead: answer}),
		ex(text.AnswerAppCertificate{AnswerHead: result("not-accepted")}),
		ex(text.ApprovalRegisterKey{Server: id("server"), Person: person, Username: "jnovakova", OneTimeValue: once}),
		ex(text.ApprovalRegisterPhone{MainKey: main, Person: person, OneTimeValue: once}),
		ex(text.ApprovalConfirmKey{Server: id("server"), MainKey: &main, Person: person, Type: text.KeyTypeSecurityKey, Key: p256("security key"),
			Credential: ptr(raw("credential", 48)), OneTimeValue: once}),
		ex(text.ApprovalAcceptDevice{KeyAgent: agent, Name: "Účtovňa 1", Replaces: &text.Replaced{Agent: id("earlier agent"), Name: "Účtovňa"}, Group: id("group"), GroupName: "Büro",
			Connector: []string{"192.0.2.0/24", "198.51.100.7/32"}, AlwaysAsk: true, Compared: true, OneTimeValue: once}),
		ex(text.ApprovalAcceptDevices{MainKey: main, Group: id("group"), GroupName: "Büro", Devices: []text.NamedAgent{{Name: "SRV-DB01", Keys: hash("agent's keys")},
			{Name: "SRV-DB02", Keys: hash("second agent's keys")}}, OneTimeValue: once}),
		ex(text.ApprovalChange{MainKey: main, ID: id("change"), Change: "Grant", For: `person "jnovakova"`, Before: "nothing", After: `SSH in group "Büro"`,
			Entries: []text.EntryChange{{Kind: "grant", ID: id("grant").String(), New: ptr(raw("new grant", 300))}, {Kind: "person", ID: person, Old: ptr(raw("old person", 280)), New: ptr(raw("new person", 290))},
				{Kind: "role-member", ID: "role:" + person, Old: ptr(raw("old member", 120))}},
			FirstRights: []text.Account{account}, OneTimeValue: once}),
		ex(text.ApprovalRestoreList{MainKey: main, State: 5711, Entries: []text.EntryHash{{Kind: "agent", ID: id("agent").String(), Text: hash("entry agent")}, {Kind: "person", ID: person, Text: hash("entry person")}},
			Differ: []text.EntryDiffers{{Kind: "person", ID: person, Reason: "older text"}}, OneTimeValue: once}),
		ex(text.ApprovalSwitchOn{Server: id("server"), Accounts: []text.AccountToConfirm{{ID: person, Account: account, Admin: true}, {ID: second, Account: text.Account{Username: "admin", TwoFactor: text.TwoFactorOff}, Admin: true}},
			OneTimeValue: once}),
		ex(text.ApprovalAdoptMainKey{Server: id("server"), Keys: pair("main key"), WorkingKeys: hash("working keys"), RecoveryKey: hash("recovery key"),
			Parts: []text.PartHolder{{Part: 1, Holder: person, Halves: ptr(hash("halves 1"))}, {Part: 2, Holder: "paper"}, {Part: 3, Holder: "paper"}}, OneTimeValue: once}),
		ex(text.ApprovalOpenPart{Server: id("server"), MainKey: &main, Part: 2, Texts: []text.Hash{hash("text 1"), hash("text 2")}, Words: []string{"List of working keys, number 4", "New address"},
			HPKE: hpkeOf("asking app"), OneTimeValue: once}),
		ex(text.ApprovalRefuse{Server: id("server"), MainKey: &main, Kind: "change", ID: id("change").String(), OneTimeValue: once}),
		ex(text.KeyPersonal{MainKey: main, Person: person, HPKE: hpkeOf("personal key")}),
		ex(text.KeyNew{Person: person, Key: hash("security key"), HPKE: hpkeOf("personal key")}),
		ex(text.KeyComputer{Key: p256("computer"), HPKE: hpkeOf("computer")}),
		ex(text.LockPersonalKey{LockFor: text.LockFor{Server: id("server"), Recipient: hash("computer"), Item: "personal-key"}}),
		ex(text.ApprovalWithCode{Computer: hash("computer"), Text: hash("a text")}),
		ex(text.ApprovalCodes{MainKey: main, Person: person, Username: "jnovakova", Codes: hash("second factor"), OneTimeValue: once}),
		ex(text.KeyRecovery{MainKey: main, HPKE: hpkeOf("recovery key")}),
		ex(text.ApprovalConnection{MainKey: main, Session: id("session"), Agent: hash("agent's keys"), Device: "SRV-DB01", Person: person, Username: "jnovakova", App: hash("app's keys"),
			Computer: "PC-ČITÁREŇ", Kind: text.SessionWatch, Watched: ptr(id("watched session")), Target: target, Access: 17, Asked: noon - 20, Until: noon + 8*3600, Why: ptr("Prečo server nešiel"), OneTimeValue: once}),
		ex(text.ApprovalOpenRecording{MainKey: main, Session: id("session"), Person: person, Username: "jnovakova", App: hash("app's keys"), Reason: "Prečo server nešiel", OneTimeValue: once}),
		ex(text.ApprovalAccess{MainKey: main, Server: id("server"), Number: 17, Previous: ptr(hash("step 16")), Made: noon,
			Settings: &text.AccessSettings{Phones: true, Recordings: hpkeOf("recordings key"), Recovery: hpkeOf("recovery key"), Quiet: true, Address: ptr("https://access.example.com"), OneAdmin: true, Codes: true, Checked: true},
			People: []text.AccessPerson{{ID: person, Username: "jnovakova", Name: ptr("Jana Nováková"), HPKE: ptr(hpkeOf("personal key")), Recordings: true, Computers: []text.AccessComputer{{Name: "PC-JANA", Key: p256("computer"), HPKE: hpkeOf("computer")}},
				Keys:   []text.AccessKey{{Credential: raw("credential", 48), Key: p256("security key"), Registration: raw("registration", 200), Object: raw("object", 1100)}},
				Phones: []text.AccessPhone{{User: "user", Organisation: "organisation", Key: p256("phone")}}},
				{ID: second, Username: "admin", Manages: true, Alone: true}},
			Roles:   []text.AccessRole{{ID: second, Name: "Technici", People: []string{person}}},
			Groups:  []text.AccessGroup{{ID: id("group"), Name: "Büro", Unscanned: true}},
			Grants:  []text.AccessGrant{{Who: "role:" + second, Group: id("group"), Kinds: []string{text.SessionTerminal, text.SessionWatch}}},
			Limited: []text.AccessLimited{{Person: person, Device: hash("agent's keys"), Kinds: []string{text.SessionScreen}, Until: noon + 86400}},
			Devices: []text.AccessDeviceHash{{Keys: hash("agent's keys"), Entry: hash("entry")}}, Critical: []text.AccessCritical{{Device: hash("agent's keys"), Through: hash("another agent's keys"), Others: 2}},
			Scanners: []text.AccessScanner{{KeyAgent: agent}},
			Gone:     []string{"person:" + second}, Waits: true, Answer: &text.AccessAnswer{Number: 16, Yes: true}}),
		ex(text.AccessDevice{KeyAgent: agent, Name: "SRV-DB01", Group: id("group"), Compared: true, Installer: ptr(id("installer"))}),
		ex(text.KeyTarget{MainKey: main, ID: id("target")}),
		ex(text.AccessTarget{MainKey: main, ID: id("target"), Name: target.Name, Group: id("group"), Through: hash("agent's keys"), Address: "switch3.example.com", Web: []uint64{443, 80}, SSH: 22, RDP: 3389, VNC: 5900, Finder: pair("finder")}),
		ex(text.AccessFound{Found: found, Seen: sampleSigned(text.LinkSeen{MainKey: main, Agent: hash("agent's keys"), Found: found}, "agent")}),
		ex(text.AccessRule{Kinds: []string{text.SessionTerminal, text.AbilityCopyTo}, Ask: true, Yes: []string{"person:" + person, "role:" + second}}),
		ex(text.LinkSeen{MainKey: main, Agent: hash("agent's keys"), Found: found}),
		ex(text.SecretSalt{Random: random("salt")}),
		ex(text.SecretLock{Key: hash("key 1")}),
		ex(text.TicketLineTest{MainKey: main, List: 3, State: 4711, Session: id("session"), AgentValue: random("agent's value"), Agent: id("agent"), AgentKeys: hash("agent's keys"),
			App: id("app"), AppKeys: hash("app's keys"), Made: noon}),
		ex(watch),
		ex(text.ScanResults{MainKey: main, Scanner: hash("scanner's keys"), Copy: random("copy"), Time: noon, Signatures: noon - 7200, Files: []text.ScannedFile{{Sum: hash("file 1"), Size: 4711, Result: "clean"},
			{Sum: hash("file 2"), Size: 68, Result: "threat", Word: ptr("Eicar-Test-Signature")}, {Sum: hash("file 3"), Size: 1 << 33, Result: "unchecked", Word: ptr("too-large")}}}),
		ex(text.ScanReport{MainKey: main, Scanner: hash("scanner's keys"), Number: 17, Made: noon, Why: ptr("old-signatures"), Signatures: noon - 4*86400, Engine: "1.4.6", Newer: ptr("1.4.7"),
			Threats: []text.ScanThreat{{Number: 3, Time: noon - 60, Session: id("session with files"), Username: "jnovakova", Threat: "Eicar-Test-Signature"}}}),
		ex(text.KeyRecordings{MainKey: main, HPKE: hpkeOf("recordings key")}),
		ex(text.LockRecordingHalf{LockFor: lockFor}),
		ex(text.LockRecordingsKey{LockFor: lockFor}),
		ex(text.RecordingPiece{MainKey: main, Session: id("session"), Number: 0, Time: noon * 1000, Contents: hash("contents"),
			Start: &text.RecordingStart{Ticket: sampleSigned(ticket, "ticket key"), Key: hash("recordings key"), Half: raw("locked half", 1169), Check: hash("check")}}),
		ex(text.RecordingSessions{MainKey: main, Agent: id("agent"), Made: noon, Number: 4711, Version: "0.9.3", Back: &text.WentBack{Version: "0.9.4", Why: "not-connected", At: noon - 3600}, Access: 12, Step: hash("step"), Sessions: []text.RecordedSession{{Session: id("session"), Began: noon - 900, Ended: noon - 60}, {Session: id("other session"), Began: noon - 30, Alone: ptr(person), Failed: true, Threat: ptr("Eicar-Test-Signature")}}}),
		ex(text.RecordingSeen{MainKey: main, Agent: id("agent"), Made: noon, Sessions: []text.SeenSession{{Session: id("session"), At: noon - 890}, {Session: id("other session"), Why: ptr("login")}}}),
		ex(text.LinkHostKey{MainKey: main, Agent: hash("agent's keys"), HostKey: raw("host key", 51)}),
		ex(text.SettingsFile{MainKey: main, Installer: id("installer"), Made: noon, Until: noon + 7*86400, ServerName: "Príklad s.r.o.", Address: "https://access.example.com",
			Way: "internal", System: "linux-amd64", Connector: []string{}, JoinCode: "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ"}),
		ex(stateNumber),
		ex(text.PermitServer{Number: 12, Kind: "free", Organisation: "Príklad s.r.o.", Domain: ptr("example.com"), MainKey: main, List: 3, From: noon, Until: noon + 365*86400}),
	}
}()

// node shows a value so that another program can build the same bytes from it.
type node struct {
	Name  string `json:"name,omitempty"`
	Type  string `json:"type"` // text, num, flag, bytes (hexadecimal) or list
	Value any    `json:"value"`
}

func show(name string, v reflect.Value) node {
	list := func() (out []node) {
		out = []node{}
		if v.Kind() == reflect.Pointer {
			if !v.IsNil() {
				out = append(out, show("", v.Elem()))
			}
			return out
		}
		for i := range v.Len() {
			out = append(out, show("", v.Index(i)))
		}
		return out
	}
	switch v.Kind() {
	case reflect.String:
		return node{name, "text", v.String()}
	case reflect.Uint64:
		return node{name, "num", v.Uint()}
	case reflect.Bool:
		return node{name, "flag", v.Bool()}
	case reflect.Struct:
		return node{name, "list", showFields(v)}
	case reflect.Pointer:
		return node{name, "list", list()}
	}
	if v.Type().Elem().Kind() != reflect.Uint8 {
		return node{name, "list", list()}
	}
	b := make([]byte, v.Len())
	reflect.Copy(reflect.ValueOf(b), v)
	return node{name, "bytes", hex.EncodeToString(b)}
}

func showFields(v reflect.Value) []node {
	out := []node{}
	for i := range v.NumField() {
		if f := v.Type().Field(i); f.Anonymous {
			out = append(out, showFields(v.Field(i))...)
		} else {
			out = append(out, show(f.Name, v.Field(i)))
		}
	}
	return out
}

// build makes the bytes a second time, without the code under test.
func (n node) build() []byte {
	switch n.Type {
	case "text":
		return []byte(n.Value.(string))
	case "num":
		return binary.BigEndian.AppendUint64(nil, uint64(n.Value.(float64)))
	case "flag":
		return map[bool][]byte{true: []byte("yes"), false: []byte("no")}[n.Value.(bool)]
	case "bytes":
		return vectors.Must(hex.DecodeString(n.Value.(string)))
	}
	return buildList(n.Value.([]any))
}

func buildList(list []any) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	for _, x := range list {
		m := x.(map[string]any)
		v := node{Type: m["type"].(string), Value: m["value"]}.build()
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
	}
	return b
}

type vector struct {
	Label     string `json:"label"`
	Fields    any    `json:"fields"`
	Text      string `json:"text"`
	SHA256    string `json:"sha256"`
	ShortCode string `json:"short_code"`
	// Only of a main key: its SHA-384.
	Fingerprint string `json:"fingerprint,omitempty"`
	PQ          string `json:"pq"` // both signatures by the key in signer.json
	Classic     string `json:"classic"`
}

// signer is the public pair of the test key "signer".
type signer struct {
	PQ      string `json:"pq"`
	Classic string `json:"classic"`
}

func fileName(label string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(label, "proidentity-access/"), "/v1"), "/", "-")
}

func TestVectors(t *testing.T) {
	b64, s := base64.RawURLEncoding, pair("signer")
	vectors.Check(t, "signer", signer{b64.EncodeToString(s.PQ[:]), b64.EncodeToString(s.Classic[:])})
	var file signer
	vectors.Load(t, "signer", &file)
	by := text.Pair{PQ: [1952]byte(vectors.Must(b64.DecodeString(file.PQ))), Classic: text.P256Key(vectors.Must(b64.DecodeString(file.Classic)))}
	for _, e := range examples {
		label := text.Label(e.value)
		t.Run(label, func(t *testing.T) {
			s, fingerprint := sampleSigned(e.value, "signer"), ""
			if k, ok := e.value.(text.KeyMain); ok {
				f := vectors.Must(text.FingerprintOf(k.Keys))
				fingerprint = hex.EncodeToString(f[:])
			}
			sum := vectors.Must(text.Sum(e.value))
			vectors.Check(t, fileName(label), vector{label, showFields(reflect.ValueOf(e.value)), b64.EncodeToString(s.Text), hex.EncodeToString(sum[:]),
				text.ShortCode(sum), fingerprint, b64.EncodeToString(s.PQ[:]), b64.EncodeToString(s.Classic)})

			var v vector
			vectors.Load(t, fileName(label), &v)
			b := vectors.Must(b64.DecodeString(v.Text))
			if again := append(append([]byte(v.Label), 0), buildList(v.Fields.([]any))...); !bytes.Equal(again, b) {
				t.Error("the fields in the file give other bytes than the text in it")
			}
			got, err := e.open(by, text.Signed{Text: b, PQ: [3309]byte(vectors.Must(b64.DecodeString(v.PQ))), Classic: vectors.Must(b64.DecodeString(v.Classic))})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, normal(e.value)) {
				t.Errorf("read as\n%+v\nexpected\n%+v", got, e.value)
			}
		})
	}
}

// normal turns empty lists into nil, as Read returns them.
func normal(v text.Labeled) text.Labeled {
	x := reflect.New(reflect.TypeOf(v)).Elem()
	x.Set(reflect.ValueOf(v))
	for _, f := range x.Fields() {
		if f.Kind() == reflect.Slice && f.Len() == 0 {
			f.SetZero()
		}
	}
	return x.Interface().(text.Labeled)
}

// One name for a kind of paper, wherever it stands.
func TestPaperKind(t *testing.T) {
	for want, p := range map[string]text.Paper{"working-keys": text.PaperWorkingKeys{}, "recovery-key": text.PaperRecoveryKey{}, "address": text.PaperAddress{},
		"successor": text.PaperSuccessor{}, "test": text.PaperTest{}} {
		if got := text.PaperKind(p); got != want {
			t.Errorf("%q instead of %q", got, want)
		}
	}
}

// Every label has an example and a file, and there are no others.
func TestEveryLabelHasAVector(t *testing.T) {
	source := string(vectors.Must(os.ReadFile("labels.go")))
	labels := regexp.MustCompile(`"(proidentity-access/[^"]+)"`).FindAllStringSubmatch(source, -1)
	have := map[string]bool{}
	for _, e := range examples {
		have[text.Label(e.value)] = true
	}
	if len(labels) != len(have) || len(have) != len(examples) {
		t.Errorf("%d labels, %d examples", len(labels), len(examples))
	}
	form := regexp.MustCompile(`^proidentity-access/(key|lock|link|paper|question|answer|approval|access|secret|ticket|settings|permit|recording|scan)/[a-z-]+/v1$`)
	for _, l := range labels {
		if !have[l[1]] || !form.MatchString(l[1]) {
			t.Errorf("%s has no example, or a wrong form", l[1])
		}
		if _, err := os.Stat(filepath.Join("..", "testdata", "vectors", fileName(l[1])+".json")); err != nil {
			t.Error(err)
		}
	}
}
