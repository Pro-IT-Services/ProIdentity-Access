package approval

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity/remote/sign"
	"proidentity/remote/text"
)

var (
	// ErrNotOnPhone means: only a security key can confirm this.
	ErrNotOnPhone = errors.New("approval: this can't be confirmed by phone")
	// ErrDenied is the only error that proves something: the person has said no.
	ErrDenied      = errors.New("approval: denied on the phone")
	ErrPhoneText   = errors.New("approval: the phone has signed something else than an answer to us")
	ErrOtherPerson = errors.New("approval: the answer of another person or organisation")
	ErrOtherText   = errors.New("approval: the phone has shown or signed something else")
)

// PhoneRequest is what a phone shows and signs for an approval.
type PhoneRequest struct {
	Title     string
	Fields    []Field
	Challenge [48]byte
}

type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Extra is what a phone shows, but the text has only as an ID or not at all. Whoever checks
// takes it from its own record. What is needed and missing is an error.
type Extra struct {
	Username string  // of the person, for a new phone or key
	Name     *string // of the same person, also for a connection. An account can be without one
	Server   string  // its name, for a new phone
	Critical *uint64 // how many devices in a restored list are critical
	// Both are for a connection. Why: its device isn't a critical one, so a phone may show the line that says why. Colleague: whoever signs lets
	// somebody else connect. Then Name is that person's.
	Why, Colleague bool
}

// ForPhone builds title and fields by the table in section 9 of the security rules. A value
// that doesn't fit is never shortened: then a security key is needed, as for every purpose
// that isn't here. ErrMisleading and ErrNewKey count for security keys too.
func ForPhone(v text.Approval, x Extra) (PhoneRequest, error) {
	b, err := text.Bytes(v)
	if err != nil {
		return PhoneRequest{}, err
	}
	if err := checkValues(v); err != nil {
		return PhoneRequest{}, err
	}
	r := PhoneRequest{Challenge: sha512.Sum384(b)}
	switch v := v.(type) {
	case text.ApprovalConnection:
		if v.Why != nil && !x.Why {
			return PhoneRequest{}, fmt.Errorf("%w: a connection with a critical device", ErrNotOnPhone)
		}
		kind, ok := sessions[v.Kind]
		if !ok {
			return PhoneRequest{}, fmt.Errorf("%w: a session of the kind %q", ErrNotOnPhone, v.Kind)
		}
		files, ok := copies(v.Abilities)
		if !ok || !kind.files && len(v.Abilities) > 0 {
			return PhoneRequest{}, fmt.Errorf("%w: the abilities %q", ErrNotOnPhone, v.Abilities)
		}
		by := v.Username
		if x.Name != nil {
			by = *x.Name + " (" + by + ")"
		}
		// Whoever approves compares the code with the app that connects: the phone can't know which
		// computer has asked.
		if r.Title = "Remote connection"; x.Colleague { // so nobody takes it for his own
			r.Title = "Let somebody else connect"
		}
		r.Fields = []Field{{"Requested by", by}, {"From computer", v.Computer}, {"Code", text.ShortCode(v.App)}}
		if v.Target == nil {
			r.Fields = append(r.Fields, Field{"Device", v.Device})
		} else { // a device without a program of ours, and the one that reaches it
			r.Fields = append(r.Fields, Field{"Device", v.Target.Name}, Field{"Through", v.Device})
		}
		r.Fields = append(r.Fields, Field{"Session", kind.words})
		if kind.files {
			r.Fields = append(r.Fields, Field{"Files", files})
		}
		r.Fields = append(r.Fields, Field{"Until", time.Unix(int64(v.Until), 0).UTC().Format("2006-01-02 15:04 UTC")})
		if v.Why != nil {
			r.Fields = append(r.Fields, Field{"Reason", *v.Why})
		}
	case text.ApprovalRegisterPhone:
		r.Title = "Register phone"
		r.Fields = append(person(x.Name), Field{"Username", x.Username}, Field{"Server", x.Server})
	case text.ApprovalConfirmKey:
		kind, code, err := newKey(v)
		if err != nil {
			return PhoneRequest{}, err
		}
		r.Title = "Confirm approval key"
		r.Fields = append(person(x.Name), Field{"Username", x.Username}, Field{"Type", kind}, Field{"Code", code})
	case text.ApprovalAcceptDevice:
		// Until ProIdentity has answered our questions, phones don't count for critical devices.
		if v.Critical {
			return PhoneRequest{}, fmt.Errorf("%w: a critical device", ErrNotOnPhone)
		}
		keys, err := text.Sum(v.KeyAgent)
		if err != nil {
			return PhoneRequest{}, err
		}
		connector := "no"
		if len(v.Connector) > 0 {
			connector = strings.Join(v.Connector, ", ")
		}
		r.Title = "Accept device"
		r.Fields = []Field{{"Device", v.Name}, {"Replaces", yesNo(v.Replaces != nil)}}
		if v.Replaces != nil {
			// In a field of its own, otherwise a device called "n0" would look like our "no".
			r.Fields = append(r.Fields, Field{"Replaced device", v.Replaces.Name})
		}
		r.Fields = append(r.Fields, Field{"Group", v.GroupName}, Field{"Critical", yesNo(v.Critical)}, Field{"Compared", yesNo(v.Compared)},
			Field{"Connector", connector}, Field{"Always ask", yesNo(v.AlwaysAsk)}, Field{"Code", text.ShortCode(keys)})
	case text.ApprovalAcceptDevices:
		r.Title = "Accept several devices"
		r.Fields = []Field{{"Group", v.GroupName}, {"Devices", strconv.Itoa(len(v.Devices))}, {"Code", text.ListCode(sha256.Sum256(b))}}
	case text.ApprovalChange:
		r.Title = "Remote management change"
		r.Fields = []Field{{"Change", v.Change}, {"For", v.For}, {"Before", v.Before}, {"After", v.After}}
		for _, f := range r.Fields {
			// Once more the name alone: a mark at its start would be drawn onto our quotation mark.
			if name, _ := text.NameIn(f.Value); name != "" {
				if err := text.CheckName(name); err != nil {
					return PhoneRequest{}, fmt.Errorf("%w: %s: %w", ErrNotOnPhone, f.Label, err)
				}
			}
		}
		if len(v.FirstRights) > 1 {
			return PhoneRequest{}, fmt.Errorf("%w: a first right for several people", ErrNotOnPhone)
		}
		for _, a := range v.FirstRights {
			// With a role or somebody else in For, the phone wouldn't show who gets the right.
			if v.For != "person "+strconv.Quote(a.Username) {
				return PhoneRequest{}, fmt.Errorf("%w: a first right for somebody whom the field For doesn't name", ErrNotOnPhone)
			}
			var email string
			if a.Email != nil {
				email = *a.Email
			}
			r.Fields = slices.Concat(r.Fields, person(a.Name), []Field{{"Email", email}, {"2FA", a.TwoFactor}})
		}
	case text.ApprovalRestoreList:
		if x.Critical == nil {
			return PhoneRequest{}, fmt.Errorf("%w: how many devices are critical isn't known", ErrNotOnPhone)
		}
		count := map[string]int{}
		for _, e := range v.Entries {
			count[e.Kind]++
		}
		r.Title = "List after restore"
		r.Fields = []Field{{"Code", text.ListCode(sha256.Sum256(b))}, {"Devices", strconv.Itoa(count["agent"])}, {"People", strconv.Itoa(count["person"])},
			{"Critical devices", strconv.FormatUint(*x.Critical, 10)}}
	default:
		return PhoneRequest{}, ErrNotOnPhone
	}
	for _, f := range r.Fields {
		if err := text.CheckName(f.Value); err != nil {
			return PhoneRequest{}, fmt.Errorf("%w: %s: %w", ErrNotOnPhone, f.Label, err)
		}
	}
	return r, nil
}

// sessions are the kinds that can be approved on the phone, in the words of our app. files: the
// phone says, too, whether files may be copied. A new kind is refused until it stands here.
var sessions = map[string]struct {
	words string
	files bool
}{
	text.SessionTerminal:   {"Terminal", true},
	text.SessionScreen:     {"See and control the screen", true},
	text.SessionScreenView: {"Only see the screen", false},
	text.SessionWeb:        {"Web page", false},
	text.SessionDesktop:    {"Remote desktop", true},
	text.SessionVNC:        {"VNC", false},
	text.SessionWatch:      {"Live view", false},
}

func copies(abilities []string) (words string, ok bool) {
	for words, a := range map[string][]string{"no": {}, "to the device": {text.AbilityCopyTo}, "from the device": {text.AbilityCopyFrom},
		"both ways": {text.AbilityCopyTo, text.AbilityCopyFrom}} {
		if slices.Equal(abilities, a) {
			return words, true
		}
	}
	return "", false
}

// person is the field for somebody's name. It is left out for an account without one. The
// username never stands in it, otherwise the name could pretend to be another username.
func person(name *string) []Field {
	if name == nil {
		return nil
	}
	return []Field{{"Person", *name}}
}

// newKey also counts for security keys (Check). Otherwise two people could compare the code of
// something that can never sign, and confirm it.
func newKey(v text.ApprovalConfirmKey) (kind, code string, err error) {
	if _, err := sign.ParseP256(v.Key); err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrNewKey, err)
	}
	switch {
	case v.Type == text.KeyTypeSecurityKey && v.Credential != nil && v.User == nil && v.Organisation == nil:
		id, err := Key{Credential: *v.Credential, Public: v.Key}.ID()
		return "Security key", text.ShortCode(id), err
	case v.Type == text.KeyTypePhone && v.Credential == nil && v.User != nil && v.Organisation != nil:
		return "Phone", text.ShortCode(PhoneKey{Public: v.Key}.ID()), nil
	}
	return "", "", ErrNewKey
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// PhoneKey is the approval key of a registered phone.
type PhoneKey struct {
	Person       string // user ID
	User         string // the person's ID at ProIdentity
	Organisation string // ours at ProIdentity
	Public       text.P256Key
}

// ID is the key ID, as ProIdentity calculates it.
func (k PhoneKey) ID() text.Hash { return sha256.Sum256(k.Public[:]) }

// PhoneAnswer is an answer as ProIdentity passes it on, in its original bytes.
type PhoneAnswer struct {
	Payload    []byte
	Signatures []PhoneSignature
}

type PhoneSignature struct {
	KeyID     string
	Alg       string
	Signature []byte
}

// PhoneResult names the key that has answered. Control compares request and client with its
// own. All others only log them.
type PhoneResult struct {
	Key     PhoneKey
	Request string
	Client  string
}

// phoneText is the text a phone signs, with all its members. "detail" would be the reason of a
// connection. We ask for none, so it is an unknown member.
type phoneText struct {
	V            uint64  `json:"v"`
	Decision     string  `json:"decision"`
	Request      string  `json:"request_id"`
	Organisation string  `json:"organisation_id"`
	Client       string  `json:"client_id"`
	User         string  `json:"user_id"`
	Key          string  `json:"key_id"`
	Challenge    string  `json:"challenge"`
	Title        string  `json:"title"`
	Fields       []Field `json:"fields"`
	Created      uint64  `json:"created_at"` // the phone's times: they must be there, but nobody relies on them
	Expires      uint64  `json:"expires_at"`
	Verification string  `json:"user_verification"`
}

// CheckPhone says whose phone has approved exactly v. The keys are those that count at this
// place, from the checker's own record. For text.ApprovalRegisterPhone there are none yet: NewPhone.
//
// ErrDenied comes with a result: everything else about the answer was right. Whoever acts
// on an approval needs OneTime.Use as well.
func CheckPhone(keys []PhoneKey, v text.Approval, x Extra, a PhoneAnswer) (PhoneResult, error) {
	want, err := ForPhone(v, x)
	if err != nil {
		return PhoneResult{}, err
	}
	return CheckAnswer(keys, want, a)
}

// NewPhone reads the answer to v: this phone is to belong to this person here. public is the key
// that ProIdentity lists. Whose phone it really is, only the short code says, once two people have
// compared it with the phone. Until somebody has signed that, the key counts for nothing.
func NewPhone(v text.ApprovalRegisterPhone, x Extra, public text.P256Key, a PhoneAnswer) (PhoneResult, error) {
	k := PhoneKey{Person: v.Person, Public: public}
	if _, err := signer([]PhoneKey{k}, a); err != nil {
		return PhoneResult{}, err
	}
	var t struct {
		User         string `json:"user_id"`
		Organisation string `json:"organisation_id"`
	}
	if err := json.Unmarshal(a.Payload, &t); err != nil {
		return PhoneResult{}, fmt.Errorf("%w: %w", ErrPhoneText, err)
	}
	k.User, k.Organisation = t.User, t.Organisation
	return CheckPhone([]PhoneKey{k}, v, x, a)
}

// CheckAnswer is CheckPhone for a request that the checker has built itself in another way: a step
// of the access list (access.List.ForPhone).
func CheckAnswer(keys []PhoneKey, want PhoneRequest, a PhoneAnswer) (PhoneResult, error) {
	key, err := signer(keys, a)
	if err != nil {
		return PhoneResult{}, err
	}
	var t phoneText
	if err := json.Unmarshal(a.Payload, &t, json.RejectUnknownMembers(true)); err != nil {
		return PhoneResult{}, fmt.Errorf("%w: %w", ErrPhoneText, err)
	}
	// A missing member is empty. The others are compared below with something that isn't.
	if t.Request == "" || t.Organisation == "" || t.Client == "" || t.User == "" || t.Created == 0 || t.Expires == 0 {
		return PhoneResult{}, fmt.Errorf("%w: a member is missing", ErrPhoneText)
	}
	id := key.ID()
	switch {
	case t.V != 1 || t.Verification != "biometric" || t.Decision != "approved" && t.Decision != "denied":
		return PhoneResult{}, ErrPhoneText
	case t.Key != base64.RawURLEncoding.EncodeToString(id[:]):
		return PhoneResult{}, ErrUnknownKey
	case t.Organisation != key.Organisation || t.User != key.User:
		return PhoneResult{}, ErrOtherPerson
	case t.Challenge != base64.RawURLEncoding.EncodeToString(want.Challenge[:]) || t.Title != want.Title || !slices.Equal(t.Fields, want.Fields):
		return PhoneResult{}, ErrOtherText
	}
	r := PhoneResult{key, t.Request, t.Client}
	if t.Decision == "denied" {
		return r, ErrDenied
	}
	return r, nil
}

// signer finds the key that has signed the original bytes. It doesn't read them.
func signer(keys []PhoneKey, a PhoneAnswer) (PhoneKey, error) {
	digest := sha256.Sum256(append([]byte("proidentity-approval-v1\x00"), a.Payload...))
	err := ErrUnknownKey
	for _, s := range a.Signatures {
		for _, k := range keys {
			id := k.ID()
			if s.Alg != "ES256" || s.KeyID != base64.RawURLEncoding.EncodeToString(id[:]) {
				continue
			}
			if public, bad := sign.ParseP256(k.Public); bad == nil && ecdsa.VerifyASN1(public, digest[:], s.Signature) {
				return k, nil
			}
			err = ErrSignature
		}
	}
	return PhoneKey{}, err
}
