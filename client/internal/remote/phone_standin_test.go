package remote

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// phone is one made of software, with the ProIdentity app. The real server asks it through ProIdentity.
type phone struct {
	key   sign.Key
	user  string                             // at ProIdentity
	says  func(approval.PhoneRequest) string // "approved", "denied", or "" while nobody looks at it
	shown []approval.PhoneRequest            // what it has been asked
}

const organisation = "organisation"

// newPhone gives somebody one, instead of the present one. It says yes at the second look.
func (s *standIn) newPhone(username string) *phone {
	p := &phone{key: must(sign.NewKey()), user: username + "-at-proidentity"}
	looks := 0
	p.says = func(approval.PhoneRequest) string {
		if looks++; looks%2 == 1 {
			return ""
		}
		return "approved"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phones[username] = p
	return p
}

func (p *phone) public() text.P256Key { return must(p.key.Public()).Classic }

// code is what stands on the phone under Settings, Approval keys.
func (p *phone) code() string { return text.ShortCode(approval.PhoneKey{Public: p.public()}.ID()) }

func (p *phone) listed() text.AccessPhone {
	return text.AccessPhone{User: p.user, Organisation: organisation, Key: p.public()}
}

func (p *phone) sign(r approval.PhoneRequest, decision string) papers.Approval {
	public, b64 := p.public(), base64.RawURLEncoding
	id := sha256.Sum256(public[:])
	payload := must(json.Marshal(map[string]any{"v": 1, "decision": decision, "request_id": "r", "organisation_id": organisation, "client_id": "c", "user_id": p.user,
		"key_id": b64.EncodeToString(id[:]), "challenge": b64.EncodeToString(r.Challenge[:]), "title": r.Title, "fields": r.Fields, "created_at": 1, "expires_at": 2, "user_verification": "biometric"}))
	digest := sha256.Sum256(append([]byte("proidentity-approval-v1\x00"), payload...))
	return papers.ByPhone(approval.PhoneAnswer{Payload: payload, Signatures: []approval.PhoneSignature{{KeyID: b64.EncodeToString(id[:]), Alg: "ES256",
		Signature: must(p.key.Classic.Sign(nil, digest[:], crypto.SHA256))}}})
}

// ringing is the one request that a person has. does takes the yes.
type ringing struct {
	path  string
	phone *phone
	asks  approval.PhoneRequest
	until time.Time // nobody can take it back before
	does  func(http.ResponseWriter, papers.Approval)
}

// ring asks somebody's phone, as the real server does through ProIdentity.
func (s *standIn) ring(w http.ResponseWriter, a appOf, path string, asks approval.PhoneRequest, does func(http.ResponseWriter, papers.Approval)) {
	p, open := s.phones[a.Username], s.rings[a.ID]
	s.rang++
	switch {
	case s.PhoneFails.Code != "":
		w.WriteHeader(409)
		answer(w, s.PhoneFails)
		return
	case p == nil:
		refuse(w, 409, papers.CodeNoPhone)
		return
	case open != nil && time.Now().Before(open.until):
		w.WriteHeader(409)
		answer(w, papers.Error{Code: papers.CodePhoneBusy, Until: open.until.Unix()})
		return
	}
	p.shown = append(p.shown, asks)
	s.rings[a.ID] = &ringing{path, p, asks, time.Now().Add(2 * time.Minute), does}
	w.WriteHeader(202)
}

// rung is what the app asks again and again.
func (s *standIn) rung(w http.ResponseWriter, a appOf, path string) {
	x := s.rings[a.ID]
	if x == nil || x.path != path || time.Now().After(x.until) {
		refuse(w, 409, papers.CodeNoAnswer)
		return
	}
	switch says := x.phone.says(x.asks); says {
	case "":
		w.WriteHeader(202)
		return
	case "denied":
		refuse(w, 403, papers.CodeDenied)
	case "nobody":
		refuse(w, 409, papers.CodeNoAnswer)
	default:
		x.does(w, x.phone.sign(x.asks, says))
	}
	delete(s.rings, a.ID)
}

// registers is what a phone is asked that shall belong to somebody, and agreed what waits then.
func (s *standIn) registers(w who) (text.ApprovalRegisterPhone, approval.PhoneRequest) {
	v := must(s.oneTime.Open(func(once text.OneTimeValue) text.ApprovalRegisterPhone {
		return text.ApprovalRegisterPhone{MainKey: s.list.MainKey, Person: w.ID, OneTimeValue: once}
	}))
	return v, must(approval.ForPhone(v, approval.Extra{Username: w.Username, Server: s.Status.ServerName}))
}

func (s *standIn) agreed(w who, v text.ApprovalRegisterPhone, p *phone, yes papers.Approval) papers.WaitingPhone {
	public := p.public()
	return papers.WaitingPhone{Person: w.ID, Username: w.Username, Server: s.Status.ServerName, Computer: w.Computer, Asked: time.Now().Unix(), Register: must(text.Bytes(v)), Key: public[:], Answer: *yes.Phone}
}

func (s *standIn) phoneCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	call("POST /v1/app/phones", func(w http.ResponseWriter, _ *http.Request, a appOf) {
		v, asks := s.registers(a.who)
		s.ring(w, a, "phones", asks, func(w http.ResponseWriter, yes papers.Approval) {
			x := s.agreed(a.who, v, s.phones[a.Username], yes)
			if s.Registered != nil {
				s.Registered(&x)
			}
			s.waits = append(slices.DeleteFunc(s.waits, func(o papers.WaitingPhone) bool { return o.Person == a.ID }), x)
			answer(w, x)
		})
	})
	call("GET /v1/app/phones", func(w http.ResponseWriter, _ *http.Request, a appOf) { s.rung(w, a, "phones") })
	call("POST /v1/app/access/phone", func(w http.ResponseWriter, r *http.Request, a appOf) {
		n, ok := got[papers.NewStep](w, r)
		if !ok {
			return
		}
		asks, err := s.list.ForPhone(must(text.Read[text.ApprovalAccess](n.Text)))
		if err != nil {
			s.t.Error("the app asks for something that a phone can't show:", err)
		}
		s.ring(w, a, "step", asks, func(w http.ResponseWriter, yes papers.Approval) {
			n.By = &yes
			s.takes(w, n)
		})
	})
	call("GET /v1/app/access/phone", func(w http.ResponseWriter, _ *http.Request, a appOf) { s.rung(w, a, "step") })
}

// phonesCame checks the new phones of a step, as the real server does.
func (s *standIn) phonesCame(before, now text.AccessPerson) bool {
	for _, k := range now.Phones {
		if slices.ContainsFunc(before.Phones, access.SamePhone(k)) {
			continue
		}
		i := slices.IndexFunc(s.waits, func(w papers.WaitingPhone) bool {
			waits, _, err := access.NewPhone(s.list.MainKey, w)
			return err == nil && w.Person == now.ID && access.SamePhone(k)(waits)
		})
		if i < 0 {
			return false
		}
		s.waits = slices.Delete(s.waits, i, i+1)
	}
	return true
}
