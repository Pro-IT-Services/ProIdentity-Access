package remote

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/request"
	"proidentity/remote/text"
)

// With the free permit nobody is warned of the server at its computers, and installers may use its domain (package serverid). This app judges the
// permit itself, like every device.

// PermitState is how it stands with the permit, for whoever may put one there.
type PermitState struct {
	State   string `json:"state"`   // permit…
	Until   int64  `json:"until"`   // its end, if there is one that counts or has counted
	Company string `json:"company"` // as the owner has checked them
	Domain  string `json:"domain"`  // "": the server has only an IP address
}

const (
	permitNone = "none"
	permitGood = "good"
	permitEnds = "ends" // in the next 30 days
	permitOver = "over" // it has ended and still counts for 30 days
	permitBad  = "bad"  // the server shows one that doesn't count
	permitSoon = 30 * 24 * time.Hour
	maxPermit  = 64 << 10
)

const (
	codeNoPermit = "no-permit"        // the chosen file isn't one, or one for another server
	codeNoDomain = "permit-no-domain" // nobody can register what the person has typed
	codeShared   = "permit-shared"    // a free service gives such names to everybody
)

// permitKey is replaced in tests.
var permitKey = serverid.PermitKey

// judge gives the permit that counts now for the server with this main key, which the app remembers or the person has just compared. Everything
// else is what the server shows. checked: its keys could be read.
func judge(known text.Pair, shown []text.Signed, permit *text.Signed) (p *text.PermitServer, checked bool) {
	server := papers.Server{MainKey: known, Papers: shown}
	w, e1 := server.Working()
	keys, e2 := server.MainKeys()
	if errors.Join(e1, e2) != nil {
		return nil, false
	}
	p, _ = serverid.Judge(permitKey(), serverid.Server{MainKeys: keys, List: w.List.Number, Permit: permit}, time.Now())
	return p, true
}

func permitOf(status *papers.Status, known text.Pair) *PermitState {
	j, checked := judge(known, status.Papers, status.Permit)
	switch {
	case !checked:
		return nil // nothing else works then either, and says so
	case status.Permit == nil:
		return &PermitState{State: permitNone}
	case j == nil:
		return &PermitState{State: permitBad}
	}
	p := &PermitState{State: permitGood, Until: int64(j.Until), Company: j.Organisation}
	if j.Domain != nil {
		p.Domain = request.Shown(*j.Domain)
	}
	if left := time.Until(time.Unix(p.Until, 0)); left <= 0 {
		p.State = permitOver
	} else if left < permitSoon {
		p.State = permitEnds
	}
	return p
}

// mayGo is the rule for each address that this app puts into an installer or a line, or has signed for all devices (serverid.MayGo). Agents
// refuse everything else themselves.
func mayGo(address string, p *text.PermitServer) error {
	switch err := serverid.MayGoTo(address, p); err {
	case nil:
		return nil
	case serverid.BadAddress:
		return problem(codeMoved, err)
	}
	return problem(papers.CodeNeedsPermit, nil)
}

// leads says where an installer or a line leads that somebody makes for this address: to it, with the server's local addresses beside it. Without a
// permit for its domain only to those (only). An error says that nothing is left: the server has no local place that answers.
func leads(address string, p *text.PermitServer, local []string) (to string, at []netip.AddrPort, only bool, err error) {
	at, err = papers.ForInstaller(local), mayGo(address, p)
	if x, ok := errors.AsType[*Problem](err); ok && x.Code == papers.CodeNeedsPermit && len(at) > 0 {
		return "https://" + at[0].String(), at, true, nil
	}
	return address, at, false, err
}

func (s *Service) leads(in SignIn, address string) (to string, at []netip.AddrPort, only bool, err error) {
	status, p, err := s.judged(in)
	if err != nil || status == nil {
		return address, nil, false, cmp.Or(err, mayGo(address, nil))
	}
	return leads(address, p, status.Local)
}

func (s *Service) mayGoTo(in SignIn, address string) error {
	if serverid.IsIP(address) { // nobody has to be asked for that
		return nil
	}
	p, err := s.permit(in)
	if err != nil {
		return err
	}
	return mayGo(address, p)
}

// permit is the one that counts now, or nil.
func (s *Service) permit(in SignIn) (*text.PermitServer, error) {
	_, p, err := s.judged(in)
	return p, err
}

func (s *Service) judged(in SignIn) (*papers.Status, *text.PermitServer, error) {
	status, _, err := s.status(in)
	if err != nil {
		return nil, nil, err
	}
	known, err := s.memory.server(in.Address)
	if err != nil || status == nil || status.Server == nil || known == nil {
		return nil, nil, err
	}
	p, _ := judge(known.MainKey, status.Papers, status.Permit)
	return status, p, nil
}

func (s *Service) verified(in SignIn) bool {
	p, err := s.permit(in)
	return err == nil && p != nil
}

// AskPermit saves the request for a free permit: company, domain, and the main key that this app remembers, never what the server says now.
// Whoever gives the permit calls back and has its code read out. domain "": the server has only an IP address. "": nothing was saved.
func (s *Service) AskPermit(company, domain string) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	status, st, err := s.status(in)
	if err != nil {
		return "", err
	}
	if st.Show != "ready" {
		return "", problem(codeOther, nil)
	}
	w, err := s.working(in, *status.Server)
	if err != nil {
		return "", err
	}
	r := request.Request{Organisation: company, MainKey: status.MainKey, List: w.List.Number} // status has compared this key with the remembered one
	if strings.TrimSpace(domain) != "" {
		d, err := request.Domain(domain)
		switch err {
		case nil:
			r.Domain = &d
		case request.Shared:
			return "", problem(codeShared, nil)
		default:
			return "", problem(codeNoDomain, nil)
		}
	}
	b, err := r.Bytes()
	if err != nil {
		return "", problem(codeName, err)
	}
	path, err := s.host.SaveFile("proidentity-permit-request.json")
	if err != nil || path == "" {
		return "", err
	}
	if err := write(path, b); err != nil {
		return "", problem(codeNotSaved, err)
	}
	return path, nil
}

// OpenPermit lets the person choose the file with the permit, checks it, and gives it to the server. false: nothing was chosen.
func (s *Service) OpenPermit() (bool, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return false, problem(codeSignedOut, nil)
	}
	path, err := s.host.ChooseFile()
	if err != nil || path == "" {
		return false, err
	}
	var signed text.Signed
	f, err := os.Open(path)
	var b []byte
	if err == nil {
		b, err = io.ReadAll(io.LimitReader(f, maxPermit))
		f.Close()
	}
	if err == nil {
		err = json.Unmarshal(b, &signed)
	}
	if err != nil {
		return false, problem(codeNoPermit, err)
	}
	known, err := s.memory.server(in.Address)
	if err != nil {
		return false, err
	}
	status, _, err := s.status(in)
	if err != nil {
		return false, err
	}
	if known == nil || status == nil || status.Server == nil {
		return false, problem(codeUnknown, nil)
	}
	w, err := s.working(in, papers.Server{MainKey: known.MainKey, Papers: status.Papers})
	if err != nil {
		return false, err
	}
	if _, err := serverid.Fits(permitKey(), signed, w.MainKey, w.List.Number, time.Now()); err != nil {
		return false, permitProblem(err)
	}
	_, err = s.ask(context.Background(), "POST", "/v1/app/permit", signed, nil)
	return err == nil, err
}

// permitProblem says why a file doesn't fit, so that the person knows whom to ask.
func permitProblem(err error) error {
	why, _ := errors.AsType[serverid.Reason](err)
	switch why {
	case serverid.OtherServer, serverid.OldKeys, serverid.Ended:
		return problem("permit-"+string(why), nil)
	}
	return problem(codeNoPermit, err)
}

// domainOf is what stands in the request before the person has typed something: the main domain of the address at which this person has signed in.
func domainOf(address string) string {
	d, _ := request.Domain(address)
	return d
}
