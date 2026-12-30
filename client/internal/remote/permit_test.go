package remote

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/permittest"
	"proidentity/remote/serverid/request"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// The whole way of a permit in the app: asking for it with the main key that this app remembers, and taking over only one that fits, before
// the server gets it.
func TestPermit(t *testing.T) {
	for how, owner := range permittest.Both(t) {
		t.Run(how, func(t *testing.T) { onePermit(t, owner) })
	}
}

func onePermit(t *testing.T, owner *permittest.Owner) {
	s := newStandIn(t)
	s.Status.Permit, permitKey = nil, func() serverid.Keys { return owner.Public } // newStandIn puts it back
	a := s.app(t, "anna")
	if must(a.State()).Permit != nil {
		t.Error("somebody who doesn't manage access is told to do something about the permit")
	}
	s.Status.Permissions = append(s.Status.Permissions, papers.PermissionManage)
	state := func() string {
		t.Helper()
		p := must(a.State()).Permit
		if p == nil {
			return "nothing"
		}
		return p.State
	}
	if state() != permitNone {
		t.Error("before the permit:", state())
	}

	folder := t.TempDir()
	a.Service.host.SaveFile = func(name string) (string, error) { return filepath.Join(folder, name), nil }
	if _, err := a.AskPermit("", "vpn.example.com"); code(err) != codeName {
		t.Error("without a company:", err)
	}
	r := must(request.Read(must(os.ReadFile(must(a.AskPermit("Example Ltd", "vpn.example.com"))))))
	if c := must(r.Code()); *r.Domain != "example.com" || must(a.State()).Domain != "example.com" || c != must(a.State()).Code || r.Organisation != "Example Ltd" || r.List != s.List.Number {
		t.Errorf("%+v", r)
	}

	for domain, want := range map[string]string{"company.duckdns.org": codeShared, "sk": codeNoDomain, "server": codeNoDomain, "192.168.1.10": codeNoDomain} {
		if _, err := a.AskPermit("Example Ltd", domain); code(err) != want {
			t.Errorf("%q: %v", domain, err)
		}
	}
	if r := must(request.Read(must(os.ReadFile(must(a.AskPermit("Example Ltd", " ")))))); r.Domain != nil {
		t.Errorf("for a server with only an IP address: %+v", r)
	}

	chosen := ""
	a.Service.host.ChooseFile = func() (string, error) { return chosen, nil }
	if ok, err := a.OpenPermit(); ok || err != nil {
		t.Error("nobody has chosen a file:", ok, err)
	}
	chosen = filepath.Join(folder, "permit.json")
	key, list := s.Working.MainKey, s.List.Number
	year := uint64(365 * 24 * 3600)
	for what, x := range map[string]struct {
		p    any
		want string
	}{
		"something else":   {"hello", codeNoPermit},
		"of somebody else": {permittest.New(t).Permit(key, list), codeNoPermit},
		"another server":   {owner.Permit(text.Fingerprint{1}, list), "permit-other-server"},
		"older keys":       {owner.Permit(key, list+1), "permit-old-keys"},
		"ended":            {owner.Permit(key, list, func(p *text.PermitServer) { p.From, p.Until = p.From-year, uint64(time.Now().Unix())-1 }), "permit-ended"},
	} {
		if err := os.WriteFile(chosen, must(json.Marshal(x.p)), 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, err := a.OpenPermit(); ok || code(err) != x.want {
			t.Errorf("%s: %v, %v", what, ok, err)
		}
	}
	if s.Status.Permit != nil {
		t.Fatal("the server has got one that doesn't fit")
	}
	if err := os.WriteFile(chosen, must(json.Marshal(owner.Permit(key, list))), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.OpenPermit(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if p := must(a.State()).Permit; p.State != permitGood || p.Domain != "example.com" || p.Company != "Example Ltd" {
		t.Errorf("%+v", p)
	}

	// The server shows older working keys than this app knows: it was put back, or somebody has stolen them.
	knows := func(n uint64) {
		if err := a.memory.change(func(f *memoryFile) error { f.Servers[address].Papers = n; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	knows(list + 1)
	if _, err := a.AskPermit("Example Ltd", "vpn.example.com"); code(err) != codeOther {
		t.Error("a request with older keys:", err)
	}
	if ok, err := a.OpenPermit(); ok || code(err) != codeOther {
		t.Error("a permit for older keys:", ok, err)
	}
	knows(list)

	// The app judges by itself what the server shows.
	for _, x := range []struct {
		want  string
		until time.Duration
	}{{permitEnds, 20 * 24 * time.Hour}, {permitOver, -24 * time.Hour}, {permitBad, -31 * 24 * time.Hour}} {
		s.mu.Lock()
		s.Status.Permit = owner.Permit(key, list, func(p *text.PermitServer) {
			p.From, p.Until = p.From-90*86400, uint64(time.Now().Add(x.until).Unix())
		})
		s.mu.Unlock()
		if state() != x.want {
			t.Errorf("%s, expected %s", state(), x.want)
		}
	}
}

// A device that can't warn whoever sits there lets nobody in. That has a sentence of its own, and isn't the window of a web page here.
func TestNoWarning(t *testing.T) {
	if st := (&Service{}).reason(&session{}, &terminal.Ended{Why: terminal.WhyNoWindow, Detail: "a device's own words"}); st.Why != whyNoWarning || st.Detail != "" {
		t.Errorf("%+v", st)
	}
}

// theOwner is the same in all tests, so several made-up servers have a permit.
func theOwner(t testing.TB) *permittest.Owner {
	owner := oneOwner()
	owner.T = t
	return owner
}

var oneOwner = sync.OnceValue(func() *permittest.Owner { return permittest.New(&testing.T{}) })

// verified gives the server a permit for this domain and everything below it.
func (s *standIn) verified(t testing.TB, domain string) {
	t.Helper()
	owner, was := theOwner(t), permitKey
	permitKey = func() serverid.Keys { return owner.Public }
	t.Cleanup(func() { permitKey = was })
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Status.Permit = owner.Permit(s.Working.MainKey, s.List.Number, func(p *text.PermitServer) { p.Domain = &domain })
}

// Installers, lines and the signed address of the server take a domain only with a permit that names it, and every IP address.
func TestDomainNeedsPermit(t *testing.T) {
	s := newStandIn(t)
	a := s.app(t, "anna")
	in, _ := a.Service.host.SignIn()
	for _, x := range []struct{ permit, address, want string }{
		{"", "https://vpn.example.com", papers.CodeNeedsPermit},
		{"", "https://192.168.1.10:8443", ""},
		{"", "https://203.0.113.7", ""},
		{"example.com", "https://vpn.example.com", ""},
		{"example.com", "https://example.com.evil.com", papers.CodeNeedsPermit},
		{"example.org", "https://vpn.example.com", papers.CodeNeedsPermit},
		{"example.com", "https://0x7f.1", codeMoved},
	} {
		s.mu.Lock()
		s.Status.Permit = nil
		s.mu.Unlock()
		if x.permit != "" {
			s.verified(t, x.permit)
		}
		if err := a.mayGoTo(in, x.address); (err != nil || x.want != "") && code(err) != x.want {
			t.Errorf("%+v: %v", x, err)
		}
	}
	s.mu.Lock()
	s.Status.Permit = nil
	s.mu.Unlock()
	list := must(a.Access())
	if _, err := a.NewInstaller(list.Groups[0].ID, 3, 7, false, false); code(err) != papers.CodeNeedsPermit {
		t.Error("an installer:", err)
	}
	s.release("0.9.3", "0.9.1", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	if l, err := a.NewLine(); err != nil || !l.NeedsPermit || l.Line+l.Windows != "" || !strings.HasSuffix(l.Scanner, "; fi") || !strings.Contains(l.Scanner, " https://vpn.example.com - scanner;") {
		t.Errorf("a line for a computer, or none for a scanner: %+v %v", l, err)
	}
	if _, err := a.SetAddress(list.List, "https://access.example.com"); code(err) != papers.CodeNeedsPermit {
		t.Error("the address of the server:", err)
	}

	// With a local place at the server nobody is stopped: everything is made with the local addresses, and without the domain.
	s.mu.Lock()
	s.Status.Local = []string{"192.168.1.10:7443", "203.0.113.7:7443", "10.8.0.1:7443"}
	s.mu.Unlock()
	i, err := a.NewInstaller(list.Groups[0].ID, 3, 7, false, false)
	if err != nil {
		t.Fatal(err)
	}
	l := must(a.InstallerLines(i.ID))
	line := must(a.NewLine())
	if all := l.Name + l.Script + l.Arguments + l.Unix + line.Line; !l.LocalOnly || !line.LocalOnly || line.NeedsPermit || line.Windows != "" || strings.Contains(all, "example.com") || strings.Contains(all, "203.0.113.7") {
		t.Errorf("%+v %+v", l, line)
	}
	at, code1, err := papers.ReadWord(must(papers.WordOf(l.Name)))
	if err != nil || at != "https://192.168.1.10:7443" || strings.Join(papers.Local(code1), " ") != "192.168.1.10:7443 10.8.0.1:7443" {
		t.Error(at, papers.Local(code1), err)
	}
	if !strings.Contains(line.Scanner, "https://192.168.1.10:7443 https://10.8.0.1:7443 https://vpn.example.com;") {
		t.Error("a scanner needs no permit for the domain:", line.Scanner)
	}
	if _, err := a.NewInstaller(list.Groups[0].ID, 3, 7, false, true); code(err) != papers.CodeNeedsPermit {
		t.Error("outside nobody reaches a local address:", err)
	}
	s.verified(t, "example.com")
	if l := must(a.InstallerLines(i.ID)); l.LocalOnly || !strings.HasPrefix(l.Name, "ProIdentity-Agent_vpn.example.com_") || !strings.Contains(l.Unix, "https://192.168.1.10:7443 https://10.8.0.1:7443 https://vpn.example.com;") {
		t.Errorf("with a permit: %+v", l)
	}
}

// After the sign-in the app needs the web address no more: its page, new certificates and the programs for computers come over its link.
func TestWithoutTheWebAddress(t *testing.T) {
	s := newStandIn(t)
	s.overLink = true
	s.release("0.9.3", "0.9.1", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	a := s.app(t, "anna")
	s.Status.Local = []string{"192.168.1.10:7443"}
	s.webDown.Store(true)
	if st, err := a.State(); err != nil || st.Show != "ready" {
		t.Errorf("%+v %v", st, err)
	}
	if l, err := a.NewLine(); err != nil || !strings.Contains(l.Line, "https://192.168.1.10:7443 ") {
		t.Errorf("%+v %v", l, err)
	}
	s.mu.Lock()
	before := s.asked
	s.mu.Unlock()
	a.Service.mu.Lock()
	old := a.link
	old.made = old.made.Add(-newCertificates - time.Minute)
	a.Service.mu.Unlock()
	if _, err := a.Devices(); err != nil {
		t.Error("new certificates over the old link:", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked != before+1 || a.link == old || old.http != nil {
		t.Error("the app goes on with its old certificates")
	}
}
