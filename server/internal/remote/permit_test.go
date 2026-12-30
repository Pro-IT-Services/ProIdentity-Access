//go:build linux && lab

package remote

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/serverid"
	"proidentity/remote/serverid/permittest"
	"proidentity/remote/text"
)

func theOwner(t *testing.T) *permittest.Owner {
	owner := permittest.New(t)
	setOwner(t, owner)
	return owner
}

func setOwner(t *testing.T, owner *permittest.Owner) {
	was := permitKey
	permitKey = func() serverid.Keys { return owner.Public }
	t.Cleanup(func() { permitKey = was })
}

// verified gives the server a permit for example.com.
func (m *machine) verified() {
	owner := theOwner(m.t)
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if k := m.c.keys; k != nil {
		m.c.permit = permit{Signed: owner.Permit(k.MainKey, k.List.Number)}
	}
}

// An installer, a line and the tunnel take every IP address. A domain only with a permit that names it.
func TestDomainNeedsPermit(t *testing.T) {
	m := startAll(t)
	boss := m.boss()
	m.gives("0.9.3", map[string][]byte{"windows-amd64-setup": []byte("the MSI")})
	petra := remotehook.Caller{Person: "u9", Username: "petra", Admin: true}
	ask := m.panel(petra)
	n := papers.NewInstaller{Group: boss.List.Groups[0].ID, Computers: 3, Days: 7}
	at := func(address string, p *text.Signed) {
		m.c.mu.Lock()
		defer m.c.mu.Unlock()
		m.c.permit, m.c.list.Settings.Address = permit{Signed: p}, &address
	}
	all := func(want string) {
		t.Helper()
		for path, body := range map[string]any{"/installers": n, "/joins": nil} {
			if err := ask("POST", path, body, nil); want == "" {
				check(t, err)
			} else {
				refused(t, want, err)
			}
		}
	}
	at("https://vpn.example.com", nil)
	all(papers.CodeNeedsPermit)
	refused(t, papers.CodeNeedsPermit, ask("POST", "/switch/outside", papers.SetOutside{On: true, Address: "vpn.example.com:51850"}, nil))
	at("https://192.168.1.10", nil)
	all("")
	check(t, ask("POST", "/switch/outside", papers.SetOutside{On: true, Address: "198.51.100.7:51850"}, nil))
	var list []papers.Installer
	check(t, ask("GET", "/installers", nil, &list))
	if f := list[0].Files; f == nil || !strings.HasPrefix(f.Name, "ProIdentity-Agent_192.168.1.10_") || !strings.Contains(f.Unix, "curl -fsSk https://192.168.1.10/") {
		t.Errorf("%+v", f)
	}
	owner := theOwner(t)
	k := m.c.keys
	at("https://vpn.example.com", owner.Permit(k.MainKey, k.List.Number))
	all("")
	at("https://vpn.example.org", owner.Permit(k.MainKey, k.List.Number))
	all(papers.CodeNeedsPermit)
	at("https://0x7f.1", owner.Permit(k.MainKey, k.List.Number))
	all(papers.CodeInvalid)
}

// Who the server is only those hear who have the code of its main key. A permit counts only if the owner has signed it for exactly this
// server. Then all devices and apps get it, also after a new start, and everybody hears in time that it ends.
func TestPermit(t *testing.T) {
	for how, owner := range permittest.Both(t) {
		t.Run(how, func(t *testing.T) { onePermit(t, owner) })
	}
}

func onePermit(t *testing.T, owner *permittest.Owner) {
	setOwner(t, owner)
	m := startAll(t)
	boss, k := m.boss(), m.c.keys
	sum, err := text.Sum(text.KeyMain{Keys: k.server.MainKey})
	check(t, err)
	ask := func(key string) (s papers.AgentServer, err error) {
		return s, client.Call(http.DefaultClient, "GET", m.web(bernd)+"/agent/server?key="+key, nil, &s)
	}
	for _, key := range []string{"", "0000-0000-0000-0000-0000-0000-0000-0000", text.ShortCode(sum)} {
		_, err := ask(key)
		refused(t, papers.CodeOff, err)
	}
	if s, err := ask(text.ListCode(sum)); err != nil || s.MainKey != k.server.MainKey || s.Permit != nil {
		t.Error("before the permit:", s, err)
	}

	good := owner.Permit(k.MainKey, k.List.Number)
	something := *good
	something.Text = []byte("permit")
	for what, p := range map[string]*text.Signed{
		"of somebody else":  permittest.New(t).Permit(k.MainKey, k.List.Number),
		"for another one":   owner.Permit(text.Fingerprint{1}, k.List.Number),
		"for older keys":    owner.Permit(k.MainKey, k.List.Number+1),
		"that has ended":    owner.Permit(k.MainKey, k.List.Number, func(p *text.PermitServer) { p.Until = uint64(time.Now().Unix()) - 1 }),
		"that is something": &something,
	} {
		if err := boss.Call("POST", "/v1/app/permit", p, nil); err == nil {
			t.Errorf("it takes a permit %s", what)
		} else {
			refused(t, papers.CodePermit, err)
		}
	}
	refused(t, papers.CodeNotAllowed, m.newcomer("u3").Call("POST", "/v1/app/permit", good, nil))
	check(t, boss.Call("POST", "/v1/app/permit", good, nil))

	// Another one takes its place only with a higher number: the computers would refuse it.
	older := owner.Permit(k.MainKey, k.List.Number, func(p *text.PermitServer) { p.Number-- })
	refused(t, papers.CodePermit, boss.Call("POST", "/v1/app/permit", older, nil))
	check(t, boss.Call("POST", "/v1/app/permit", good, nil)) // the same once more

	m.stop()
	m.start()
	if s, err := ask(text.ListCode(sum)); err != nil || s.Permit == nil || string(s.Permit.Text) != string(good.Text) {
		t.Error("with the permit:", s, err)
	}
	var s papers.Status
	if err := client.Call(http.DefaultClient, "GET", m.web(anna)+"/status", nil, &s); err != nil || s.Permit == nil {
		t.Error("the app:", s, err)
	}

	alerts := func() (n int) {
		list, err := m.people.alerts(0)
		check(t, err)
		for _, a := range list {
			if a.Kind == papers.AlertPermit {
				n++
			}
		}
		return n
	}
	end := time.Unix(int64(m.c.permit.Until), 0)
	for i, x := range []struct {
		at   time.Time
		want int
	}{{end.Add(-40 * 24 * time.Hour), 0}, {end.Add(-29 * 24 * time.Hour), 1}, {end.Add(-28 * 24 * time.Hour), 1}, {end.Add(time.Hour), 2}, {end.Add(8 * 24 * time.Hour), 3}} {
		m.c.permitEnds(x.at)
		m.c.permitEnds(x.at.Add(time.Hour))
		m.until(fmt.Sprintf("%d: %d alerts", i, x.want), func() bool { return alerts() >= x.want })
		if n := alerts(); n != x.want {
			t.Errorf("%d: %d alerts, expected %d", i, n, x.want)
		}
	}
}
