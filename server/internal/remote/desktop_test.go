//go:build linux && lab

package remote

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/access"
	"proidentity/remote/agent"
	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/rdp"
	fake "proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/agent/through"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// Remote Desktop of a Windows Server with our agent, and of one behind another device, which has VNC, too: who
// may, the button, list, live view, End, recording, log and panel. What isn't there or allowed doesn't begin.
func TestDesktop(t *testing.T) {
	m, w, old := startAll(t), fake.New(), fake.New()
	m.runsAs("SRV-WIN", func(a *agent.Agent) {
		a.Can = func() papers.Can { return papers.Can{Desktop: true} }
		a.Desktop = func(context.Context, desk.Proof) (rdp.Windows, error) {
			return rdp.Windows{Dial: w.Dial, Leaf: w.Leaf, Sign: w.Sign, Pictures: &fake.Pictures{}}, nil
		}
	})
	own := &faketarget.Server{Shell: echoLines, Host: []ssh.Signer{faketarget.NewKey()}, User: "alice", Password: "secret"}
	m.runsAs("SRV-ONE", func(a *agent.Agent) {
		a.SSH, a.HostKeys = own.Dial, own.Host
		a.Through = func(server []netip.Addr) through.Dialer {
			d := through.New(server)
			d.Own = func() ([]netip.Addr, error) { return nil, nil }
			d.Connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
				switch to.String() {
				case "192.0.2.20:3389":
					return old.Dial(ctx)
				case "192.0.2.20:5900":
					here, there := net.Pipe()
					go func() { _, _ = io.WriteString(there, "RFB 003.008\n"); _, _ = io.Copy(io.Discard, there) }()
					return here, nil
				}
				return nil, errors.New("connection refused")
			}
			return d
		}
	})
	m.windows("SRV-WIN")
	boss, carla, dora := m.boss(), m.newcomer("u3"), m.newcomer("u4")
	m.lets(carla, false, text.SessionDesktop)
	m.lets(dora, false, text.SessionTerminal, text.SessionScreen, text.SessionWeb)
	_, found, err := boss.Reach(t.Context(), m.find(boss, "SRV-ONE"), text.AccessTarget{Name: "OLD-SRV", Group: boss.List.Groups[0].ID, Address: "192.0.2.20", RDP: 3389, VNC: 5900}, true)
	check(t, err)
	if found.RDP == nil || found.RDP.Certificate != old.Certificate() || !found.VNC {
		t.Errorf("found %+v", found)
	}
	if l := m.lastLog(accessChanged); l != "was found at 192.0.2.20: Remote Desktop, VNC" {
		t.Error(l)
	}
	m.until("the server says what it can do", func() bool {
		return m.c.device(func(d *device) bool { return d.Name == "SRV-WIN" && d.can.Desktop }) != nil
	})
	if m.find(carla, "SRV-ONE").Desktop || !m.find(carla, "SRV-WIN").Desktop {
		t.Error("the button stands beside the wrong device")
	}
	for name, kinds := range map[string][]string{"SRV-ONE": {text.SessionDesktop, text.SessionVNC}, "SRV-WIN": {text.SessionVNC}, "OLD-SRV": {text.SessionWeb, text.SessionTerminal, "rdp"}} {
		for _, kind := range kinds {
			refused(t, papers.CodeInvalid, boss.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: m.find(boss, name).ID, Kind: kind}, nil))
		}
	}
	for name, code := range map[string]string{"SRV-WIN": papers.CodeNotAllowed, "OLD-SRV": papers.CodeNotFound} { // there is nothing for her on the second one, so it isn't there
		refused(t, code, dora.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: m.find(boss, name).ID, Kind: text.SessionDesktop}, nil))
	}
	for name, x := range map[string]struct{ kind, code string }{"SRV-WIN": {text.SessionDesktop, papers.CodeOldList}, "OLD-SRV": {text.SessionVNC, papers.CodeInvalid}} { // no right to copy, and never with VNC
		refused(t, x.code, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: m.find(boss, name).ID, Kind: x.kind, Abilities: []string{text.AbilityCopyTo}}, nil))
	}

	opens := func(name, kind string) (*reach.Session, chan error) {
		s, err := carla.Desktop(t.Context(), m.find(carla, name), kind, func([]string) {}, func() {})
		check(t, err)
		end := make(chan error, 1)
		go func() { end <- s.Run() }()
		if s.Target != nil {
			check(t, s.Picture(screen.Picture{Number: 1, Width: 8, Height: 8, First: true, Last: true, Data: []byte{1}}))
		}
		c, err := s.Desktop(t.Context())
		check(t, err)
		if kind == text.SessionVNC {
			_, err = io.ReadFull(c, make([]byte, 12))
			check(t, err)
			return s, end
		}
		certificate, err := s.Certificate(t.Context())
		check(t, err)
		x, err := fake.SignIn(c, *certificate, fake.User, fake.Password)
		check(t, err)
		go func() { _, _ = io.Copy(io.Discard, x.C) }()
		return s, end
	}
	for _, c := range []struct{ name, kind, words, through string }{
		{"SRV-WIN", text.SessionDesktop, "the remote desktop", ""},
		{"OLD-SRV", text.SessionDesktop, "the remote desktop", "SRV-ONE"},
		{"OLD-SRV", text.SessionVNC, "the VNC session", "SRV-ONE"},
	} {
		_, end := opens(c.name, c.kind)
		run := m.runs(boss, 1)[0]
		if run.Kind != c.kind || run.Device != c.name || run.Through != c.through || run.Username != "carla" {
			t.Errorf("%+v", run)
		}
		if l := m.lastLog(sessionApproved); !strings.HasPrefix(l, c.words+", approved with the security key ") {
			t.Error(l)
		}
		v, err := boss.Screen(t.Context(), m.find(boss, c.name), text.SessionWatch, &run.Session)
		check(t, err)
		if x, err := v.Receive(); err != nil {
			t.Error(err)
		} else if _, ok := x.(screen.State); !ok {
			t.Errorf("the live view begins with %+v", x)
		}
		check(t, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
		if e, ok := errors.AsType[*terminal.Ended](<-end); !ok || e.Why != terminal.WhyEnded || e.Detail != "somebody" {
			t.Error(e)
		}
		m.runs(boss, 0)
		if r := m.complete(boss, run.Session).Recordings[0]; r.Kind != c.kind || r.Device != c.name || r.Through != c.through {
			t.Errorf("%+v", r)
		}
		check(t, m.plays(boss, c.name, run.Session))
	}

	// Whoever loses the right loses the desktop at once.
	_, end := opens("SRV-WIN", text.SessionDesktop)
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName(carla.Person), Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionTerminal}}}
	}, nil))
	if e, ok := errors.AsType[*terminal.Ended](<-end); !ok || e.Why != terminal.WhyWithdrawn {
		t.Error(e)
	}
	for _, g := range m.c.panelRights().Groups {
		for _, r := range g.Rights {
			if want := r.Who == boss.List.People[0].Username; r.Desktop != want {
				t.Errorf("the panel shows %+v", r)
			}
		}
	}
}

// plays opens a recording and wants a picture in it.
func (m *machine) plays(a *client.App, name string, session text.ID) error {
	keys, err := a.KeysOf(m.find(a, name))
	if err != nil {
		return err
	}
	pictures := 0
	r, err := a.Play(m.t.Context(), keys, session, "a test", func(e recording.Event) error {
		if e.Kind == recording.Picture {
			pictures++
		}
		return nil
	})
	if err == nil && (!r.Complete || pictures == 0) {
		err = errors.New("nothing was recorded")
	}
	return err
}
