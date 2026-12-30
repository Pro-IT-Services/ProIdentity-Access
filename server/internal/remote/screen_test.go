//go:build linux && lab

package remote

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proidentity/remote/agent"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/cmd/lab/client"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
	"proidentity/remote/update/updatetest"
)

// The screen of a PC, with the real agent and a made-up screen: rights, list, log, live view, "End"
// and recording are those of a terminal. Whoever may only see gets nothing else.
func TestScreen(t *testing.T) {
	m := startAll(t)
	desk := &fakedesk.Screen{}
	m.runsAs("PC-ONE", func(a *agent.Agent) { a.Screen = desk.Open })
	m.windows("PC-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionScreenView)
	d := m.find(carla, "PC-ONE")
	open := func(a *client.App, kind string, watched *text.ID) (*screen.Session, error) {
		return a.Screen(t.Context(), d, kind, watched)
	}
	// until reads what comes until there is a whole picture, or the end.
	until := func(s *screen.Session) (ended *terminal.Ended) {
		t.Helper()
		for {
			v, err := s.Receive()
			if e, ok := errors.AsType[*terminal.Ended](err); ok {
				return e
			}
			check(t, err)
			if p, ok := v.(screen.Picture); ok && p.Last {
				check(t, s.Seen(p.Number))
				return nil
			}
		}
	}
	_, err := open(carla, text.SessionScreen, nil)
	refused(t, papers.CodeNotAllowed, err)
	_, err = open(carla, text.SessionTerminal, nil)
	refused(t, papers.CodeNotAllowed, err)

	s, err := open(carla, text.SessionScreenView, nil)
	check(t, err)
	if e := until(s); e != nil {
		t.Fatal(e)
	}
	run := m.runs(boss, 1)[0]
	if run.Kind != text.SessionScreenView || run.Username != "carla" || run.Device != "PC-ONE" {
		t.Errorf("%+v", run)
	}
	if l := m.logs(sessionApproved); !strings.HasPrefix(l, "carla|PC-CARLA|PC-ONE|the screen session (only sees), approved with the security key ") {
		t.Error(l)
	}
	w, err := open(boss, text.SessionWatch, &run.Session)
	check(t, err)
	if e := until(w); e != nil {
		t.Fatal(e)
	}
	check(t, boss.Call("POST", "/v1/app/sessions/"+run.Session.String()+"/end", nil, nil))
	for e := until(s); ; e = until(s) {
		if e != nil {
			if e.Why != terminal.WhyEnded || e.Detail != "somebody" {
				t.Error(e)
			}
			break
		}
	}
	all := m.complete(boss, run.Session)
	if r := all.Recordings[0]; r.Kind != text.SessionScreenView {
		t.Errorf("%+v", r)
	}
	keys, err := text.Read[text.KeyAgent](d.Keys)
	check(t, err)
	pictures := 0
	r, err := boss.Play(t.Context(), keys, run.Session, "a test", func(e recording.Event) error {
		if e.Kind == recording.Picture {
			pictures++
		}
		return nil
	})
	check(t, err)
	if !r.Complete || pictures == 0 {
		t.Error(r, pictures)
	}
}

// What a new device loads: a Windows PC, a Linux device or a Mac.
func TestAgentForNewDevices(t *testing.T) {
	m := startAll(t)
	dir := m.gives("0.9.3", map[string][]byte{"windows-amd64": []byte("MZ"), "windows-amd64-rdphelper": []byte("MZ RDP"), "darwin-arm64": []byte("Mac"), "unix-setup": []byte("#!/bin/sh")})
	get := func(path string) (int, string) {
		r, err := http.Get(m.web(bernd) + path)
		check(t, err)
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		check(t, err)
		return r.StatusCode, string(b)
	}
	if code, b := get("/agent/program?system=windows-amd64"); code != http.StatusOK || b != "MZ" {
		t.Error(code, b)
	}
	if code, b := get("/agent/program?system=windows-amd64-rdphelper"); code != http.StatusOK || b != "MZ RDP" {
		t.Error(code, b)
	}
	if code, b := get("/agent/program?system=darwin-arm64"); code != http.StatusOK || b != "Mac" {
		t.Error(code, b)
	}
	if code, _ := get("/agent/program?system=../agent-windows-amd64.exe"); code != http.StatusNotFound {
		t.Error(code)
	}
	if code, b := get("/agent/install?system=windows"); code != http.StatusOK || !strings.Contains(b, "param([string]$Address") {
		t.Error(code, b)
	}
	if _, b := get("/agent/install"); b != "#!/bin/sh" {
		t.Error(b)
	}
	var r papers.Released
	check(t, client.Call(http.DefaultClient, "GET", m.web(bernd)+"/agent/release", nil, &r))
	if x, err := updatetest.Keys(t).CheckAgent(r.Release, string(r.Signatures)); err != nil || x.Version != "0.9.3" {
		t.Error(x, err)
	}
	// Somebody has put another program there. After the next start nothing is given out, and everybody hears of it.
	told := m.tells()
	check(t, os.WriteFile(filepath.Join(dir, "agent-0.9.3-darwin-arm64"), []byte("MAC"), 0o600))
	m.c.agents.pack = nil
	m.c.openAgents()
	for _, path := range []string{"/agent/program?system=darwin-arm64", "/agent/program?system=windows-amd64", "/agent/install", "/agent/release"} {
		if code, b := get(path); code != http.StatusConflict || !strings.Contains(b, papers.CodeNoAgents) {
			t.Error(path, code, b)
		}
	}
	if s := told.one(t, "This server has no agent"); !strings.Contains(s, "checksum") {
		t.Error(s)
	}
}
