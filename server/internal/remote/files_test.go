//go:build linux && lab

package remote

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proidentity/remote/agent"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/text"
)

// Copying to a PC and back, with the real agent: a right of its own for each direction, a line in the
// log for each copy, and no name of a file anywhere on this server.
func TestFiles(t *testing.T) {
	m := startAll(t)
	desk := &fakedesk.Screen{Folder: t.TempDir()}
	m.runsAs("PC-ONE", func(a *agent.Agent) { a.Screen = desk.Open })
	m.windows("PC-ONE")
	boss, carla := m.boss(), m.newcomer("u3")
	m.lets(carla, false, text.SessionScreen, text.AbilityCopyTo)
	d := m.find(carla, "PC-ONE")

	// Another ability than the list gives, or one that a live view doesn't have.
	for kind, code := range map[string]string{text.SessionScreen: papers.CodeOldList, text.SessionScreenView: papers.CodeInvalid} {
		refused(t, code, carla.Call("POST", "/v1/app/sessions", papers.AskSession{Agent: d.ID, Kind: kind, Abilities: []string{text.AbilityCopyFrom}}, nil))
	}
	s, err := carla.Screen(t.Context(), d, text.SessionScreen, nil)
	check(t, err)
	app := s.Files()
	open := make(chan struct{})
	go func() {
		defer app.Close()
		for first := true; ; {
			v, err := s.Receive()
			if err != nil {
				return
			}
			if p, ok := v.(screen.Picture); ok && p.Last {
				_ = s.Seen(p.Number)
				if first {
					close(open)
				}
				first = false
			}
		}
	}()
	<-open
	if l := m.logs(sessionApproved); !strings.HasPrefix(l, "carla|PC-CARLA|PC-ONE|the screen session with copying files to the device, approved with the security key ") {
		t.Error(l)
	}
	name := filepath.Join(t.TempDir(), "salaries.xlsx")
	check(t, os.WriteFile(name, bytes.Repeat([]byte("secret"), 1000), 0o600))
	put := func() error {
		from, err := files.Choose([]string{name})
		check(t, err)
		defer from.Close()
		_, err = app.Put(t.Context(), files.Copy{Key: papers.NewID()}, files.Put{}, from)
		return err
	}
	m.people.change(func() { m.people.noLog = true })
	if put() == nil || desk.Files() != nil {
		t.Error("copied without a line in the log")
	}
	m.people.change(func() { m.people.noLog = false })
	check(t, put())
	if l := m.logs(filesCopied); l != "carla|PC-CARLA|PC-ONE|files and folders: 1, 6.0 KB, to the device" {
		t.Error(l)
	}

	// The device was broken into, and wants more than was approved.
	run := m.runs(boss, 1)[0].Session
	here := m.c.device(func(o *device) bool { return o.Name == "PC-ONE" })
	for what, c := range map[string]papers.Copying{"the other direction": {Session: run}, "another session": {Session: papers.NewID(), To: true}} {
		b, err := json.Marshal(c)
		check(t, err)
		if code := m.says(here, "POST", "/v1/agent/files", b); code != http.StatusForbidden {
			t.Error(what, code)
		}
	}
	b, err := json.Marshal(papers.Copying{Session: run, To: true})
	check(t, err)
	if code := m.says(&device{ID: text.ID{9}}, "POST", "/v1/agent/files", b); code != http.StatusForbidden {
		t.Error("the session of another device:", code)
	}

	// When the right goes, the session ends, although seeing the screen is still allowed.
	check(t, boss.Change(t.Context(), func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: "person:" + carla.Person, Group: boss.List.Groups[0].ID, Kinds: []string{text.SessionScreen}}}
	}, nil))
	m.runs(boss, 0)

	// The recording has all about the file, and opens from its index.
	m.complete(boss, run)
	keys, err := text.Read[text.KeyAgent](d.Keys)
	check(t, err)
	r, err := boss.Recording(t.Context(), keys, run, "a test")
	check(t, err)
	var facts []files.Fact
	for _, e := range r.Marks {
		if e.Kind == recording.File {
			f, err := files.ReadFact(e.Data)
			check(t, err)
			facts = append(facts, f)
		}
	}
	if !r.Complete || len(facts) != 2 || facts[1].Path != "salaries.xlsx" || facts[1].Size != 6000 || !facts[1].Over || facts[1].Sum == [32]byte{} {
		t.Errorf("%+v %+v", r.Report, facts)
	}
	pictures := 0
	check(t, r.From(t.Context(), 0, func(e recording.Event) error {
		if e.Kind == recording.Picture {
			pictures++
		}
		return nil
	}))
	if pictures == 0 {
		t.Error("no pictures")
	}
	x, _ := m.c.recordings.about(run)
	path := "/v1/app/recordings/" + run.String()
	for _, q := range []string{"?at=0&size=0", "?at=0", "?size=10", "?at=-1&size=10", fmt.Sprintf("?at=0&size=%d", recording.MaxLoad+1), fmt.Sprintf("?at=1&size=%d", x.Size)} {
		refused(t, papers.CodeInvalid, boss.Call("GET", path+q, nil, nil))
	}
	refused(t, papers.CodeNotAllowed, carla.Call("GET", path+"/index", nil, nil))

	check(t, filepath.WalkDir(m.host().State, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if bytes.Contains(b, []byte("salaries")) || bytes.Contains(b, []byte("secretsecret")) {
			t.Error("can be read on the server:", path)
		}
		return err
	}))
	m.people.mu.Lock()
	defer m.people.mu.Unlock()
	for _, e := range m.people.log {
		if strings.Contains(fmt.Sprint(e), "salaries") {
			t.Errorf("the log names the file: %+v", e)
		}
	}
}

// The index of a recording is made anew if it is lost, or if a crash has left half of it.
func (m *machine) indexIsRight(id text.ID) {
	m.t.Helper()
	r := m.c.recordings
	x := r.of(id)
	x.mu.Lock()
	defer x.mu.Unlock()
	read := func() []byte {
		check(m.t, r.indexed(x))
		b, err := os.ReadFile(r.index(id))
		check(m.t, err)
		return b[:x.Index]
	}
	want := read()
	for what, spoil := range map[string]func() error{
		"missing":  func() error { return os.Remove(r.index(id)) },
		"cut":      func() error { return os.Truncate(r.index(id), x.Index/2) },
		"from old": func() error { x.Index = 0; return nil },
	} {
		check(m.t, spoil())
		if !bytes.Equal(read(), want) {
			m.t.Error("the index isn't made anew:", what)
		}
	}
	all, err := os.ReadFile(r.pieces(id))
	check(m.t, err)
	var index []byte
	for in := bytes.NewReader(all[:x.Size]); ; {
		p, err := recording.ReadPiece(in)
		if err != nil {
			break
		}
		e, err := recording.IndexEntry(p)
		check(m.t, errors.Join(err))
		index = append(index, e...)
	}
	if !bytes.Equal(index, want) {
		m.t.Error("the index doesn't fit the pieces")
	}
}
