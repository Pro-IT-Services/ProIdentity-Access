package remote

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/relsig"
	"proidentity/remote/text"
	"proidentity/remote/update"
	"proidentity/remote/update/updatetest"
)

// What the stand-in gives out, and what it says about versions.
type gives struct {
	folder     string // of the released files
	version    string
	installers []papers.Installer
	own        *papers.Own
	updates    papers.Updates
	set        []papers.SetUpdates
}

// release puts one into the stand-in, signed with test keys. They count only in these tests.
func (s *standIn) release(version, oldest string, contents map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents.folder, s.agents.version = updatetest.Folder(s.t, version, oldest, contents), version
}

// signs is what this stand-in shows as its release.
func (g gives) signs() papers.Released {
	read := func(name string) []byte { return must(os.ReadFile(filepath.Join(g.folder, name))) }
	return papers.Released{Release: read(update.FileText), Signatures: read(update.FileSignatures)}
}

func (s *standIn) testKeys() {
	k := updatetest.Keys(s.t)
	releaseKeys = func() *relsig.Keys { c := *k; return &c }
}

// openCalls are those for everybody, and the one for whoever is signed in.
func (s *standIn) openCalls(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/remote/agent/release", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.agents.folder == "" {
			refuse(w, 409, papers.CodeNoAgents)
			return
		}
		answer(w, s.agents.signs())
	})
	m.HandleFunc("GET /api/v1/remote/agent/program", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		http.ServeFile(w, r, filepath.Join(s.agents.folder, "agent-"+s.agents.version+"-"+filepath.Base(r.FormValue("system"))))
	})
	m.HandleFunc("GET /api/v1/remote/own", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.agents.own == nil {
			refuse(w, 404, papers.CodeNotFound)
			return
		}
		answer(w, s.agents.own)
	})
}

func (s *standIn) manyCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	call("GET /v1/app/installers", func(w http.ResponseWriter, _ *http.Request, _ appOf) { answer(w, s.agents.installers) })
	call("POST /v1/app/installers", func(w http.ResponseWriter, r *http.Request, a appOf) {
		var n papers.NewInstaller
		_ = json.NewDecoder(r.Body).Decode(&n)
		code := papers.NewJoinCode()
		i := papers.Installer{ID: papers.JoinID(code), Code: code, Group: n.Group, By: a.Username, Made: time.Now().Unix(), Until: time.Now().Add(time.Duration(n.Days) * 24 * time.Hour).Unix(), Computers: n.Computers, Own: n.Own, Outside: n.Outside}
		s.agents.installers = append([]papers.Installer{i}, s.agents.installers...)
		answer(w, i)
	})
	call("POST /v1/app/installers/{id}/stop", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		for n, i := range s.agents.installers {
			if i.ID.String() == r.PathValue("id") {
				s.agents.installers[n].Stopped = true
			}
		}
		w.WriteHeader(204)
	})
	call("POST /v1/app/permit", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		var p text.Signed
		if json.NewDecoder(r.Body).Decode(&p) != nil {
			refuse(w, 409, papers.CodePermit)
			return
		}
		s.Status.Permit = &p
		w.WriteHeader(204)
	})
	call("GET /v1/app/outside", func(w http.ResponseWriter, _ *http.Request, _ appOf) { answer(w, s.outside) })
	call("GET /v1/app/updates", func(w http.ResponseWriter, _ *http.Request, _ appOf) {
		out := s.agents.updates
		if s.agents.folder != "" {
			x := s.agents.signs()
			out.Release, out.Signatures, out.Version = x.Release, x.Signatures, s.agents.version
		}
		answer(w, out)
	})
	call("POST /v1/app/updates", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		var x papers.SetUpdates
		_ = json.NewDecoder(r.Body).Decode(&x)
		s.agents.set = append(s.agents.set, x)
		w.WriteHeader(204)
	})
}

// comes is a computer that asks with an installer.
func (s *standIn) comes(name, user, address, code string, group text.ID, change func(*text.QuestionJoin)) *device {
	w, keys := s.agent()
	sum := must(text.Sum(keys))
	d := &device{way: w, keys: keys, disk: newDisk(s.t), Device: papers.Device{ID: w.Self.ID, Computer: name, System: "windows-amd64", Version: "Windows 11 Pro 25H2", Connected: true, Keys: must(text.Bytes(keys))}}
	q := text.QuestionJoin{QuestionHead: text.QuestionHead{MainKey: s.Working.MainKey, Keys: sum, Random: text.Random{1}}, Public: keys.Keys, HPKE: keys.HPKE, WireGuard: keys.WireGuard,
		Installer: papers.JoinID(code), CodeProof: papers.CodeProof(papers.CodeKey(code), sum), Computer: name, System: d.System, SystemVersion: d.Version, AgentVersion: "0.9.3", Way: "internal", Group: &group}
	if user != "" {
		q.User = &user
	}
	if change != nil {
		change(&q)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.joining = append(s.joining, papers.WaitingDevice{Question: must(w.Key.Sign(q)), Address: address, Asked: time.Now().Unix()})
	s.devices = append(s.devices, d)
	return d
}

// signsVersion is a device's own list, with the version of its agent.
func (s *standIn) signsVersion(d *device, version string, made time.Time, back *text.WentBack) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[d.ID] = must(d.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: d.ID, Made: uint64(made.Unix()), Number: s.number(), Version: version, Back: back, Access: s.list.Number, Step: s.list.Hash}))
}

var unixLine = regexp.MustCompile(`printf '%s\\n' (\S+) \| sudo sh -c "\$s" sh (\S+) -( scanner)?;`)

// wordsOf are address and code in a line.
func wordsOf(line string) (address, code string) {
	if m := unixLine.FindStringSubmatch(line); m != nil {
		return m[2], m[1]
	}
	words := strings.Fields(strings.TrimSuffix(line, `"`))
	return words[len(words)-2], words[len(words)-1]
}
