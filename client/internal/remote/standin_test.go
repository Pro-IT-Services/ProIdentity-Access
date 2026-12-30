package remote

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"wg-client/internal/managed"

	"proidentity/remote/access"
	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/agent/rdp"
	"proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/agent/shell"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/recording"
	"proidentity/remote/securitykey"
	"proidentity/remote/sign"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

const (
	installation = "b1b2b3b4-0000-4000-8000-000000000001"
	password     = "correct horse battery staple"
	// The address as the person signed in with it. The stand-in itself answers elsewhere.
	address = "https://vpn.example.com"
)

// standIn is a server with its devices, as docs/internal/first-terminal.md says: the calls on
// port 443, Control behind the link, a relay, agents, and an SSH server on each device. The
// devices decide themselves about each connection, as real ones (access.Door).
type standIn struct {
	noRules   bool // a server from before 0.8.1
	oldAgents bool // the same for all agents
	tellsAll  bool // a hacked server asks everybody

	*waytest.Server
	t      testing.TB
	URL    string
	Status papers.Status
	Fail   string // code with which every session is refused
	No     bool   // no certificates for this person
	policy attest.Policy
	newKey func() securitykey.Token  // one more security key, of a maker that counts here
	people map[string]waytest.Person // with a software key, by username
	second *waytest.Person           // agrees to every change at once. nil: they wait

	Ask    func(*text.ApprovalConnection) // changes what somebody shall approve
	Sign   func(*text.TicketSession)      // changes a ticket before it is signed
	AskKey func(*text.ApprovalRegisterKey)
	Spoil  func([][]byte) [][]byte  // changes the pieces of a recording that somebody loads
	Load   func()                   // before a part of a recording goes out
	Stored func(*papers.Recordings) // changes the list of recordings

	PhoneFails papers.Error               // with it no phone is asked
	Registered func(*papers.WaitingPhone) // changes a phone that waits
	AddPhone   bool                       // it has a key for ProIdentity

	mu       sync.Mutex
	steps    []papers.Step
	list     *access.List
	locked   map[string][]papers.Locked // by user ID
	keys     map[string]papers.Bytes    // the recordings key
	asks     []papers.WaitingKey        // security keys
	proven   map[string]papers.Locked
	phones   map[string]*phone     // by username
	rings    map[string]*ringing   // by user ID
	waits    []papers.WaitingPhone // that nobody has confirmed yet
	rang     int                   // questions for a phone
	devices  []*device
	joins    map[text.ID]bool
	joining  []papers.WaitingDevice
	pc       *fakedesk.Screen  // of whoever runs the line for Windows
	hacked   func(*link.Conn)  // a device that does what it wants with a screen
	apps     map[text.ID]appOf // with a certificate that counts
	asked    int               // questions for certificates
	pending  map[text.ID]text.TicketSession
	open     map[text.ID]*running
	stores   map[text.ID]*store
	sessions map[text.ID]text.Signed // each device's own list
	numbers  uint64                  // of those that were signed
	oneTime  approval.OneTime
	overLink bool              // its link answers what apps ask on 443, as from 0.8.1 on
	webDown  atomic.Bool       // its web address leads nowhere any more
	setup    *papers.Private   // while nothing is set up
	before   func()            // happens before a step is taken, with mu held
	newer    uint64            // number of the list that a device knows
	noBox    bool              // it gives nobody what is locked for the recovery file
	targets  []*target         // devices without a program of ours
	net      map[string]string // what really answers at an address of their network
	names    map[string]string // its DNS

	codes    codes      // see codes_standin_test.go
	agents   gives      // see many_standin_test.go
	scanners []*scanner // see scan_standin_test.go
	outside  papers.Outside
	private  string   // of the private port, as the certificate names it. "": where the stand-in is
	tunnels  *tunnels // see outside_test.go. nil: the port for computers outside is closed

	// See waiting_standin_test.go.
	besides  map[uint64]papers.NewStep // what lies beside the changes that wait
	older    []olderKey
	recovery papers.Bytes
	connects map[text.ID]*connecting
	wanted   []papers.AskedLimited
	alerts   []papers.Alert
	old      bool          // like 0.8.0: everybody in the list hears of all devices
	NoNews   string        // code with which the calls for questions and alerts fail
	NoAsks   *papers.Error // to every new question

	// What a hacked server says: other devices than there are, other names of people, and to somebody other steps.
	lie   func([]papers.Device) []papers.Device
	whom  string // JSON of papers.People
	shows map[string][]papers.Step
}

// olderKey is an earlier recordings key, as the server keeps it.
type olderKey struct {
	papers.OlderKey
	people map[string]papers.Bytes
}

type appOf struct {
	who
	keys text.Hash
}

type who struct{ ID, Username, Computer string }

// whoIs: the token says it. Everybody else is anna, who has set up the server.
func whoIsAsking(r *http.Request) who {
	for _, name := range []string{"jana", "peter", "second"} {
		if strings.HasSuffix(r.Header.Get("Authorization"), name) {
			return who{"id-" + name, name, "PC-" + strings.ToUpper(name)}
		}
	}
	return who{"id-anna", "anna", "PC-1"}
}

type device struct {
	papers.Device
	access.Values
	way  way.Way
	keys text.KeyAgent
	ssh  *faketarget.Server
	desk *fakedesk.Screen    // on Windows
	rdp  *fakewindows.Server // its own Remote Desktop
	*disk
}

// store is a recording on the server.
type store struct {
	mu     sync.Mutex
	pieces [][]byte
	half   text.Random
	by     text.ID           // the device
	mark   *text.SeenSession // of the device, once it knows
	loaded int               // bytes that somebody has loaded
}

func (s *store) Begin(piece []byte, half text.Random) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pieces, s.half = [][]byte{piece}, half
	return nil
}

func (s *store) marks(m text.SeenSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mark = &m
}
func (s *store) Seen()              { s.marks(text.SeenSession{At: uint64(time.Now().Unix())}) }
func (s *store) Nothing(why string) { s.marks(text.SeenSession{Why: &why}) }

func (s *store) Piece(_ uint64, piece []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pieces = append(s.pieces, piece)
	return nil
}

func (s *store) all() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.pieces)
}

// running is a session that a device serves now.
type running struct {
	papers.Ticket
	device *device
	target *target // it is with this one, and device only reaches it
	since  time.Time
	end    context.CancelCauseFunc

	mu     sync.Mutex
	screen *shell.Screen // nil until its recording has begun
	cast   *desk.Cast    // the same for a session with pictures
	conn   net.Conn
	names  []string
}

// newStandIn is set up: anna may do everything, jana is in the list and may do nothing.
func newStandIn(t testing.TB) *standIn {
	s := emptyStandIn(t)
	a := s.Access(t)
	jana := a.Person(t, "jana")
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{jana.AccessPerson} }))
	s.newKey = func() securitykey.Token { return a.Person(t, "somebody").Token }
	s.policy, s.steps, s.list, s.second = a.Policy, a.Steps, &a.List, &a.Second
	s.people["anna"], s.people["jana"], s.people["peter"], s.people["second"] = a.Admin, jana, a.Person(t, "peter"), a.Second
	s.locked["id-anna"], s.locked["id-jana"] = []papers.Locked{a.Setup.Locked}, []papers.Locked{jana.Locked}
	s.locked["id-second"] = []papers.Locked{a.Second.Locked}
	s.keys["id-anna"], s.recovery = a.Setup.Recordings, a.Setup.Recovery
	s.release("0.9.3", "0.0.0", nil)
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse, papers.PermissionList, papers.PermissionEnd}, Server: &s.Server.Server}
	s.verified(t, "example.com")
	return s
}

func emptyStandIn(t testing.TB) *standIn {
	s := &standIn{Server: waytest.New(t), t: t, people: map[string]waytest.Person{}, phones: map[string]*phone{}, rings: map[string]*ringing{}, locked: map[string][]papers.Locked{}, keys: map[string]papers.Bytes{}, joins: map[text.ID]bool{},
		apps: map[text.ID]appOf{}, net: map[string]string{}, names: map[string]string{}, pending: map[text.ID]text.TicketSession{}, besides: map[uint64]papers.NewStep{}, connects: map[text.ID]*connecting{}, open: map[text.ID]*running{}, stores: map[text.ID]*store{}, sessions: map[text.ID]text.Signed{}}
	s.Control = s.control
	s.testKeys()
	calls := s.web()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.webDown.Load() {
			panic(http.ErrAbortHandler)
		}
		calls.ServeHTTP(w, r)
	}))
	t.Cleanup(web.Close)
	s.URL = web.URL
	s.Status = papers.Status{State: papers.StateSetup}
	return s
}

func (s *standIn) add(name, computer, version string, connected bool) *device {
	w, keys := s.agent()
	d := &device{way: w, keys: keys, disk: newDisk(s.t), ssh: &faketarget.Server{Host: []ssh.Signer{faketarget.NewKey()}, User: "root", Password: password, Shell: smallShell(computer)}}
	d.Device = papers.Device{ID: w.Self.ID, Name: name, Computer: computer, System: "linux-amd64", Version: version, Connected: connected,
		LastSeen: time.Now().Unix(), Keys: must(text.Bytes(keys))}
	entry := text.AccessDevice{KeyAgent: keys, Name: name, Group: s.list.Groups[0].ID, Compared: true}
	d.Entry = must(text.Bytes(entry))
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{must(access.HashOf(entry))} })
	s.mu.Lock()
	s.devices = append(s.devices, d)
	s.mu.Unlock()
	return d
}

// addPC is a Windows PC with a made-up screen.
func (s *standIn) addPC(name string, screen *fakedesk.Screen) *device {
	d := s.add(name, "pc01", "Windows 11 Pro 25H2", true)
	s.mu.Lock()
	defer s.mu.Unlock()
	d.System, d.desk = "windows-amd64", screen
	return d
}

// step is confirmed by somebody whose app isn't in the test.
func (s *standIn) step(by waytest.Person, change func(*text.ApprovalAccess)) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.list.Change(uint64(time.Now().Unix()))
	change(&c)
	c.Waits = s.list.Needs(c) > 1
	yes := by.Sign(s.t, c)
	if err := s.next(papers.Step{Text: must(text.Bytes(c)), By: &yes}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *standIn) next(step papers.Step) error {
	l, _, err := access.Next(s.Server.Server.MainKey, s.list, step)
	if err != nil {
		return err
	}
	s.list, s.steps = &l, append(s.steps, step)
	if n := len(l.Waiting); s.second == nil || n == 0 || l.Waiting[n-1].Change.Number != l.Number {
		return nil
	}
	c := l.Answer(l.Number, true, l.Made)
	yes := s.second.Sign(s.t, c)
	return s.next(papers.Step{Text: must(text.Bytes(c)), By: &yes})
}

// may gives somebody other rights on the first group.
func (s *standIn) may(username string, kinds ...string) {
	s.t.Helper()
	s.step(s.people["anna"], func(c *text.ApprovalAccess) {
		c.Grants = []text.AccessGrant{{Who: access.PersonName("id-" + username), Group: s.list.Groups[0].ID, Kinds: kinds}}
	})
}

// asksToJoin is a new device that somebody runs the line on.
func (s *standIn) asksToJoin(line, computer string) (code string, err error) {
	at, lineCode := wordsOf(line)
	settings, err := papers.JoinSettings(at, lineCode, s.Server.Server)
	if err != nil {
		return "", err
	}
	w, keys := s.agent()
	d := &device{way: w, keys: keys, disk: newDisk(s.t), ssh: &faketarget.Server{Host: []ssh.Signer{faketarget.NewKey()}, User: "root", Password: password, Shell: smallShell(computer)},
		Device: papers.Device{ID: w.Self.ID, Computer: computer, System: "linux-amd64", Version: "Debian GNU/Linux 13 (trixie)", Connected: true, Keys: must(text.Bytes(keys))}}
	if strings.HasPrefix(line, "[Net.") {
		d.System, d.Version, d.desk = "windows-amd64", "Windows 11 Pro 25H2", s.pc
	}
	sum := must(text.Sum(keys))
	q := text.QuestionJoin{QuestionHead: text.QuestionHead{MainKey: s.Working.MainKey, Keys: sum, Random: text.Random{1}}, Public: keys.Keys, HPKE: keys.HPKE, WireGuard: keys.WireGuard,
		Installer: settings.Installer, CodeProof: papers.CodeProof(papers.CodeKey(settings.JoinCode), sum), Computer: computer, System: d.System, SystemVersion: d.Version, AgentVersion: "0", Way: "internal", Scanner: strings.Contains(line, " - scanner")}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.joins[settings.Installer] {
		return "", errors.New(papers.CodeInvalid)
	}
	delete(s.joins, settings.Installer)
	s.joining = append(s.joining, papers.WaitingDevice{Question: must(w.Key.Sign(q)), Address: "192.0.2.7", Asked: time.Now().Unix()})
	s.devices = append(s.devices, d)
	return text.ShortCode(sum), nil
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func answer(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func refuse(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	answer(w, papers.Error{Code: code, Error: "refused by the stand-in"})
}

func got[T any](w http.ResponseWriter, r *http.Request) (v T, ok bool) {
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		refuse(w, 400, papers.CodeInvalid)
		return v, false
	}
	return v, true
}

func (s *standIn) registration(w who) text.ApprovalRegisterKey {
	v := must(s.oneTime.Open(func(once text.OneTimeValue) text.ApprovalRegisterKey {
		return text.ApprovalRegisterKey{Server: s.Private.Server, Person: w.ID, Username: w.Username, OneTimeValue: once}
	}))
	if s.AskKey != nil {
		s.AskKey(&v)
	}
	return v
}

func (s *standIn) web() *http.ServeMux {
	m := http.NewServeMux()
	s.openCalls(m)
	m.HandleFunc("GET /api/v1/remote/computer", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if i := s.codes.invites[whoIsAsking(r).ID]; i != nil {
			answer(w, papers.Invitation{Proof: i})
			return
		}
		refuse(w, 404, papers.CodeNotFound)
	})
	m.HandleFunc("GET /api/v1/remote/status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		answer(w, s.Status)
	})
	m.HandleFunc("GET /api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		x := whoIsAsking(r)
		answer(w, map[string]any{"id": x.ID, "username": x.Username, "first_name": "", "last_name": "", "is_admin": x.Username != "peter"})
	})
	m.HandleFunc("POST /api/v1/remote/setup/ask", func(w http.ResponseWriter, r *http.Request) {
		q, ok := got[papers.SetupAsk](w, r)
		if !ok {
			return
		}
		private, paper, err := papers.NewPrivate(must(text.FingerprintOf(q.MainKey)), papers.NewID(), 1, text.WireGuardKey{1}, time.Now())
		if err != nil {
			s.t.Error(err)
		}
		s.setup, s.Private = &private, private
		answer(w, papers.SetupAsked{Paper: must(text.Bytes(paper)), Register: must(text.Bytes(s.registration(whoIsAsking(r))))})
	})
	m.HandleFunc("POST /api/v1/remote/setup", func(w http.ResponseWriter, r *http.Request) {
		q, ok := got[papers.Setup](w, r)
		if !ok {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		l, _, err := access.Next(q.MainKey, nil, q.First)
		if err != nil {
			refuse(w, 400, papers.CodeInvalid)
			return
		}
		s.Server.Server = papers.Server{MainKey: q.MainKey, Papers: []text.Signed{q.Paper}}
		s.Working = must(s.Server.Server.Working())
		s.RelaySide = s.side(link.Identity{Role: link.Relay, ID: s.Working.List.Relay}, must(s.Private.Relay.Key()))
		s.ControlSide = s.side(link.Identity{Role: link.Control, ID: s.Working.List.Control}, must(s.Private.Control.Key()))
		s.list, s.steps, s.setup = &l, []papers.Step{q.First}, nil
		s.locked[l.People[0].ID], s.keys[l.People[0].ID], s.recovery = []papers.Locked{q.Locked}, q.Recordings, q.Recovery
		s.Status = papers.Status{State: papers.StateConfirm}
		w.WriteHeader(204)
	})
	m.HandleFunc("POST /api/v1/remote/app/certificate", func(w http.ResponseWriter, r *http.Request) {
		signed, ok := got[text.Signed](w, r)
		if !ok {
			return
		}
		q, keys, err := papers.OpenAppCertificate(s.Working.MainKey, signed)
		who := whoIsAsking(r)
		if err != nil || q.Person != who.ID || q.Installation != installation {
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		s.mu.Lock()
		s.asked++
		no := s.No
		s.mu.Unlock()
		if no {
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		id := papers.NewID()
		pq, classic, err := must(s.Private.AuthorityOf(s.Working)).Issue(link.Identity{Role: link.App, ID: id}, who.Computer, q.Public, time.Now())
		if err != nil {
			s.t.Error(err)
		}
		s.mu.Lock()
		s.apps[id] = appOf{who, keys}
		s.mu.Unlock()
		a := text.AnswerAppCertificate{AnswerHead: text.AnswerHead{MainKey: s.Working.MainKey, Keys: keys, Random: q.Random, Time: uint64(time.Now().Unix()), Result: "ok"},
			Granted: &text.Certificates{PQ: pq, Classic: classic, Relay: s.Working.List.Relay, Control: s.Working.List.Control, Addresses: []string{cmp.Or(s.private, s.Address)}}}
		answer(w, must(must(s.Private.Settings.Key()).Sign(a)))
	})
	m.HandleFunc("POST /api/v1/remote/app/tunnel", s.askTunnel)
	return m
}

// agent is a new device with its keys, also after another set-up.
func (s *standIn) agent() (way.Way, text.KeyAgent) {
	k := must(sign.NewKey())
	c := s.side(link.Identity{Role: link.Agent, ID: papers.NewID()}, k)
	keys := text.KeyAgent{MainKey: s.Working.MainKey, Keys: must(k.Public()), HPKE: lock.Public(must(lock.NewKey()))}
	rand.Read(keys.WireGuard[:])
	return must(way.New(s.Working, k, text.Certificates{PQ: c.PQ, Classic: c.Classic, Relay: s.Working.List.Relay, Control: s.Working.List.Control, Addresses: []string{s.Address}})), keys
}

// side is what relay and Control prove themselves with after another set-up.
func (s *standIn) side(id link.Identity, k sign.Key) link.Config {
	pq, classic, err := must(s.Private.AuthorityOf(s.Working)).Issue(id, "", must(k.Public()), time.Now())
	if err != nil {
		panic(err)
	}
	return link.Config{Self: id, PQ: pq, Classic: classic, Key: k, Trust: s.Working.Trust}
}

func (s *standIn) control(who link.Identity) http.Handler {
	m := http.NewServeMux()
	call := func(pattern string, f func(http.ResponseWriter, *http.Request, appOf)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			a, ok := s.apps[who.ID]
			if !ok {
				refuse(w, 403, papers.CodeNotAllowed)
				return
			}
			f(w, r, a)
		})
	}
	s.accessCalls(call)
	s.phoneCalls(call)
	s.targetCalls(call)
	s.waitingCalls(call)
	s.manyCalls(call)
	s.codeCalls(call)
	s.scanCalls(call)
	if s.overLink {
		web := s.web()
		for path, to := range map[string]string{"GET /v1/app/status": "/remote/status", "POST /v1/app/certificate": "/remote/app/certificate", "GET /v1/app/release": "/remote/agent/release", "GET /v1/app/program": "/remote/agent/program"} {
			m.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
				s.mu.Lock()
				r.Header.Set("Authorization", s.apps[who.ID].Username)
				s.mu.Unlock()
				r.URL.Path = "/api/v1" + to
				web.ServeHTTP(w, r)
			})
		}
	}
	call("GET /v1/app/devices", func(w http.ResponseWriter, _ *http.Request, a appOf) {
		list := []papers.Device{}
		for _, d := range s.devices {
			if _, in := s.list.Person(a.ID); in && d.Entry != nil {
				list = append(list, d.Device)
			}
		}
		if list = s.withTargets(list, a.ID); !s.old {
			list = s.onlyOwn(list, a.ID)
		}
		if s.lie != nil {
			list = s.lie(list)
		}
		answer(w, list)
	})
	call("GET /v1/app/sessions", func(w http.ResponseWriter, _ *http.Request, _ appOf) { answer(w, s.running()) })
	call("POST /v1/app/sessions/{id}/end", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if id := must(text.ParseID(r.PathValue("id"))); s.connects[id] != nil && s.connects[id].person == a.ID {
			delete(s.connects, id)
			delete(s.pending, id)
		}
		for id, x := range s.open {
			if id.String() == r.PathValue("id") {
				x.end(&terminal.Ended{Why: terminal.WhyEnded, Detail: a.Username})
				w.WriteHeader(204)
				return
			}
		}
		refuse(w, 404, papers.CodeNotFound)
	})
	s.recordingCalls(call)
	call("POST /v1/app/sessions", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, ok := got[papers.AskSession](w, r)
		if !ok {
			return
		}
		watched := s.open[q.Watch]
		if q.Kind == text.SessionWatch {
			if watched == nil {
				refuse(w, 404, papers.CodeNotFound)
				return
			}
			q.Agent = watched.Agent
		}
		var behind *target
		if watched != nil {
			behind = watched.target
		} else if behind = s.targetByID(q.Agent); behind != nil {
			q.Agent = s.between(behind).ID
		}
		for _, d := range s.devices {
			switch {
			case d.ID != q.Agent:
				continue
			case s.Fail != "":
				refuse(w, 409, s.Fail)
				return
			case !d.Connected:
				refuse(w, 409, papers.CodeNotConnected)
				return
			}
			now, session := uint64(time.Now().Unix()), papers.NewID()
			t := text.TicketSession{MainKey: s.Working.MainKey, List: s.Working.List.Number, Session: session, AgentValue: d.Give(session), Agent: d.ID, AgentKeys: must(text.Sum(d.keys)), Device: d.Name,
				App: who.ID, AppKeys: a.keys, Computer: a.Computer, Person: a.ID, Username: a.Username, Kind: q.Kind, Abilities: q.Abilities, Access: s.list.Number, Asked: now, Until: now + 3600}
			if watched != nil {
				t.Watched = &q.Watch
			}
			if q.Why != "" {
				t.Why = &q.Why
			}
			if behind != nil {
				t.Target = behind.is(s).Named()
			}
			s.pending[session] = t
			v := access.Connection(t)
			if s.Ask != nil {
				s.Ask(&v)
			}
			answer(w, papers.Asked{Text: must(text.Bytes(v))})
			return
		}
		refuse(w, 404, papers.CodeNotFound)
	})
	var approved func(http.ResponseWriter, text.ID, papers.Approval)
	approved = func(w http.ResponseWriter, id text.ID, a papers.Approval) {
		t, ok := s.pending[id]
		if !ok {
			refuse(w, 404, papers.CodeNotFound)
			return
		}
		d := s.byID(t.Agent)
		t.Made = uint64(time.Now().Unix())
		if s.waitsForOthers(w, id, t, a) {
			return
		}
		delete(s.pending, id)
		var others []papers.Approval
		if c := s.connects[id]; c != nil {
			others = c.others
		}
		if s.Sign != nil {
			s.Sign(&t)
		}
		signed := s.signed(t)
		// The device decides, whatever the server does.
		steps := access.Door{Policy: s.policy, Working: s.Working, Self: d.ID, List: *s.list, Device: must(s.list.Device(d.Entry)), Targets: s.behind(d)}
		o, err := steps.Open(&d.Values, id, signed, a, others...)
		if err != nil {
			s.t.Log("the device refuses:", err)
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		if t.Watched != nil {
			go d.watch(o.Ticket, s.open[*t.Watched], o.By.Username)
		} else {
			go s.serve(d, o.Ticket, o.Target, s.list.ForRecording())
		}
		answer(w, papers.Granted{Ticket: signed})
	}
	call("POST /v1/app/sessions/{id}/approval", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		if a, ok := got[papers.Approval](w, r); ok && s.codeCounts(w, r, &a) {
			approved(w, must(text.ParseID(r.PathValue("id"))), a)
		}
	})
	call("POST /v1/app/sessions/{id}/phone", func(w http.ResponseWriter, r *http.Request, a appOf) {
		id := must(text.ParseID(r.PathValue("id")))
		s.ring(w, a, id.String(), must(s.list.OnPhone(a.ID, access.Connection(s.pending[id]))), func(w http.ResponseWriter, yes papers.Approval) { approved(w, id, yes) })
	})
	call("GET /v1/app/sessions/{id}/approval", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if c := s.connects[must(text.ParseID(r.PathValue("id")))]; c != nil {
			approved(w, must(text.ParseID(r.PathValue("id"))), c.approval)
			return
		}
		s.rung(w, a, r.PathValue("id"))
	})
	return m
}

// onlyOwn is what the real server gives (Control.devices).
func (s *standIn) onlyOwn(all []papers.Device, person string) (list []papers.Device) {
	me, _ := s.list.Person(person)
	reaches := map[text.ID]bool{}
	for _, d := range slices.Backward(all) { // the targets stand behind the devices that reach them
		var target *access.Target
		e, err := s.list.Device(d.Entry)
		at, _ := access.PlaceOf(e)
		if d.Through != (text.ID{}) {
			var t access.Target
			t, err = s.list.Target(d.Entry, d.Found)
			at, target = t.Place(), &t
		}
		if err != nil { // a hacked server: nobody has confirmed it so
			list = append(list, d)
			continue
		}
		switch {
		case me.Manages || s.list.Sees(person, at, d.System, target):
			reaches[d.Through], d.Rules = true, !s.oldAgents
		case me.Recordings || reaches[d.ID]:
			d = papers.Device{ID: d.ID, Name: d.Name, System: d.System, Connected: d.Connected, Entry: d.Entry, Through: d.Through}
		default:
			continue
		}
		list = append(list, d)
	}
	slices.Reverse(list)
	return list
}

func (s *standIn) signed(t text.TicketSession) text.Signed {
	return must(must(s.Private.Tickets.Key()).Sign(t))
}

func (s *standIn) isKey(w papers.WaitingKey, k text.AccessKey) bool {
	waits, _, err := access.NewKey(s.policy, s.Private.Server, w.Person, w.Register, w.Object, w.HPKE)
	return err == nil && bytes.Equal(waits.Credential, k.Credential)
}

// accessCalls are those of the access list, security keys and new devices.
func (s *standIn) accessCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	manages := func(a appOf) bool { p, _ := s.list.Person(a.ID); return p.Manages }
	listed := func(a appOf) bool { _, in := s.list.Person(a.ID); return in && !s.noBox }
	call("GET /v1/app/access", func(w http.ResponseWriter, r *http.Request, a appOf) {
		after, _ := strconv.Atoi(r.FormValue("after"))
		steps := s.steps
		if other, ok := s.shows[a.ID]; ok {
			steps = other
		}
		out := papers.Access{Steps: steps[min(after, len(steps)):], Locked: s.locked[a.ID], Recordings: s.keys[a.ID], Newer: s.newer, AddPhone: s.AddPhone, Rules: !s.noRules}
		if s.newer > 0 {
			out.NewerOn, out.NewerBy = "SRV-DB01", []string{"jana"}
		}
		for _, o := range s.older {
			k := papers.OlderKey{Key: o.Key}
			if p, _ := s.list.Person(a.ID); p.Recordings {
				k.Box, k.Mine = o.Box, o.people[a.ID]
			}
			if listed(a) {
				k.Recovery = o.Recovery
			}
			out.Older = append(out.Older, k)
		}
		if listed(a) {
			out.Recovery = s.recovery
		}
		if manages(a) {
			for _, n := range s.besides {
				out.Entries = slices.Concat(out.Entries, n.Devices, n.Targets)
			}
		}
		if s.codes.changed {
			out.NewCodes = []papers.NewCodes{{Person: "id-anna", Username: "anna", Code: text.ShortCode(text.Hash{5})}}
		}
		for _, k := range s.asks {
			if manages(a) || k.Person == a.ID {
				out.Waiting = append(out.Waiting, k)
			}
		}
		for _, p := range s.waits {
			if manages(a) || p.Person == a.ID {
				out.Phones = append(out.Phones, p)
			}
		}
		answer(w, out)
	})
	call("POST /v1/app/access", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if n, ok := got[papers.NewStep](w, r); ok && (s.withoutCode(n) || s.codeCounts(w, r, n.By)) {
			s.takes(w, n)
		}
	})
	call("POST /v1/app/keys/ask", func(w http.ResponseWriter, r *http.Request, a appOf) {
		answer(w, papers.Asked{Text: must(text.Bytes(s.registration(a.who)))})
	})
	call("POST /v1/app/keys", func(w http.ResponseWriter, r *http.Request, a appOf) {
		n, ok := got[papers.NewKey](w, r)
		if !ok {
			return
		}
		var k text.AccessKey
		var err error
		name := ""
		if n.Computer != nil {
			var c text.AccessComputer
			c, _, err = access.NewComputer(s.Private.Server, a.ID, n.Register, n.Computer, n.Secret, n.HPKE)
			id := must(approval.Computer{AccessComputer: c}.ID())
			name = string(id[:])
		} else {
			k, _, err = access.Proven(s.policy, s.Private.Server, a.ID, n)
			name = string(k.Credential)
		}
		if err == nil {
			err = s.oneTime.Use(must(text.Read[text.ApprovalRegisterKey](n.Register)))
		}
		if err != nil {
			s.t.Log("the security key is refused:", err)
			refuse(w, 400, papers.CodeInvalid)
			return
		}
		if s.proven == nil {
			s.proven = map[string]papers.Locked{}
		}
		s.proven[name] = n.Locked
		if n.Computer != nil {
			s.asks = append(s.asks, papers.WaitingKey{Person: a.ID, Username: a.Username, Computer: a.Computer, Asked: time.Now().Unix(), Register: n.Register, HPKE: n.HPKE,
				New: n.Computer, Secret: &n.Secret, Proof: n.Proof, Address: "192.0.2.7"})
			w.WriteHeader(204)
			return
		}
		// Like the real one, it can't know which of them is genuine.
		s.asks = append(slices.DeleteFunc(s.asks, func(w papers.WaitingKey) bool { return s.isKey(w, k) }),
			papers.WaitingKey{Person: a.ID, Username: a.Username, Computer: a.Computer, Asked: time.Now().Unix(), Register: n.Register, Object: n.Object, HPKE: n.HPKE})
		w.WriteHeader(204)
	})
	call("GET /v1/app/people", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if !manages(a) {
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		if s.whom != "" {
			_, _ = io.WriteString(w, s.whom)
			return
		}
		_, _ = io.WriteString(w, `{"people":[{"id":"id-anna","username":"anna"},{"id":"id-jana","username":"jana"},{"id":"id-peter","username":"peter","name":"Peter Novák"}],
			"roles":[{"id":"r1","name":"Technicians","people":["id-jana","id-peter"]}]}`)
	})
	call("POST /v1/app/people/{id}/invite", func(w http.ResponseWriter, r *http.Request, a appOf) { w.WriteHeader(204) })
	call("POST /v1/app/joins", func(w http.ResponseWriter, r *http.Request, a appOf) {
		if !manages(a) {
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		code := papers.NewJoinCode()
		s.joins[papers.JoinID(code)] = true
		answer(w, papers.Join{Code: code, Until: time.Now().Add(24 * time.Hour).Unix()})
	})
	call("GET /v1/app/waiting", func(w http.ResponseWriter, r *http.Request, a appOf) {
		answer(w, append([]papers.WaitingDevice{}, s.joining...))
	})
}

// takes is a step that somebody has confirmed.
func (s *standIn) takes(w http.ResponseWriter, n papers.NewStep) {
	if s.before != nil {
		s.before()
	}
	before := *s.list
	if !s.mayLetIn(n) {
		refuse(w, 403, papers.CodeNotAllowed)
		return
	}
	if err := s.next(n.Step); errors.Is(err, access.ErrGone) {
		refuse(w, 409, papers.CodeGone)
		return
	} else if errors.Is(err, access.ErrNotNext) {
		refuse(w, 409, papers.CodeOldList)
		return
	} else if err != nil {
		s.t.Log("the step is refused:", err)
		refuse(w, 403, papers.CodeNotAllowed)
		return
	}
	if n = s.counts(n); n.Text == nil && n.Whole == nil { // it waits
		w.WriteHeader(204)
		return
	}
	for _, b := range n.Devices {
		e := must(s.list.Device(b))
		for _, d := range s.devices {
			if d.keys == e.KeyAgent {
				d.Name, d.Entry = e.Name, b
			}
		}
		s.joining = slices.DeleteFunc(s.joining, func(x papers.WaitingDevice) bool {
			return must(text.Read[text.QuestionJoin](x.Question.Text)).Public == e.Keys
		})
	}
	s.newTargets(n.Targets)
	for _, p := range s.list.People {
		old, _ := before.Person(p.ID)
		if !s.phonesCame(old, p) {
			s.t.Error("a step with a phone that doesn't wait")
		}
		for _, k := range p.Keys {
			if !slices.ContainsFunc(old.Keys, func(o text.AccessKey) bool { return bytes.Equal(o.Credential, k.Credential) }) {
				l, waits := s.proven[string(k.Credential)]
				if !waits {
					s.t.Error("a step with a key that doesn't wait")
				}
				if old.HPKE == nil || *old.HPKE != *p.HPKE {
					s.locked[p.ID] = nil
				}
				s.locked[p.ID] = append(s.locked[p.ID], l)
			}
		}
		s.computersCame(old, p, n)
		s.asks = slices.DeleteFunc(s.asks, func(w papers.WaitingKey) bool {
			return slices.ContainsFunc(p.Keys, func(k text.AccessKey) bool { return s.isKey(w, k) })
		})
	}
	if was := before.Settings.Recordings; s.list.Settings.Recordings != was {
		s.older = append(s.older, olderKey{papers.OlderKey{Key: was[:], Recovery: s.recovery}, s.keys})
		s.keys = map[string]papers.Bytes{}
	}
	for _, o := range n.Older {
		s.older = append(s.older, olderKey{OlderKey: papers.OlderKey{Key: o.Key, Box: o.Box}})
	}
	for id, b := range n.Recordings {
		s.keys[id] = b
	}
	if n.Recovery != nil {
		s.recovery = n.Recovery
	}
	w.WriteHeader(204)
}

func (s *standIn) recordingCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	sees := func(pattern string, f func(http.ResponseWriter, *http.Request, appOf)) {
		call(pattern, func(w http.ResponseWriter, r *http.Request, a appOf) {
			if p, _ := s.list.Person(a.ID); !p.Recordings {
				refuse(w, 403, papers.CodeNotAllowed)
				return
			}
			f(w, r, a)
		})
	}
	sees("GET /v1/app/recordings", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		out := papers.Recordings{}
		for id, x := range s.stores {
			if v, ok := s.describe(id, x.all()); ok {
				out.Recordings = append(out.Recordings, v)
			}
		}
		for id, signed := range s.sessions {
			if d := s.byID(id); d != nil {
				marks := text.RecordingSeen{MainKey: s.Working.MainKey, Agent: id, Made: uint64(time.Now().Unix())}
				for session, x := range s.stores {
					x.mu.Lock()
					if x.by == id && x.mark != nil {
						x.mark.Session = session
						marks.Sessions = append(marks.Sessions, *x.mark)
					}
					x.mu.Unlock()
				}
				out.Sessions = append(out.Sessions, papers.DeviceSessions{Agent: id, Device: d.Name, Keys: d.Keys, Signed: signed, Seen: new(must(d.way.Key.Sign(marks)))})
			}
		}
		if s.Stored != nil {
			s.Stored(&out)
		}
		answer(w, out)
	})
	pieces := func(r *http.Request) (*store, [][]byte) {
		x := s.stores[must(text.ParseID(r.PathValue("session")))]
		if x == nil {
			return nil, nil
		}
		all := x.all()
		if s.Spoil != nil {
			for i := range all {
				all[i] = bytes.Clone(all[i])
			}
			all = s.Spoil(all)
		}
		return x, all
	}
	sees("GET /v1/app/recordings/{session}/index", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		x, all := pieces(r)
		if x == nil {
			refuse(w, 404, papers.CodeNotFound)
			return
		}
		for _, p := range all {
			_, _ = w.Write(must(recording.IndexEntry(p)))
		}
	})
	sees("GET /v1/app/recordings/{session}", func(w http.ResponseWriter, r *http.Request, _ appOf) {
		x, all := pieces(r)
		if x == nil {
			refuse(w, 404, papers.CodeNotFound)
			return
		}
		at, e1 := strconv.Atoi(r.FormValue("at"))
		size, e2 := strconv.Atoi(r.FormValue("size"))
		b := bytes.Join(all, nil)
		if errors.Join(e1, e2) != nil || size < 1 || size > recording.MaxLoad || at+size > len(b) {
			refuse(w, 400, papers.CodeInvalid)
			return
		}
		x.mu.Lock()
		x.loaded += size
		x.mu.Unlock()
		if s.Load != nil {
			s.Load()
		}
		_, _ = w.Write(b[at : at+size])
	})
	sees("POST /v1/app/recordings/ask", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, ok := got[papers.AskRecording](w, r)
		if !ok {
			return
		}
		answer(w, papers.Asked{Text: must(text.Bytes(must(s.oneTime.Open(func(once text.OneTimeValue) text.ApprovalOpenRecording {
			return text.ApprovalOpenRecording{MainKey: s.Working.MainKey, Session: q.Session, Person: a.ID, Username: a.Username, App: a.keys, Reason: q.Reason, OneTimeValue: once}
		}))))})
	})
	sees("POST /v1/app/recordings/open", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, ok := got[papers.ApprovedRecording](w, r)
		if !ok {
			return
		}
		v := must(text.Read[text.ApprovalOpenRecording](q.Text))
		p, _ := s.list.Person(a.ID)
		_, no := s.list.Approved(s.policy, p, v, q.Approval)
		if no == nil && !s.codeCounts(w, r, &q.Approval) {
			return
		}
		if err := errors.Join(no, s.oneTime.Use(v)); err != nil || v.App != a.keys {
			s.t.Log("the server refuses:", err)
			refuse(w, 403, papers.CodeNotAllowed)
			return
		}
		answer(w, papers.Opened{Half: s.stores[v.Session].half[:]})
	})
}

func (s *standIn) running() []papers.Running {
	list := []papers.Running{}
	for id, x := range s.open {
		x.mu.Lock()
		v := papers.Running{Session: id, Kind: x.Kind, Agent: x.Agent, Device: x.device.Name, Person: x.Person, Username: x.Username,
			Computer: x.Computer, Since: x.since.Unix(), Watchers: slices.Clone(x.names)}
		if x.target != nil {
			v.Agent, v.Device, v.Through = x.target.ID, x.target.Name, x.device.Name
		}
		list = append(list, v)
		x.mu.Unlock()
	}
	slices.SortFunc(list, func(a, b papers.Running) int { return int(a.Since - b.Since) })
	return list
}

// quiet waits until no session runs any more.
func (s *standIn) quiet() {
	for n := 1; n > 0; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		n = len(s.open)
		s.mu.Unlock()
	}
}

// number is that of the next list of sessions that a device signs.
func (s *standIn) number() uint64 { s.numbers++; return s.numbers }

func (s *standIn) byID(id text.ID) *device {
	if i := slices.IndexFunc(s.devices, func(d *device) bool { return d.ID == id }); i >= 0 {
		return s.devices[i]
	}
	return nil
}

// describe says about a recording what the real server says.
func (s *standIn) describe(id text.ID, pieces [][]byte) (r papers.Recording, ok bool) {
	for _, d := range s.devices {
		if len(pieces) == 0 {
			break
		}
		first, err := recording.Head(d.keys.Keys, pieces[0])
		if err != nil {
			continue
		}
		last := must(recording.Head(d.keys.Keys, pieces[len(pieces)-1]))
		t := must(text.Read[text.TicketSession](first.Start.Ticket.Text))
		r = papers.Recording{Session: id, Kind: t.Kind, Agent: d.ID, Device: d.Name, Keys: d.Keys, Username: t.Username, Computer: t.Computer, Pieces: uint64(len(pieces)),
			Began: int64(first.Time / 1000), Until: int64(last.Time / 1000), Size: int64(len(bytes.Join(pieces, nil))), State: papers.RecordingIncomplete}
		if t.Target != nil {
			r.Device, r.Through = t.Target.Name, d.Name
		}
		if last.End {
			r.State = papers.RecordingComplete
		} else if s.open[id] != nil {
			r.State = papers.RecordingRuns
		}
		return r, true
	}
	return r, false
}

// serve is the device's side of a terminal, with a recording.
func (s *standIn) serve(d *device, t papers.Ticket, with *access.Target, viewers text.RecordingViewers) {
	ctx, end := context.WithCancelCause(context.Background())
	x, recorded := &running{Ticket: t, device: d, since: time.Now(), end: end}, &store{by: d.ID}
	s.mu.Lock()
	if with != nil {
		x.target = s.targetByID(with.ID)
	}
	s.open[t.Session], s.stores[t.Session] = x, recorded
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.open, t.Session)
	}()
	c, err := d.way.ToApp(ctx, t)
	if err != nil {
		return
	}
	rec, err := recording.NewWriter(recorded, d.way.Key, viewers, t.Signed)
	if err != nil {
		_ = shell.Refuse(c, terminal.Ended{Why: terminal.WhyNoRecording, Detail: err.Error()})
		return
	}
	if t.Kind == text.SessionDesktop || with != nil && t.Kind != text.SessionTerminal {
		rec.Blank()
	}
	x.mu.Lock()
	x.conn, x.screen, x.cast = c, shell.NewScreen(rec), desk.NewCast(rec)
	x.mu.Unlock()
	if s.hacked != nil {
		s.hacked(c)
		return
	}
	f := d.files(t, rec)
	if f != nil {
		f.Check = s.check(d, with)
	}
	if t.Kind == text.SessionDesktop && with == nil {
		w := rdp.Windows{Dial: d.rdp.Dial, Leaf: d.rdp.Leaf, Sign: d.rdp.Sign, Pictures: &fakewindows.Pictures{}}
		if f != nil {
			f.There = nil
		}
		_ = reach.Serve(ctx, c, reach.Device{Kind: t.Kind, Own: &rdp.Middle{Windows: w, Shows: x.cast, Note: rec.Note, Files: f}, Shows: x.cast, Note: rec.Note, Files: f})
		return
	} else if t.Kind == text.SessionWeb || t.Kind == text.SessionDesktop || t.Kind == text.SessionVNC {
		_ = reach.Serve(ctx, c, reach.Device{Kind: t.Kind, Target: with, Connect: s.dialer().To(*with, t.Kind), Shows: x.cast, Note: rec.Note, Files: f})
		return
	} else if with != nil {
		_ = shell.Serve(ctx, c, shell.Target{Dial: s.dialer().SSH(*with), Other: with.Found.SSH, MainKey: t.MainKey, Agent: t.AgentKeys, Screen: x.screen})
		return
	}
	if ofScreen(t.Kind) {
		s.mu.Lock()
		q := desk.Question{Name: t.Username, Company: strings.TrimPrefix(address, "https://"), Control: t.Kind == text.SessionScreen, Direct: s.list.May(t.Person, s.list.Groups[0].ID, text.RightDirect),
			CopyTo: slices.Contains(t.Abilities, text.AbilityCopyTo), CopyFrom: slices.Contains(t.Abilities, text.AbilityCopyFrom)}
		s.mu.Unlock()
		_ = desk.Serve(ctx, c, desk.Target{Question: q, Open: d.desk.Open, Cast: x.cast, Files: f})
		return
	}
	_ = shell.Serve(ctx, c, shell.Target{Dial: d.ssh.Dial, HostKeys: d.ssh.Host, MainKey: t.MainKey, Agent: t.AgentKeys, Screen: x.screen, Files: f})
}

func (d *device) watch(t papers.Ticket, x *running, name string) {
	c, err := d.way.ToApp(context.Background(), t)
	if err != nil {
		return
	}
	x.mu.Lock()
	x.names = append(x.names, name)
	x.mu.Unlock()
	if ofScreen(x.Kind) {
		_ = x.cast.Watch(context.Background(), c, name)
	} else {
		_ = x.screen.Watch(context.Background(), c, name)
	}
	x.mu.Lock()
	x.names = slices.DeleteFunc(x.names, func(n string) bool { return n == name })
	x.mu.Unlock()
}

// otherKeys gives a device new keys, as after a new installation, or a hacked server that
// puts another device in its place.
func (s *standIn) otherKeys(d *device) {
	w, keys := s.agent()
	s.mu.Lock()
	defer s.mu.Unlock()
	id := d.ID
	d.way, d.keys, d.Keys = w, keys, must(text.Bytes(keys))
	d.Entry = must(text.Bytes(text.AccessDevice{KeyAgent: keys, Name: d.Name, Group: s.list.Groups[0].ID}))
	d.way.Self.ID = id
}

// app is one app with a person signed in, and what they do in it.
type app struct {
	*Service
	in           SignIn
	choose, save string
	touches      int
	typed, shows int                  // codes that the person has typed, and that the phone has shown
	types        func(KeyAsks) string // "" gives up. nil: the right one
	inMu         sync.Mutex
	*computer
}

func (a *app) signedIn() (SignIn, bool) {
	a.inMu.Lock()
	defer a.inMu.Unlock()
	return a.in, a.in.Client != nil
}

// phoneCode is a new code of the right phone each time.
func (a *app) phoneCode() string { a.typed++; a.shows++; return fmt.Sprintf("9%05d", a.shows) }

// hears is the page: whoever sits there types the code when the app asks for it.
func (a *app) hears(event string, data any) {
	if k, ok := data.(KeyAsks); ok && k.Do == "code" && !k.Sent {
		code := ""
		if a.types != nil {
			code = a.types(k)
		} else {
			code = a.phoneCode()
		}
		if code == "" {
			go a.CancelKey()
		} else {
			go a.PIN(code)
		}
	}
	a.tell(event, data)
}

// counted counts how often a person has to touch the key.
type counted struct {
	securitykey.Token
	touches *int
	fail    error
}

func (c counted) Register(ctx context.Context, v text.ApprovalRegisterKey, known [][]byte) ([]byte, error) {
	*c.touches++
	if c.fail != nil {
		return nil, c.fail
	}
	return c.Token.Register(ctx, v, known)
}

func (c counted) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (approval.Signature, []byte, error) {
	*c.touches++
	if c.fail != nil {
		return approval.Signature{}, nil, c.fail
	}
	return c.Token.Sign(ctx, v, keys, salt)
}

// newApp: somebody signs in for the first time on a computer.
func (s *standIn) newApp(t testing.TB, username string) *app {
	a := &app{in: SignIn{Address: address, Device: installation, Client: managed.NewClient(s.URL, "token "+username)}, computer: newComputer(t)}
	a.Service = New(Host{Folder: t.TempDir(), SignIn: a.signedIn, ChooseFile: func() (string, error) { return a.choose, nil },
		SaveFile: func(string) (string, error) { return a.save, nil }, Tell: a.hears, Local: t.TempDir(), Downloads: a.downloads, Clipboard: a.computer, Drag: a.drag,
		ChooseFiles: func() ([]string, error) { return a.chosen, nil }, ChooseFolder: func() (string, error) { return a.folder, nil },
		ShowFolder: func(p string) error { a.opened = p; return nil }})
	if username != "anna" { // another phone shows other codes
		a.shows = 50000
	}
	a.policy = s.policy
	a.use(s.people[username].Token, nil)
	t.Cleanup(func() { // nothing begins anew then, so the folder can go
		a.inMu.Lock() // a session may just be asking why it has ended
		a.in.Client = nil
		a.inMu.Unlock()
		a.SignedOut()
	})
	return a
}

// use puts another security key into the computer, or one that fails.
func (a *app) use(key securitykey.Token, fail error) { a.key = counted{key, &a.touches, fail} }

// newest is the number of the list that the page shows, as if it had just asked for it. In the tests
// all changes begin there. TestDialogFromBefore uses an older one.
func (a *app) newest() uint64 {
	if r, err := a.rights(context.Background()); err == nil {
		return r.list.Number
	}
	return 0 // the change fails for the same reason
}

// signs takes a draft as the page has shown it, and touches the key for it.
func (a *app) signs(d Draft, err error) error {
	if err == nil && d.ID != "" {
		_, err = a.Sign(d.ID, false)
	}
	return err
}

func (a *app) ConfirmOwn() error { return a.signs(a.Service.ConfirmOwn(a.newest())) }
func (a *app) ConfirmKey(shown Asks, give Rights) error {
	return a.signs(a.Service.ConfirmKey(a.newest(), shown, give))
}
func (a *app) SetPerson(id string, give Rights) error {
	return a.signs(a.Service.SetPerson(a.newest(), id, give))
}
func (a *app) RemovePerson(id string) error {
	return a.signs(a.Service.RemovePerson(a.newest(), id))
}
func (a *app) RemoveKey(person, key string) error {
	return a.signs(a.Service.RemoveKey(a.newest(), person, key))
}
func (a *app) SetRole(shown Role, groups []Grant) error {
	return a.signs(a.Service.SetRole(a.newest(), shown, groups))
}
func (a *app) SetGroup(id, name string) error {
	return a.signs(a.Service.SetGroup(a.newest(), id, name, false))
}
func (a *app) RemoveDevice(id string) error {
	return a.signs(a.Service.RemoveDevice(a.newest(), id))
}
func (a *app) AddDevice(code, name, group, newGroup string) error {
	return a.signs(a.Service.AddDevice(a.newest(), code, name, group, newGroup))
}
func (a *app) SetDevice(id, name, group, newGroup string) error {
	return a.signs(a.Service.SetDevice(a.newest(), id, name, group, newGroup))
}

// SetTarget returns what the page calls it.
func (a *app) SetTarget(n NewTarget) (string, error) {
	if err := a.signs(a.Service.SetTarget(a.newest(), n)); err != nil {
		return "", err
	}
	for _, d := range must(a.Devices()).Devices {
		if d.Name == n.Name {
			return d.ID, nil
		}
	}
	return "", errors.New("it doesn't stand in the list")
}

// app is one in which the person has compared the code of the server.
func (s *standIn) app(t testing.TB, username string) *app {
	t.Helper()
	a := s.newApp(t, username)
	st, err := a.State()
	if err == nil {
		err = a.ServerCompared(st.Code)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Devices(); err != nil {
		t.Fatal(err)
	}
	return a
}

// smallShell has a prompt, repeats what is typed, and knows a few words.
func smallShell(computer string) func(*faketarget.Terminal) uint32 {
	return func(c *faketarget.Terminal) uint32 {
		size := <-c.Sizes
		prompt := "\x1b[1;32mroot@" + computer + "\x1b[0m:\x1b[1;34m~\x1b[0m# "
		_, _ = fmt.Fprintf(c, "Linux %s 6.1.0-28-amd64 #1 SMP x86_64\r\n\r\nThis is the stand-in for a device. Words: ls, size, colors, flood, exit\r\n%s", computer, prompt)
		in, line := bufio.NewReader(c), ""
		for {
			r, _, err := in.ReadRune()
			if err != nil {
				return 0
			}
			switch {
			case r == 0x7f:
				if x := []rune(line); len(x) > 0 {
					line = string(x[:len(x)-1])
					_, _ = io.WriteString(c, "\b \b")
				}
				continue
			case r == 3:
				line = ""
				_, _ = io.WriteString(c, "^C\r\n"+prompt)
				continue
			case r != '\r':
				if r >= ' ' {
					line += string(r)
					_, _ = io.WriteString(c, string(r))
				}
				continue
			}
			_, _ = io.WriteString(c, "\r\n")
			switch line {
			case "":
			case "exit":
				return 7
			case "ls":
				_, _ = io.WriteString(c, "\x1b[1;34mbackup\x1b[0m  \x1b[1;34mscripts\x1b[0m  notes.txt  \x1b[1;32mupdate.sh\x1b[0m  \x1b[1;31mlogs.tar.gz\x1b[0m\r\n")
			case "size":
				for more := true; more; {
					select {
					case size = <-c.Sizes:
					case <-time.After(200 * time.Millisecond): // a new size comes beside the keys, so it may still be on its way
						more = false
					}
				}
				_, _ = fmt.Fprintf(c, "%dx%d\r\n", size[0], size[1])
			case "colors":
				for i := range 16 {
					_, _ = fmt.Fprintf(c, "\x1b[%dm color %2d \x1b[0m", 30+i%8+i/8*60, i)
					if i%8 == 7 {
						_, _ = io.WriteString(c, "\r\n")
					}
				}
			case "flood":
				for i := range 100_000 {
					if _, err := fmt.Fprintf(c, "line %d of many\r\n", i+1); err != nil {
						return 1
					}
				}
			default:
				_, _ = fmt.Fprintf(c, "you: %s\r\n", line)
			}
			line = ""
			_, _ = io.WriteString(c, prompt)
		}
	}
}

func code(err error) string {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p.Code
	}
	return fmt.Sprint(err)
}

// until reads the output of a session until it has a text in it.
func (s *Service) until(t testing.TB, id, want string) string {
	t.Helper()
	var out strings.Builder
	for !strings.Contains(out.String(), want) {
		st := s.Next(id)
		if st.Do != doOutput {
			t.Fatalf("%+v instead of %q after %q", st, want, out.String())
		}
		out.Write(st.Output)
	}
	return out.String()
}
