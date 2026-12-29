package waytest

import (
	"crypto/hpke"
	"slices"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

// Access is who may do what on a test server: set up by its first admin, with one group. Second is the
// second person who may confirm, and agrees to everything that Add gets.
type Access struct {
	List   access.List // the newest, as an honest server and app know it
	Steps  []papers.Step
	Setup  papers.Setup
	Policy attest.Policy
	Admin  Person
	Second Person
	Group  text.AccessGroup

	s     *Server
	maker *softkey.Maker
}

// Person has a security key made of software, or confirms with the code from the phone (On). Not in the list before somebody confirms it.
type Person struct {
	text.AccessPerson
	Token   softkey.Token
	On      *appside.Computer
	Private hpke.PrivateKey // the person's own
	appside.Registered
}

func (s *Server) Access(t testing.TB) *Access {
	a := s.Alone(t)
	a.Second = a.Person(t, "second")
	a.Second.Manages = true
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{a.Second.AccessPerson} }))
	return a
}

// Alone is Access before there is a second person.
func (s *Server) Alone(t testing.TB) *Access { return s.setUp(t, false, false) }

// Codes is a company whose first admin has no security key. With two people, Second has none either.
func (s *Server) Codes(t testing.TB, oneAdmin bool) *Access {
	a := s.setUp(t, oneAdmin, true)
	if a.Second = a.Admin; !oneAdmin {
		a.Second = a.OnComputer(t, "second")
		a.Second.Manages = true
		a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{a.Second.AccessPerson} }))
	}
	return a
}

// OneAdmin is a company that has chosen one admin. Second is the same person, who looks twice.
func (s *Server) OneAdmin(t testing.TB) *Access {
	a := s.setUp(t, true, false)
	a.Second = a.Admin
	return a
}

func (s *Server) setUp(t testing.TB, oneAdmin, codes bool) *Access {
	a := &Access{s: s, maker: softkey.Shared()}
	a.Policy = a.maker.Policy()
	if a.Admin = a.Person(t, "anna"); codes {
		a.Admin = a.OnComputer(t, "anna")
	}
	v := vectors.Must(text.Read[text.ApprovalRegisterKey](a.Admin.Register))
	a.Setup = vectors.Must(appside.First(s.secret, s.Working.List, v, nil, a.Admin.Registered, "Servers", oneAdmin, uint64(time.Now().Unix())))
	a.Add(t, a.Setup.First)
	a.Admin.AccessPerson, a.Group = a.List.People[0], a.List.Groups[0]
	return a
}

// Person registers a security key for somebody. The ID is "id-" and the username.
func (a *Access) Person(t testing.TB, username string) Person {
	token := softkey.Token{Key: softkey.New(a.maker)}
	v := text.ApprovalRegisterKey{Server: a.s.Private.Server, Person: "id-" + username, Username: username, OneTimeValue: text.OneTimeValue{Random: vectors.Seed(username)}}
	r, err := appside.Register(t.Context(), token, a.Policy, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	own := text.HPKEKey(r.HPKE)
	return Person{AccessPerson: text.AccessPerson{ID: v.Person, Username: username, Keys: []text.AccessKey{r.Access}, HPKE: &own}, Token: token, Private: r.Private, Registered: r}
}

// OnComputer is somebody who confirms with the code from the phone.
func (a *Access) OnComputer(t testing.TB, username string) Person {
	pc := appside.NewComputer()
	v := text.ApprovalRegisterKey{Server: a.s.Private.Server, Person: "id-" + username, Username: username, OneTimeValue: text.OneTimeValue{Random: vectors.Seed(username)}}
	r, err := appside.RegisterComputer(pc, "PC-"+username, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := text.AccessPerson{ID: v.Person, Username: username}
	r.Into(&p)
	return Person{AccessPerson: p, On: &pc, Private: r.Private, Registered: r}
}

// Sign approves something with the person's key.
func (p Person) Sign(t testing.TB, v text.Approval) papers.Approval {
	if p.On != nil {
		return vectors.Must(p.On.Sign(*p.Registered.OnComputer, v))
	}
	s, _, err := p.Token.Sign(t.Context(), v, access.Keys(text.AccessPerson{ID: p.ID, Keys: []text.AccessKey{p.Registered.Access}}), nil)
	if err != nil {
		t.Fatal(err)
	}
	return papers.ByKey(s)
}

// Step is a change that by has signed, whether by may or not. It says that it waits if it needs two people.
func (a *Access) Step(t testing.TB, by Person, change func(*text.ApprovalAccess)) papers.Step {
	c := a.List.Change(uint64(time.Now().Unix()))
	change(&c)
	c.Waits = c.Answer == nil && a.List.Needs(c) > 1
	return a.Signed(t, by, c)
}

// Signed is exactly this step.
func (a *Access) Signed(t testing.TB, by Person, c text.ApprovalAccess) papers.Step {
	s := by.Sign(t, c)
	return papers.Step{Text: vectors.Must(text.Bytes(c)), By: &s}
}

// Answer is the step with which by says yes or no to the change that waits with this number.
func (a *Access) Answer(t testing.TB, by Person, number uint64, yes bool) papers.Step {
	return a.Step(t, by, func(c *text.ApprovalAccess) { c.Answer = &text.AccessAnswer{Number: number, Yes: yes} })
}

// Add takes over a step that must be right. If it waits, Second agrees at once.
func (a *Access) Add(t testing.TB, s papers.Step) {
	t.Helper()
	a.Next(t, s)
	if n := len(a.List.Waiting); n > 0 && a.List.Waiting[n-1].Change.Number == a.List.Number {
		a.Next(t, a.Answer(t, a.Second, a.List.Number, true))
	}
}

// Would is the list after Add, without taking it over.
func (a *Access) Would(t testing.TB, s papers.Step) access.List {
	t.Helper()
	b := *a
	b.Steps = slices.Clone(a.Steps)
	b.Add(t, s)
	return b.List
}

// Next takes over a step that must be right, and nothing else.
func (a *Access) Next(t testing.TB, s papers.Step) {
	t.Helper()
	old := &a.List
	if len(a.Steps) == 0 {
		old = nil
	}
	l, _, err := access.Next(a.s.Server.MainKey, old, s)
	if err != nil {
		t.Fatal(err)
	}
	a.List, a.Steps = l, append(a.Steps, s)
}

// Device adds one to the group. The bytes are its entry, as Control sends it.
func (a *Access) Device(t testing.TB, name string, keys text.KeyAgent) []byte {
	d := text.AccessDevice{KeyAgent: keys, Name: name, Group: a.Group.ID, Compared: true}
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{vectors.Must(access.HashOf(d))} }))
	return vectors.Must(text.Bytes(d))
}

// Scanner adds one that checks files (package scan). From the first one on, files are checked everywhere.
func (a *Access) Scanner(t testing.TB, name string, keys text.KeyAgent) []byte {
	d := text.AccessDevice{KeyAgent: keys, Name: name, Group: a.Group.ID, Compared: true}
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
		c.Devices = []text.AccessDeviceHash{vectors.Must(access.HashOf(d))}
		*c = a.List.AddScanner(*c, d)
	}))
	return vectors.Must(text.Bytes(d))
}

// Ticket is what Control has ready when an app asks for a session, before anybody has approved it.
func (a *Access) Ticket(app way.Way, appKeys text.Hash, p text.AccessPerson, agent way.Way, device string, keys text.KeyAgent, session text.ID, value text.Random) text.TicketSession {
	now := uint64(time.Now().Unix())
	return text.TicketSession{MainKey: a.s.Working.MainKey, List: a.s.List.Number, Session: session, AgentValue: value, Agent: agent.Self.ID, AgentKeys: vectors.Must(text.Sum(keys)),
		Device: device, App: app.Self.ID, AppKeys: appKeys, Computer: "PC-TEST", Person: p.ID, Username: p.Username, Kind: text.SessionTerminal, Access: a.List.Number,
		Asked: now, Made: now, Until: now + 3600}
}

// Sign signs a ticket with the server's genuine key, whatever it says.
func (s *Server) Sign(t text.TicketSession) text.Signed {
	return vectors.Must(vectors.Must(s.Private.Tickets.Key()).Sign(t))
}

// Whole is a step that the main key has signed, with the next number. It has whatever the list says.
func (s *Server) Whole(t testing.TB, list text.ApprovalAccess) papers.Step {
	list.Number, list.Previous = list.Number+1, nil
	signed, err := vectors.Must(s.secret.Key()).Sign(list)
	if err != nil {
		t.Fatal(err)
	}
	return papers.Step{Whole: &signed}
}

// Secret is what the recovery file of this server holds.
func (s *Server) Secret() appside.MainKey { return s.secret }
