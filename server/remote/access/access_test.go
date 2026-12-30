package access_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/clock"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

const line = "https://vpn.example.com"

// device is one that has joined with a line and knows nothing but what it has checked itself.
type device struct {
	way.Way
	access.Values
	door access.Door
	keys text.KeyAgent
	name string
}

// joins is the whole way of a new device: the line, its question, the code that the admin
// compares, the step with the admin's security key, and the device's own check of all steps.
func joins(t *testing.T, s *waytest.Server, a *waytest.Access, name string) *device {
	t.Helper()
	code := papers.NewJoinCode()
	l := vectors.Must(papers.JoinLine(line, code, s.Server.MainKey))
	words := strings.Fields(l)
	settings, err := papers.JoinSettings(words[len(words)-2], words[len(words)-1], s.Server)
	if err != nil || settings.JoinCode != code || settings.Installer != papers.JoinID(code) {
		t.Fatal(settings.JoinCode, err)
	}
	d := &device{name: name}
	d.Way, d.keys = s.Agent()
	sum := vectors.Must(text.Sum(d.keys))
	q := text.QuestionJoin{QuestionHead: text.QuestionHead{MainKey: vectors.Must(text.FingerprintOf(settings.MainKey)), Keys: sum, Random: text.Random{1}},
		Public: d.keys.Keys, HPKE: d.keys.HPKE, WireGuard: d.keys.WireGuard, Installer: settings.Installer, CodeProof: papers.CodeProof(papers.CodeKey(code), sum),
		Computer: name, System: "linux-amd64", SystemVersion: "Debian", AgentVersion: "0", Way: "internal"}

	// The admin's app reads the question as the device has signed it. Both show the same code.
	_, seen, err := papers.OpenJoin(s.Working.MainKey, vectors.Must(d.Key.Sign(q)))
	if err != nil || text.ShortCode(vectors.Must(text.Sum(seen))) != text.ShortCode(sum) {
		t.Fatal(err)
	}
	entry := a.Device(t, name, seen)

	d.door = access.Door{Policy: a.Policy, Working: vectors.Must(settings.Working()), Self: d.Self.ID}
	var list *access.List
	for _, step := range a.Steps {
		l, _, err := access.Next(settings.MainKey, list, step)
		if err != nil {
			t.Fatal(err)
		}
		list = &l
	}
	d.door.List = *list
	if d.door.Device, err = list.Device(entry); err != nil || d.door.Device.Name != name {
		t.Fatal(err)
	}
	return d
}

// open is what the device does with a ticket, and nothing else decides.
func (d *device) open(s *waytest.Server, t text.TicketSession, a papers.Approval) error {
	_, err := d.door.Open(&d.Values, t.Session, s.Sign(t), a)
	return err
}

// The test of the contract: a device is added, a connection that is approved with the security
// key opens, and every other try is refused by the device itself, although our server signs
// everything that anybody could want from it.
func TestOnlyWithApproval(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	peter, eve := a.Person(t, "peter"), a.Person(t, "eve")
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { // peter is known, but may do nothing yet
		c.People = []text.AccessPerson{peter.AccessPerson}
	}))
	other := joins(t, s, a, "SRV-OTHER")
	d := joins(t, s, a, "SRV-DB01")
	other.door.List = a.List
	app, appKeys := s.App("PC-TEST")
	_, otherApp := s.App("PC-OTHER")

	// Each try begins like a real one: the server asks the device for a value and prepares a ticket.
	begin := func() text.TicketSession {
		session := papers.NewID()
		return a.Ticket(app, appKeys, a.Admin.AccessPerson, d.Way, d.name, d.keys, session, d.Give(session))
	}

	t.Run("approved", func(t *testing.T) {
		ticket := begin()
		want := access.Connection(ticket)
		want.Session, want.OneTimeValue, want.Asked, want.Until = text.ID{}, text.OneTimeValue{}, 0, 0
		asked := access.Connection(ticket)
		if err := access.Fits(asked, want); err != nil {
			t.Fatal(err)
		}
		yes := a.Admin.Sign(t, asked)
		b := vectors.Must(json.Marshal(papers.Event{Do: papers.DoTicket, Approval: &yes})) // as it travels
		var e papers.Event
		if err := json.Unmarshal(b, &e); err != nil || !reflect.DeepEqual(*e.Approval, yes) {
			t.Fatal(err)
		}
		if _, err := a.List.Allows(a.Policy, d.door.Device, ticket, yes); err != nil { // Control, before it signs
			t.Fatal(err)
		}
		signed := s.Sign(ticket)
		opened, err := d.door.Open(&d.Values, ticket.Session, signed, *e.Approval)
		if err != nil || opened.By.Username != "anna" || !a.List.Counts(a.Admin.ID, opened.By.Key) || a.List.Counts(peter.ID, opened.By.Key) {
			t.Fatal(opened.By, err)
		}
		if opened.Left > time.Hour || opened.Left < time.Hour-time.Minute {
			t.Error("the session may last", opened.Left)
		}
		got := make(chan string, 1)
		go func() {
			c, err := d.ToApp(t.Context(), opened.Ticket)
			if err != nil {
				got <- err.Error()
				return
			}
			defer c.Close()
			b := make([]byte, 5)
			_, _ = io.ReadFull(c, b)
			got <- string(b)
		}()
		c, err := app.ToAgent(t.Context(), vectors.Must(papers.OpenTicket(s.Working, signed)), d.keys)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if g := <-got; g != "hello" {
			t.Fatal(g)
		}
		if err := d.open(s, ticket, yes); !errors.Is(err, access.ErrValue) {
			t.Error("used twice:", err)
		}
		again := begin()
		again.Session, again.AgentValue = ticket.Session, d.Give(ticket.Session) // the server asks for a new value
		if err := d.open(s, again, yes); !errors.Is(err, approval.ErrSignature) {
			t.Error("used twice, with a new value:", err)
		}
	})

	// A yes to one kind of session opens no other one: whoever may only look gets no terminal.
	kinds := []string{text.SessionTerminal, text.SessionWatch, text.SessionScreen, text.SessionScreenView}
	of := func(k *text.TicketSession, kind string) {
		if k.Kind, k.Watched = kind, nil; kind == text.SessionWatch {
			k.Watched = &text.ID{7}
		}
	}
	for _, approved := range kinds {
		for _, wanted := range kinds {
			ticket := begin()
			of(&ticket, approved)
			yes := a.Admin.Sign(t, access.Connection(ticket))
			of(&ticket, wanted)
			if err := d.open(s, ticket, yes); (err == nil) != (approved == wanted) || err != nil && !errors.Is(err, approval.ErrSignature) {
				t.Errorf("approved %q, wanted %q: %v", approved, wanted, err)
			}
		}
	}

	// What a server could try that is ours completely. change is made after the approval.
	for name, x := range map[string]struct {
		by     waytest.Person
		change func(*text.TicketSession)
		want   error
	}{
		"for another device's name":   {a.Admin, func(k *text.TicketSession) { k.Device = other.name }, nil},
		"for another person":          {a.Admin, func(k *text.TicketSession) { k.Person, k.Username = peter.ID, "peter" }, access.ErrNoRight},
		"under another username":      {a.Admin, func(k *text.TicketSession) { k.Username = "peter" }, access.ErrPerson},
		"for another computer":        {a.Admin, func(k *text.TicketSession) { k.AppKeys = otherApp }, approval.ErrSignature},
		"for another computer name":   {a.Admin, func(k *text.TicketSession) { k.Computer = "PC-OTHER" }, approval.ErrSignature},
		"for another kind":            {a.Admin, func(k *text.TicketSession) { k.Kind, k.Watched = text.SessionWatch, &text.ID{7} }, approval.ErrSignature},
		"for longer":                  {a.Admin, func(k *text.TicketSession) { k.Until += 60 }, approval.ErrSignature},
		"made before it was asked":    {a.Admin, func(k *text.TicketSession) { k.Made = k.Asked - 1 }, access.ErrLate},
		"made after its time":         {a.Admin, func(k *text.TicketSession) { k.Made = k.Until }, access.ErrLate},
		"for more than eight hours":   {a.Admin, func(k *text.TicketSession) { k.Until += 8 * 3600 }, access.ErrTime},
		"with a list nobody knows":    {a.Admin, func(k *text.TicketSession) { k.Access++ }, access.ErrOldList},
		"by a colleague's key":        {peter, nil, approval.ErrUnknownKey},
		"by a key nobody confirmed":   {eve, nil, approval.ErrUnknownKey},
		"of somebody not in the list": {eve, func(k *text.TicketSession) { k.Person, k.Username = eve.ID, "eve" }, access.ErrPerson},
	} {
		t.Run(name, func(t *testing.T) {
			ticket := begin()
			yes := x.by.Sign(t, access.Connection(ticket))
			if x.change != nil {
				x.change(&ticket)
			}
			if err := d.open(s, ticket, yes); err == nil || x.want != nil && !errors.Is(err, x.want) {
				t.Error(err)
			}
		})
	}

	t.Run("copying files", func(t *testing.T) {
		ticket := begin()
		if ticket.Abilities = []string{text.AbilityCopyFrom}; !errors.Is(d.open(s, ticket, a.Admin.Sign(t, access.Connection(ticket))), access.ErrNoRight) {
			t.Error("the first admin may copy files, although nobody has said so")
		}
		a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.PersonName(a.Admin.ID), Group: a.Group.ID, Kinds: []string{text.SessionTerminal, text.AbilityCopyFrom, text.AbilityCopyTo}}}
		}))
		d.door.List = a.List
		at := vectors.Must(access.PlaceOf(d.door.Device))
		if got := a.List.Abilities(a.Admin.ID, at, text.SessionTerminal, false); !slices.Equal(got, []string{text.AbilityCopyTo, text.AbilityCopyFrom}) {
			t.Error(got)
		}
		if got := a.List.Abilities(a.Admin.ID, at, text.SessionScreenView, false); got != nil {
			t.Error("with a session that only sees:", got)
		}
		ticket = begin()
		ticket.Abilities = []string{text.AbilityCopyFrom}
		if err := d.open(s, ticket, a.Admin.Sign(t, access.Connection(ticket))); err != nil {
			t.Error(err)
		}
		// More than the person has seen and approved, in both forms.
		ticket = begin()
		yes := a.Admin.Sign(t, access.Connection(ticket))
		if ticket.Abilities = []string{text.AbilityCopyFrom}; !errors.Is(d.open(s, ticket, yes), approval.ErrSignature) {
			t.Error("the server could add an ability")
		}
		for _, list := range [][]string{{"run"}, {text.AbilityCopyFrom, text.AbilityCopyTo}, {text.AbilityCopyTo, text.AbilityCopyTo}} {
			ticket = begin()
			if ticket.Abilities = list; d.open(s, ticket, a.Admin.Sign(t, access.Connection(ticket))) == nil {
				t.Error("opened with", list)
			}
		}
	})

	t.Run("no approval", func(t *testing.T) {
		if err := d.open(s, begin(), papers.Approval{}); err == nil {
			t.Error("opened")
		}
	})
	t.Run("the approval for another device", func(t *testing.T) {
		session := papers.NewID()
		yes := a.Admin.Sign(t, access.Connection(a.Ticket(app, appKeys, a.Admin.AccessPerson, other.Way, other.name, other.keys, session, other.Give(session))))
		if err := d.open(s, begin(), yes); !errors.Is(err, approval.ErrSignature) {
			t.Error(err)
		}
	})
	t.Run("an old approval", func(t *testing.T) {
		ticket := begin()
		yes := a.Admin.Sign(t, access.Connection(ticket))
		defer access.SetNow(func() time.Duration { return clock.Now() + 15*time.Minute })()
		if err := d.open(s, ticket, yes); !errors.Is(err, access.ErrValue) {
			t.Error(err)
		}
	})
	t.Run("the approved time runs from the device's own value", func(t *testing.T) {
		// The server holds the approval back, and says in the ticket that it is fresh.
		for wait, want := range map[time.Duration]error{5 * time.Minute: nil, 11 * time.Minute: access.ErrLate} {
			ticket := begin()
			ticket.Until = ticket.Asked + 10*60
			yes := a.Admin.Sign(t, access.Connection(ticket))
			back := access.SetNow(func() time.Duration { return clock.Now() + wait })
			o, err := d.door.Open(&d.Values, ticket.Session, s.Sign(ticket), yes)
			back()
			if !errors.Is(err, want) || err == nil && (o.Left > 5*time.Minute || o.Left < 4*time.Minute) {
				t.Errorf("after %v it may last %v, %v", wait, o.Left, err)
			}
		}
	})
	t.Run("another key beside the proof of the genuine one", func(t *testing.T) {
		// A key without a maker, made by anybody, names the credential of anna's genuine key.
		foreign := softkey.Token{Key: softkey.New(softkey.NewMaker("Somebody else"))}
		foreign.Key.Credential = a.Admin.Keys[0].Credential
		record, copied := foreign.Key.Record(a.Admin.ID), a.Admin.Keys[0]
		copied.Key = record.Public
		me := a.Admin.AccessPerson
		me.Keys = []text.AccessKey{a.Admin.Keys[0], copied}
		door := d.door
		door.List = a.Would(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{me} }))
		ticket := begin()
		sig, _, err := foreign.Sign(t.Context(), access.Connection(ticket), []approval.Key{record}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := door.Open(&d.Values, ticket.Session, s.Sign(ticket), papers.ByKey(sig)); err == nil || errors.Is(err, approval.ErrUnknownKey) || errors.Is(err, approval.ErrSignature) {
			t.Error("the proof of another key counts:", err)
		}
	})
	t.Run("everything signed by our server", func(t *testing.T) {
		// It has all working keys, a software key and the steps so far, and makes its own.
		c := a.List.Change(1)
		c.People = []text.AccessPerson{{ID: eve.ID, Username: "eve", Keys: eve.Keys, Manages: true}}
		c.Grants = []text.AccessGrant{{Who: access.PersonName(eve.ID), Group: a.Group.ID, Kinds: []string{text.SessionTerminal}}}
		whole := a.List.ApprovalAccess
		whole.Number++
		whole.People = append(whole.People[:1:1], c.People...)
		whole.Grants = c.Grants
		by := eve.Sign(t, c)
		tries := []papers.Step{{Text: vectors.Must(text.Bytes(c)), By: &by}, {Text: vectors.Must(text.Bytes(c))}}
		for _, seeds := range []sign.Seeds{s.Private.Rights, s.Private.Tickets, s.Private.Settings, s.Private.Authority} {
			signed := vectors.Must(vectors.Must(seeds.Key()).Sign(whole))
			tries = append(tries, papers.Step{Whole: &signed})
		}
		for i, step := range tries {
			if _, _, err := access.Next(s.Server.MainKey, &d.door.List, step); err == nil {
				t.Errorf("try %d: the device believes it", i)
			}
		}
	})
	t.Run("a key without the maker's proof", func(t *testing.T) {
		// Even if somebody has confirmed it with a changed app: the device checks the proof itself.
		foreign := softkey.Token{Key: softkey.New(softkey.NewMaker("Somebody else"))}
		v := text.ApprovalRegisterKey{Server: s.Private.Server, Person: "id-mallory", Username: "mallory", OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
		record := foreign.Key.Record(v.Person)
		m := waytest.Person{AccessPerson: text.AccessPerson{ID: v.Person, Username: "mallory", Keys: []text.AccessKey{{Credential: record.Credential, Key: record.Public,
			Registration: vectors.Must(text.Bytes(v)), Object: vectors.Must(foreign.Register(t.Context(), v, nil))}}}, Token: foreign}
		m.Registered.Access = m.Keys[0]
		door := d.door
		door.List = a.Would(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.People = []text.AccessPerson{m.AccessPerson}
			c.Grants = []text.AccessGrant{{Who: access.PersonName(m.ID), Group: a.Group.ID, Kinds: []string{text.SessionTerminal}}}
		}))
		ticket := begin()
		ticket.Person, ticket.Username = m.ID, "mallory"
		if _, err := door.Open(&d.Values, ticket.Session, s.Sign(ticket), m.Sign(t, access.Connection(ticket))); !errors.Is(err, attest.ErrMaker) {
			t.Error(err)
		}
	})
	t.Run("a right that was taken away", func(t *testing.T) {
		step := a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.PersonName(a.Admin.ID), Group: a.Group.ID}}
		})
		l, by, err := access.Next(s.Server.MainKey, &d.door.List, step)
		if err != nil || by != a.Admin.ID {
			t.Fatal(by, err)
		}
		door := d.door
		door.List = l
		ticket := begin()
		if _, err := door.Open(&d.Values, ticket.Session, s.Sign(ticket), a.Admin.Sign(t, access.Connection(ticket))); !errors.Is(err, access.ErrNoRight) {
			t.Error(err)
		}
	})
}

// A phone counts only if the signed list says so, never because the server wants it.
func TestPhone(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	d := joins(t, s, a, "SRV-DB01")
	app, appKeys := s.App("PC-TEST")
	me := a.Admin.AccessPerson
	me.Phones = []text.AccessPhone{{User: "user", Organisation: "organisation", Key: vectors.Pair("phone").Classic}}
	for _, count := range []bool{false, true} {
		a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.People = []text.AccessPerson{me}
			x := *a.List.Settings
			x.Phones, c.Settings = count, &x
		}))
		d.door.List = a.List
		session := papers.NewID()
		ticket := a.Ticket(app, appKeys, me, d.Way, d.name, d.keys, session, d.Give(session))
		r := vectors.Must(approval.ForPhone(access.Connection(ticket), approval.Extra{}))
		id, b64 := sha256.Sum256(me.Phones[0].Key[:]), base64.RawURLEncoding
		payload := vectors.Must(json.Marshal(map[string]any{"v": 1, "decision": "approved", "request_id": "r", "organisation_id": "organisation", "client_id": "c", "user_id": "user",
			"key_id": b64.EncodeToString(id[:]), "challenge": b64.EncodeToString(r.Challenge[:]), "title": r.Title, "fields": r.Fields, "created_at": 1, "expires_at": 2, "user_verification": "biometric"}))
		digest := sha256.Sum256(append([]byte("proidentity-approval-v1\x00"), payload...))
		answer := papers.ByPhone(approval.PhoneAnswer{Payload: payload, Signatures: []approval.PhoneSignature{{KeyID: b64.EncodeToString(id[:]), Alg: "ES256",
			Signature: vectors.Must(vectors.Key("phone").Classic.Sign(nil, digest[:], crypto.SHA256))}}})
		o, err := d.door.Open(&d.Values, session, s.Sign(ticket), answer)
		if count && err != nil || !count && !errors.Is(err, access.ErrPhones) {
			t.Errorf("phones count: %v, but: %v", count, err)
		}
		if !count {
			continue
		}
		off, x := a.List, *a.List.Settings
		x.Phones, off.Settings = false, &x
		if !a.List.Counts(me.ID, o.By.Key) || off.Counts(me.ID, o.By.Key) {
			t.Error("a session that the phone has approved lasts as long as phones count")
		}
	}
}

// The app signs only what its person wants, whatever the server asks for.
func TestFits(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	app, appKeys := s.App("PC-TEST")
	agent, keys := s.Agent()
	asked := access.Connection(a.Ticket(app, appKeys, a.Admin.AccessPerson, agent, "SRV", keys, text.ID{1}, text.Random{1}))
	for name, change := range map[string]func(*text.ApprovalConnection){
		"device": func(v *text.ApprovalConnection) { v.Agent = text.Hash{1} }, "name": func(v *text.ApprovalConnection) { v.Device = "SRV-2" },
		"app": func(v *text.ApprovalConnection) { v.App = text.Hash{1} }, "person": func(v *text.ApprovalConnection) { v.Person = "x" },
		"kind": func(v *text.ApprovalConnection) { v.Kind = text.SessionWatch }, "older list": func(v *text.ApprovalConnection) { v.Access = 0 },
		"nine hours": func(v *text.ApprovalConnection) { v.Until = v.Asked + 9*3600 },
	} {
		v := asked
		change(&v)
		if access.Fits(v, asked) == nil {
			t.Errorf("another %s passes", name)
		}
	}
}

// Who may confirm which step.
func TestSteps(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	peter, mila := a.Person(t, "peter"), a.Person(t, "mila")
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
		manages := mila.AccessPerson // but doesn't see recordings
		manages.Manages = true
		c.People = []text.AccessPerson{peter.AccessPerson, manages}
		c.Roles = []text.AccessRole{{ID: "r1", Name: "Technicians", People: []string{peter.ID}}}
		c.Grants = []text.AccessGrant{{Who: access.RoleName("r1"), Group: a.Group.ID, Kinds: []string{text.SessionTerminal}}}
	}))
	if !a.List.May(peter.ID, a.Group.ID, text.SessionTerminal) || a.List.May(peter.ID, a.Group.ID, text.SessionWatch) || a.List.May(mila.ID, a.Group.ID, text.SessionTerminal) {
		t.Error("the role gives other rights")
	}
	with := func(p text.AccessPerson, change func(*text.AccessPerson)) func(*text.ApprovalAccess) {
		p, _ = a.List.Person(p.ID)
		change(&p)
		return func(c *text.ApprovalAccess) { c.People = []text.AccessPerson{p} }
	}
	second := a.Person(t, "peter").Keys[0] // a further key of the same person
	third := a.Person(t, "mila").Keys[0]
	// Second doesn't see recordings. So whatever is about them hangs on the one who proposes it.
	next := func(step papers.Step) error {
		l, _, err := access.Next(s.Server.MainKey, &a.List, step)
		if n := len(l.Waiting); err == nil && n > 0 {
			b := *a
			b.List = l
			_, _, err = access.Next(s.Server.MainKey, &l, b.Answer(t, a.Second, l.Waiting[n-1].Change.Number, true))
		}
		return err
	}
	if err := next(a.Step(t, peter, with(peter.AccessPerson, func(p *text.AccessPerson) { p.Keys = append(p.Keys[:1:1], second) }))); err != nil {
		t.Error("a further key of one's own:", err)
	}
	if err := next(a.Step(t, a.Admin, with(mila.AccessPerson, func(p *text.AccessPerson) { p.Recordings = true }))); err != nil {
		t.Error("whoever sees recordings lets others see them:", err)
	}
	withTwo := func(p *text.AccessPerson) { p.Keys = []text.AccessKey{p.Keys[0], a.Person(t, "anna").Keys[0]} }
	otherKey := vectors.Must(lock.NewKey())
	settings := func(change func(*text.AccessSettings)) *text.AccessSettings {
		x := *a.List.Settings
		change(&x)
		return &x
	}
	for name, step := range map[string]papers.Step{
		"rights for oneself":        a.Step(t, peter, with(peter.AccessPerson, func(p *text.AccessPerson) { p.Manages = true })),
		"a key for somebody else":   a.Step(t, peter, with(mila.AccessPerson, func(p *text.AccessPerson) { p.Keys = append(p.Keys[:1:1], third) })),
		"a group without the right": a.Step(t, peter, func(c *text.ApprovalAccess) { c.Groups = []text.AccessGroup{{ID: text.ID{9}, Name: "Mine"}} }),
		"recordings for oneself":    a.Step(t, mila, with(mila.AccessPerson, func(p *text.AccessPerson) { p.Recordings = true })),
		"another recordings key": a.Step(t, mila, func(c *text.ApprovalAccess) {
			c.Settings = settings(func(x *text.AccessSettings) { x.Recordings = lock.Public(otherKey) })
		}),
		"another recovery file": a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.Settings = settings(func(x *text.AccessSettings) { x.Recovery = lock.Public(otherKey) })
		}),
		"somebody else's own key":    a.Step(t, mila, with(a.Admin.AccessPerson, func(p *text.AccessPerson) { k := lock.Public(otherKey); p.HPKE = &k })),
		"another key for a viewer":   a.Step(t, mila, with(a.Admin.AccessPerson, func(p *text.AccessPerson) { p.Keys = []text.AccessKey{third} })),
		"a further key for a viewer": a.Step(t, mila, with(a.Admin.AccessPerson, withTwo)),
		"another proof for a viewer": a.Step(t, mila, with(a.Admin.AccessPerson, func(p *text.AccessPerson) { p.Keys = slices.Clone(p.Keys); p.Keys[0].Object = third.Object })),
		"a phone for a viewer": a.Step(t, mila, with(a.Admin.AccessPerson, func(p *text.AccessPerson) {
			p.Phones = []text.AccessPhone{{User: "x", Organisation: "y", Key: third.Key}}
		})),
		"nobody who may confirm": a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.Gone = []string{access.PersonName(a.Admin.ID), access.PersonName(a.Second.ID), access.PersonName(mila.ID)}
		}),
		"nobody who sees recordings":            a.Step(t, a.Admin, with(a.Admin.AccessPerson, func(p *text.AccessPerson) { p.Recordings = false })),
		"the only one who sees them is gone":    a.Step(t, mila, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(a.Admin.ID)} }),
		"only somebody without a key sees them": a.Step(t, a.Admin, with(a.Admin.AccessPerson, func(p *text.AccessPerson) { p.Keys = nil })),
		"one key for two people":                a.Step(t, a.Admin, with(mila.AccessPerson, func(p *text.AccessPerson) { p.Keys = peter.Keys })),
		"a step for another place":              a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Number++ }),
		"a step behind another one":             a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Previous = &text.Hash{1} }),
		"a step of another server":              a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Server = text.ID{1} }),
		"the first list once more":              a.Steps[0],
		"a whole list without main key":         a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Previous = nil }),
	} {
		if err := next(step); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// Whoever doesn't see recordings may still take a lost key away from somebody who does.
	a.Add(t, a.Step(t, a.Admin, with(a.Admin.AccessPerson, withTwo)))
	two, _ := a.List.Person(a.Admin.ID)
	if err := next(a.Step(t, mila, with(two, func(p *text.AccessPerson) { p.Keys = p.Keys[1:] }))); err != nil {
		t.Error("a lost key of a viewer goes:", err)
	}
	a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) { c.Gone = []string{access.PersonName(peter.ID)} }))
	// The screen: whoever may control it may also only see it, but not the other way round. And
	// nobody goes without asking who may do something else.
	right := func(kinds ...string) []bool {
		a.Add(t, a.Step(t, a.Admin, func(c *text.ApprovalAccess) {
			c.Grants = []text.AccessGrant{{Who: access.PersonName(a.Admin.ID), Group: a.Group.ID, Kinds: kinds}}
		}))
		var may []bool
		for _, k := range []string{text.SessionScreen, text.SessionScreenView, text.RightDirect} {
			may = append(may, a.List.May(a.Admin.ID, a.Group.ID, k))
		}
		return may
	}
	if !slices.Equal(right(text.SessionScreen), []bool{true, true, false}) || !slices.Equal(right(text.SessionScreenView, text.RightDirect), []bool{false, true, true}) ||
		!slices.Equal(right(text.SessionTerminal, text.SessionWatch), []bool{false, false, false}) {
		t.Error("the rights to the screen are wrong")
	}
	if a.List.May(peter.ID, a.Group.ID, text.SessionTerminal) || len(a.List.Roles[0].People) != 0 {
		t.Error("somebody who is gone still has rights")
	}
	var again access.List
	if err := json.Unmarshal(vectors.Must(json.Marshal(a.List)), &again); err != nil || !reflect.DeepEqual(again.ApprovalAccess.People, a.List.People) || again.Hash != a.List.Hash {
		t.Error("the list in a file is another one:", err)
	}
}

// The way back when nobody has a security key any more: the recovery file and its code.
func TestRecoveryFile(t *testing.T) {
	secret := appside.NewMainKey()
	mainKey := vectors.Must(secret.Key())
	file, code, err := secret.File("vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, secret[:]) || strings.Contains(string(file), code) {
		t.Error("the file isn't locked")
	}
	if _, _, err := appside.OpenFile(file, text.ListCode(text.Hash{1})); err == nil {
		t.Error("another code opens it")
	}
	back, public, err := appside.OpenFile(file, strings.ToLower(code))
	if err != nil || back != secret || public != vectors.Must(mainKey.Public()) {
		t.Fatal("the code doesn't open it:", err)
	}

	s := waytest.New(t) // its main key is another one: only the form is shown here
	a := s.Access(t)
	list := a.List.ApprovalAccess
	list.MainKey, list.Number = vectors.Must(text.FingerprintOf(public)), a.List.Number+1
	list.People = []text.AccessPerson{a.Person(t, "anna").AccessPerson} // with a new security key
	list.Settings = &text.AccessSettings{Recordings: list.Settings.Recordings, Recovery: lock.Public(vectors.Must(secret.Recovery()))}
	list.People[0].Manages, list.People[0].Recordings = true, true
	whole := vectors.Must(mainKey.Sign(list))
	old := a.List
	old.MainKey = list.MainKey
	if l, by, err := access.Next(public, &old, papers.Step{Whole: &whole}); err != nil || by != "" || len(l.People[0].Keys) != 1 || l.People[0].Keys[0].Key == a.Admin.Keys[0].Key {
		t.Error("the main key can't let in a new security key:", err)
	}
}

// What is locked for a person opens with a touch of any of the person's security keys, and with
// nobody else's. A second person gets the recordings key without the server seeing it.
func TestLocked(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	touch := func(p waytest.Person, l papers.Locked) []byte {
		salt := vectors.Must(appside.SaltOf(l))
		v := text.ApprovalOpenRecording{MainKey: a.List.MainKey, Session: text.ID{1}, Person: p.ID, Username: p.Username, App: text.Hash{1}, Reason: "a test", OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
		sig, secret, err := p.Token.Sign(t.Context(), v, access.Keys(p.AccessPerson), &salt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.List.Approved(a.Policy, p.AccessPerson, v, papers.ByKey(sig)); err != nil { // the same touch
			t.Error(err)
		}
		return secret
	}
	secret := touch(a.Admin, a.Setup.Locked)
	private, err := appside.OpenPersonal(a.Setup.Locked, secret, *a.Admin.HPKE)
	if err != nil {
		t.Fatal(err)
	}
	recordings, err := appside.OpenRecordings(a.List, a.Admin.AccessPerson, private, a.Setup.Recordings)
	if err != nil {
		t.Fatal(err)
	}
	peter := a.Person(t, "peter")
	if _, err := appside.OpenPersonal(a.Setup.Locked, touch(peter, peter.Locked), *a.Admin.HPKE); err == nil {
		t.Error("another security key opens it")
	}
	forPeter, err := appside.LockRecordings(a.List, peter.AccessPerson, recordings)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := appside.OpenRecordings(a.List, peter.AccessPerson, peter.Private, forPeter); err != nil || lock.Public(k) != a.List.Settings.Recordings {
		t.Error(err)
	}
	if _, err := appside.OpenRecordings(a.List, a.Admin.AccessPerson, private, forPeter); err == nil {
		t.Error("what is locked for one person opens for another")
	}

	// A further security key of the first person: it opens the same own key.
	further := a.Person(t, "anna")
	if err := further.LockFor(private); err != nil {
		t.Fatal(err)
	}
	// The code that its owner reads out is the one that a colleague's app calculates.
	if _, code, err := access.Proven(a.Policy, s.Private.Server, further.ID, further.NewKey); err != nil || vectors.Must(further.Code()) != code {
		t.Errorf("the app shows %s, the colleague sees %s, %v", vectors.Must(further.Code()), code, err)
	}
	further.HPKE = a.Admin.HPKE
	if again, err := appside.OpenPersonal(further.Locked, touch(further, further.Locked), *a.Admin.HPKE); err != nil || lock.Public(again) != *a.Admin.HPKE {
		t.Error("the further key doesn't open it:", err)
	}

}

// The line leads only to the server of the app that has made it.
func TestJoinLine(t *testing.T) {
	s, other := waytest.New(t), waytest.New(t)
	l := vectors.Must(papers.JoinLine(line, papers.NewJoinCode(), s.Server.MainKey))
	code := l[strings.LastIndex(l, " ")+1:]
	if _, err := papers.JoinSettings(line, code, other.Server); err == nil {
		t.Error("another server passes")
	}
	if _, err := papers.JoinSettings(line, code[:20], s.Server); err == nil {
		t.Error("half a code passes")
	}
	w := vectors.Must(papers.JoinLineWindows(line, papers.NewJoinCode(), s.Server.MainKey, nil))
	if !strings.HasSuffix(w[:strings.LastIndex(w, " ")], "/agent/install?system=windows) } "+line) {
		t.Error(w)
	}
	if _, err := papers.JoinSettings(line, strings.TrimSuffix(w[strings.LastIndex(w, " ")+1:], `"`), s.Server); err != nil {
		t.Error("the line for Windows:", err)
	}
	for _, bad := range []string{"http://vpn.example.com", "https://vpn.example.com/", "https://vpn.example.com;reboot", "https://$(reboot)", "https://a@b", "https://"} {
		if _, err := papers.JoinLine(bad, papers.NewJoinCode(), s.Server.MainKey); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// The code that two people compare changes with everything that a hacked server could exchange.
func TestCodeOfNewKey(t *testing.T) {
	s := waytest.New(t)
	a := s.Access(t)
	peter, eve := a.Person(t, "peter"), a.Person(t, "eve")
	code := func(n papers.NewKey) string {
		_, c, err := access.Proven(a.Policy, s.Private.Server, "id-peter", n)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if code(peter.NewKey) != vectors.Must(peter.Code()) {
		t.Error("both sides see another code")
	}
	other := peter.NewKey
	other.HPKE = eve.NewKey.HPKE // then the recordings key would be locked for eve
	if code(other) == vectors.Must(peter.Code()) {
		t.Error("the code doesn't cover the person's own key")
	}
}
