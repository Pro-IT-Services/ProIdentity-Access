package phones_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/internal/remote/phones"
	"proidentity/internal/remote/phones/standin"
	"proidentity/remote/access"
	"proidentity/remote/agent/shell"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/approval"
	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

// The tests of the contract (docs/internal/first-terminal.md, stage 7): our server, ProIdentity with
// phones made of software, people and a device that knows nothing but what it has checked itself.

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type world struct {
	s      *waytest.Server
	a      *waytest.Access
	pi     *standin.Service
	c      *phones.Client
	values access.Values
}

func newWorld(t *testing.T) *world {
	x := &world{s: waytest.New(t), pi: standin.New(t)}
	x.a, x.c = x.s.Access(t), x.pi.Client()
	return x
}

func userOf(username string) string { return username + "-at-proidentity" }

// register is "Add phone": the phone agrees, and then it waits for somebody who compares its code.
func (x *world) register(t *testing.T, p text.AccessPerson) (*standin.Phone, papers.WaitingPhone) {
	t.Helper()
	user, email := userOf(p.Username), p.Username+"@example.com"
	x.pi.Person(user, email)
	phone := x.pi.Phone(user)
	v := text.ApprovalRegisterPhone{MainKey: x.a.List.MainKey, Person: p.ID, OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
	r := must(approval.ForPhone(v, approval.Extra{Username: p.Username, Name: p.Name, Server: "Example"}))
	asked := must(x.c.AskEmail(t.Context(), email, r))
	id, title, fields := x.pi.Open(user)
	if title != "Register phone" || !slices.Contains(fields, approval.Field{Label: "Username", Value: p.Username}) {
		t.Fatal(title, fields)
	}
	x.pi.Answer(id, phone, "approved")
	a, _, err := x.c.Answer(t.Context(), asked.ID)
	if err != nil {
		t.Fatal(err)
	}
	key := must(x.c.KeyOf(t.Context(), asked.User, *a))
	return phone, papers.WaitingPhone{Person: p.ID, Username: p.Username, Server: "Example", Computer: "PC", Register: must(text.Bytes(v)), Key: key.P256Key[:], Answer: *papers.ByPhone(*a).Phone}
}

// answer is what a person's phone says to a request, as the device or a colleague gets it.
func (x *world) answer(t *testing.T, r approval.PhoneRequest, p *standin.Phone, decision string, change func(string) string) papers.Approval {
	t.Helper()
	asked := must(x.c.Ask(t.Context(), p.User, r, []text.Hash{approval.PhoneKey{Public: p.Listed().Key}.ID()}))
	signed := x.pi.Text(asked.ID, p, decision)
	if change != nil {
		if changed := change(signed); changed == signed {
			t.Fatal("the test changes nothing")
		} else {
			signed = changed
		}
	}
	x.pi.AnswerWith(asked.ID, p, signed, decision)
	a, over, err := x.c.Answer(t.Context(), asked.ID)
	if err != nil || !over {
		t.Fatal(over, err)
	}
	var got papers.Approval
	if err := json.Unmarshal(must(json.Marshal(papers.ByPhone(*a))), &got); err != nil { // as it travels
		t.Fatal(err)
	}
	return got
}

func (x *world) next(s papers.Step) (string, error) {
	_, by, err := access.Next(x.s.Server.MainKey, &x.a.List, s)
	return by, err
}

// Somebody without a security key adds a phone. A colleague compares the code and confirms it. Then
// this phone opens a terminal, and whatever else a server, ProIdentity or somebody with a stolen key
// could bring, the device refuses by itself.
func TestPhoneOpensTerminal(t *testing.T) {
	x := newWorld(t)
	device, keys := x.s.Agent()
	other, otherKeys := x.s.Agent()
	entry := x.a.Device(t, "SRV-DB01", keys)
	x.a.Device(t, "SRV-OTHER", otherKeys)
	peter := text.AccessPerson{ID: "id-peter", Username: "peter"}
	phone, waits := x.register(t, peter)

	// The colleague's app.
	k, code, err := access.NewPhone(x.a.List.MainKey, waits)
	if err != nil || code != phone.Code() {
		t.Fatal(code, err)
	}
	asks := func(mainKey text.Fingerprint, value byte) []byte {
		return must(text.Bytes(text.ApprovalRegisterPhone{MainKey: mainKey, Person: peter.ID, OneTimeValue: text.OneTimeValue{Random: text.Random{value}}}))
	}
	for what, change := range map[string]func(*papers.WaitingPhone){
		"for another person":   func(w *papers.WaitingPhone) { w.Person = x.a.Admin.ID },
		"under another name":   func(w *papers.WaitingPhone) { w.Username = "anna" },
		"with another key":     func(w *papers.WaitingPhone) { key := x.pi.Phone("eve").Listed().Key; w.Key = key[:] },
		"without the phone":    func(w *papers.WaitingPhone) { w.Answer = papers.PhoneApproval{} },
		"for another server":   func(w *papers.WaitingPhone) { w.Register = asks(text.Fingerprint{9}, 1) },
		"with an older answer": func(w *papers.WaitingPhone) { w.Register = asks(x.a.List.MainKey, 2) },
	} {
		w := waits
		change(&w)
		if _, _, err := access.NewPhone(x.a.List.MainKey, w); err == nil {
			t.Errorf("a phone %s is taken", what)
		}
	}
	add := func(c *text.ApprovalAccess) {
		*c = x.a.List.AddPhone(peter, k, c.Made)
		c.Grants = []text.AccessGrant{{Who: access.PersonName(peter.ID), Group: x.a.Group.ID, Kinds: []string{text.SessionTerminal, text.SessionScreen, text.AbilityCopyFrom}}}
	}
	x.a.Add(t, x.a.Step(t, x.a.Admin, add))
	peter, _ = x.a.List.Person(peter.ID)

	door := access.Door{Policy: x.a.Policy, Working: x.s.Working, Self: device.Self.ID, List: x.a.List, Device: must(x.a.List.Device(entry))}
	app, appKeys := x.s.App("PC-TEST")
	begin := func() text.TicketSession {
		session := papers.NewID()
		return x.a.Ticket(app, appKeys, peter, device, "SRV-DB01", keys, session, x.values.Give(session))
	}
	request := func(k text.TicketSession) approval.PhoneRequest {
		return must(approval.ForPhone(access.Connection(k), approval.Extra{}))
	}
	open := func(k text.TicketSession, a papers.Approval) (access.Opened, error) {
		return door.Open(&x.values, k.Session, x.s.Sign(k), a)
	}

	ticket := begin()
	yes := x.answer(t, request(ticket), phone, "approved", nil)
	o, err := open(ticket, yes)
	if err != nil || o.By.Username != "peter" || !x.a.List.Counts(peter.ID, o.By.Key) {
		t.Fatal(o.By, err)
	}
	x.terminal(t, app, device, keys, o)

	if _, err := open(ticket, yes); !errors.Is(err, access.ErrValue) {
		t.Error("used twice:", err)
	}
	again := begin()
	again.Session, again.AgentValue = ticket.Session, x.values.Give(ticket.Session)
	if _, err := open(again, yes); !errors.Is(err, approval.ErrOtherText) {
		t.Error("an old answer with a new value:", err)
	}

	eve := x.pi.Phone(phone.User) // another phone of the same person. Nobody has confirmed it
	swap := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	of := func(change func(*text.TicketSession)) func(text.TicketSession) approval.PhoneRequest {
		return func(k text.TicketSession) approval.PhoneRequest { change(&k); return request(k) }
	}
	for what, c := range map[string]struct {
		asks     func(text.TicketSession) approval.PhoneRequest // what the phone shows
		by       *standin.Phone
		decision string
		change   func(string) string // of what it signs
		want     error
	}{
		"a phone that nobody has confirmed": {request, eve, "approved", nil, approval.ErrUnknownKey},
		"somebody else at ProIdentity":      {request, phone, "approved", swap(phone.User, "somebody"), approval.ErrOtherPerson},
		"another organisation":              {request, phone, "approved", swap(standin.Organisation, "another"), approval.ErrOtherPerson},
		"for another person":                {of(func(k *text.TicketSession) { k.Person, k.Username = x.a.Admin.ID, "anna" }), phone, "approved", nil, approval.ErrOtherText},
		"for another device": {of(func(k *text.TicketSession) {
			k.Agent, k.AgentKeys, k.Device = other.Self.ID, must(text.Sum(otherKeys)), "SRV-OTHER"
		}), phone, "approved", nil, approval.ErrOtherText},
		"for another kind":                 {of(func(k *text.TicketSession) { k.Kind = text.SessionScreen }), phone, "approved", nil, approval.ErrOtherText},
		"for another computer":             {of(func(k *text.TicketSession) { k.AppKeys = text.Hash{9} }), phone, "approved", nil, approval.ErrOtherText},
		"with files that the ticket lacks": {of(func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyFrom} }), phone, "approved", nil, approval.ErrOtherText},
		"other words, the right value":     {request, phone, "approved", swap("Terminal", "Live view"), approval.ErrOtherText},
		"the right words, another value": {func(k text.TicketSession) approval.PhoneRequest { // for example with the stolen API key
			r := request(k)
			r.Challenge[0] ^= 1
			return r
		}, phone, "approved", nil, approval.ErrOtherText},
		"denied": {request, phone, "denied", nil, approval.ErrDenied},
	} {
		k := begin()
		if _, err := open(k, x.answer(t, c.asks(k), c.by, c.decision, c.change)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	k1 := begin()
	no := x.answer(t, request(k1), phone, "denied", nil)
	no.Phone.Payload = bytes.Replace(no.Phone.Payload, []byte("denied"), []byte("approved"), 1)
	if _, err := open(k1, no); !errors.Is(err, approval.ErrSignature) {
		t.Error("a no that somebody has turned into a yes:", err)
	}

	// Whoever may confirm takes the phone away. It counts nowhere, also not in the open session.
	k1 = begin()
	yes = x.answer(t, request(k1), phone, "approved", nil)
	x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) { *c = must(x.a.List.RemovePhone(peter.ID, o.By.Key, c.Made)) }))
	if door.List = x.a.List; door.List.Counts(peter.ID, o.By.Key) {
		t.Error("the open session goes on")
	}
	if _, err := open(k1, yes); !errors.Is(err, approval.ErrUnknownKey) {
		t.Error("a removed phone:", err)
	}
}

// With a phone somebody takes phones away, and does nothing else.
func TestPhoneTakesPhoneAway(t *testing.T) {
	x := newWorld(t)
	added := func(p text.AccessPerson) *standin.Phone {
		phone, waits := x.register(t, p)
		k, _, err := access.NewPhone(x.a.List.MainKey, waits)
		if err != nil {
			t.Fatal(err)
		}
		x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) { *c = x.a.List.AddPhone(p, k, c.Made) }))
		return phone
	}
	annas, peters := added(x.a.List.People[0]), added(text.AccessPerson{ID: "id-peter", Username: "peter"})
	anna, _ := x.a.List.Person(x.a.Admin.ID)
	peter, _ := x.a.List.Person("id-peter")
	byPhone := func(p *standin.Phone, decision string, change func(*text.ApprovalAccess)) papers.Step {
		c := x.a.List.Change(uint64(time.Now().Unix()))
		change(&c)
		r, err := x.a.List.ForPhone(c)
		if err != nil { // somebody asks all the same, and the phone answers
			r = approval.PhoneRequest{Title: "Remove approval key", Fields: []approval.Field{{Label: "Type", Value: "Phone"}}}
		} else if last := r.Fields[len(r.Fields)-1]; last.Label != "Code" || len(r.Fields) != 3 || r.Title != "Remove approval key" {
			t.Error(r)
		}
		by := x.answer(t, r, p, decision, nil)
		return papers.Step{Text: must(text.Bytes(c)), By: &by}
	}
	goes := func(p text.AccessPerson) func(*text.ApprovalAccess) {
		return func(c *text.ApprovalAccess) { *c = must(x.a.List.RemovePhone(p.ID, access.Phones(p)[0].ID(), c.Made)) }
	}
	right := byPhone(annas, "approved", goes(peter))
	later := func(c *text.ApprovalAccess) { goes(peter)(c); c.Made++ }
	for what, c := range map[string]struct {
		s    papers.Step
		want error
	}{
		"denied": {byPhone(annas, "denied", goes(peter)), approval.ErrDenied},
		"and a right goes, too": {byPhone(annas, "approved", func(c *text.ApprovalAccess) { goes(peter)(c); c.Grants = []text.AccessGrant{{Who: "x", Group: text.ID{1}}} }), approval.ErrNotOnPhone},
		"and another person": {byPhone(annas, "approved", func(c *text.ApprovalAccess) {
			goes(peter)(c)
			c.People = append(c.People, text.AccessPerson{ID: "id-eve", Username: "eve"})
		}), approval.ErrNotOnPhone},
		"another step, the same words": {papers.Step{Text: byPhone(annas, "approved", later).Text, By: right.By}, approval.ErrOtherText},
		"somebody else's phone":        {papers.Step{Text: byPhone(annas, "approved", goes(anna)).Text, By: right.By}, approval.ErrOtherText},
		"anna's, by peter":             {byPhone(peters, "approved", goes(anna)), access.ErrNotAllowed},
		"a phone comes": {byPhone(annas, "approved", func(c *text.ApprovalAccess) {
			p := peter
			p.Phones = append(p.Phones[:1:1], text.AccessPhone{User: "peter", Organisation: "o", Key: anna.Phones[0].Key})
			c.People = []text.AccessPerson{p}
		}), approval.ErrNotOnPhone},
		"a yes to a change that waits": {byPhone(annas, "approved", func(c *text.ApprovalAccess) { c.Answer = &text.AccessAnswer{Number: 3, Yes: true} }), approval.ErrNotOnPhone},
	} {
		if _, err := x.next(c.s); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if by, err := x.next(byPhone(peters, "approved", goes(peter))); err != nil || by != peter.ID {
		t.Error("his own phone he may take away:", by, err)
	}
	if by, err := x.next(right); err != nil || by != anna.ID {
		t.Error(by, err)
	}
	off := *x.a.List.Settings
	off.Phones, x.a.List.Settings = false, &off
	if _, err := x.next(right); !errors.Is(err, access.ErrPhones) {
		t.Error("phones don't count any more:", err)
	}
}

// terminal is a whole one, with its recording, as app and device make it after the approval.
func (x *world) terminal(t *testing.T, app, device way.Way, keys text.KeyAgent, o access.Opened) {
	t.Helper()
	got := make(chan *link.Conn, 1)
	go func() {
		c, err := device.ToApp(t.Context(), o.Ticket)
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()
	a := must(app.ToAgent(t.Context(), o.Ticket, keys))
	d := <-got
	defer a.Close()
	defer d.Close()
	viewers := text.RecordingViewers{MainKey: o.Ticket.MainKey, Server: x.a.List.Server, Key: lock.Public(must(lock.NewKey()))}
	w := must(recording.NewWriter(pieces{}, device.Key, viewers, o.Ticket.Signed))
	srv := &faketarget.Server{Host: []ssh.Signer{faketarget.NewKey()}, User: "alice", Password: "secret", Shell: func(c *faketarget.Terminal) uint32 {
		<-c.Sizes
		line, _, _ := bufio.NewReader(c).ReadLine()
		fmt.Fprintf(c, "you: %s\r\n", line)
		return 0
	}}
	go func() {
		_ = shell.Serve(t.Context(), d, shell.Target{Dial: srv.Dial, HostKeys: srv.Host, MainKey: o.Ticket.MainKey, Agent: o.Ticket.AgentKeys, Screen: shell.NewScreen(w)})
	}()
	s, err := terminal.Connect(a, terminal.Options{Device: keys, User: "alice", Cols: 80, Rows: 24, Watched: func([]string) {}, Password: func() ([]byte, error) { return []byte("secret"), nil }})
	if err == nil {
		err = s.Input([]byte("hello\n"))
	}
	var shown strings.Builder
	for err == nil {
		var b []byte
		b, err = s.Receive()
		shown.Write(b)
	}
	if !strings.Contains(shown.String(), "you: hello") {
		t.Fatalf("%q, %v", shown.String(), err)
	}
}

type pieces struct{}

func (pieces) Begin([]byte, text.Random) error { return nil }
func (pieces) Piece(uint64, []byte) error      { return nil }
