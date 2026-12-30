package remote

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wg-client/internal/managed"

	"proidentity/remote/access"
	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

const (
	// passwordTime is a little shorter than the device waits for it.
	passwordTime = 100 * time.Second
	maxOutput    = 256 << 10 // for one Step
	maxInput     = 1 << 20   // the device takes 2 MB at once
	lostTime     = 8 * time.Second
)

// Login is how the person logs in to the device. Nothing of it is stored, and the server
// never sees it.
type Login struct {
	User       string `json:"user"`
	KeyFile    string `json:"key_file"` // from ChooseKeyFile. "": by password, see Step
	Passphrase string `json:"passphrase"`
	Phone      bool   `json:"phone"` // approve there, if there is the choice
	Cols       int    `json:"cols"`
	Rows       int    `json:"rows"`
	// Before is the session that has ended in the same tab. Copies that broke off with it can go on.
	Before string `json:"before"`
	Why    string `json:"why"` // if others have to agree (Device.Critical, Device.Approval): one line that they read. By a rule at most 80 bytes
	// Files: also those rights to copy files for which somebody has to say yes, although the session itself needs none (Device.Approval).
	Files bool `json:"files"`
}

// Step is what happens next in a session.
type Step struct {
	// Do is "approve": the security key or the phone is asked now, and Approve says for what.
	// "approved": it has said yes. "password": the device has proven who it is and waits for Password. "ready": the
	// shell runs, or somebody else's terminal comes now. "output". "size": only while watching.
	// "watched": others see this session now, or nobody any more; the page always shows them.
	// "login": Windows waits for LogIn. "state": what a screen shows, or why it shows nothing now.
	// "pictures", "copied": text from there that the person has asked for. "end": nothing comes after it.
	Do       string        `json:"do"`
	Approve  *Approve      `json:"approve,omitempty"`
	Output   []byte        `json:"output,omitempty"`
	Cols     int           `json:"cols,omitempty"` // with "size"
	Rows     int           `json:"rows,omitempty"`
	Watchers []string      `json:"watchers,omitempty"` // with "watched": the names
	State    *screen.State `json:"state,omitempty"`
	Pictures []Picture     `json:"pictures,omitempty"`
	Text     string        `json:"text,omitempty"`    // with "copied"
	Folders  bool          `json:"folders,omitempty"` // with "ready": a Remote Desktop whose folders can be seen
	Why      string        `json:"why,omitempty"`     // with "end": terminal.Why… or the code of a Problem. With "copied": why there is none
	Code     uint32        `json:"code,omitempty"`    // of the shell, with terminal.WhyExit
	Detail   string        `json:"detail,omitempty"`  // for support, may come from the device
	// Other, with "end": nothing was approved, and this person could do it with this, too.
	Other string `json:"other,omitempty"`
}

// Approve is what somebody approves: exactly this is signed, and nothing else.
type Approve struct {
	Device   string `json:"device"`
	Username string `json:"username"`
	Computer string `json:"computer"`
	Through  string `json:"through"`   // the device that reaches it, if it has no program of ours
	Kind     string `json:"kind"`      // text.Session…
	CopyTo   bool   `json:"copy_to"`   // files to the device
	CopyFrom bool   `json:"copy_from"` // and from it
	Until    int64  `json:"until"`
	// Phone is what the phone shows. nil: with the security key.
	Phone *OnPhone `json:"phone,omitempty"`
	Other string   `json:"other,omitempty"` // this person could do it with this, too
	Code  bool     `json:"code,omitempty"`  // with the 6 digits from the phone. The event KeyEvent asks for them
	// If others have to agree: why, and how many. 0, with Why: this person opens a critical device alone, and everybody
	// who may confirm changes hears of it.
	Why    string `json:"why,omitempty"`
	Others int    `json:"others,omitempty"`
	// Waits is there once the person has approved it and the others are asked.
	Waits *Agreeing `json:"waits,omitempty"`
}

// Agreeing says how far the others are.
type Agreeing struct {
	Agreed []string `json:"agreed"` // usernames
	Who    []string `json:"who"`    // who can agree
	Until  int64    `json:"until"`
}

const (
	byKey   = "key"
	byPhone = "phone"
	byCode  = "code"

	doApprove  = "approve"
	doApproved = "approved"
	doPassword = "password"
	doReady    = "ready"
	doOutput   = "output"
	doSize     = "size"
	doWatched  = "watched"
	doEnd      = "end"

	// The connection has broken. Afterwards the app asks the server what it knows.
	whyLost        = "lost"         // device and server are there
	whyLostServer  = "lost-server"  // the server isn't
	whyLostDevice  = "lost-device"  // the device isn't
	whyLostRemoved = "lost-removed" // the server doesn't know the device any more
	// The person whose terminal somebody watches has closed it.
	whyLeft = "left"
)

type session struct {
	signIn    *managed.Client
	phone     bool                    // approve there, if there is the choice
	other     string                  // what this person could approve with, too, until something is approved
	device    text.ID                 // as the server calls it
	id        atomic.Pointer[text.ID] // as the ticket names the session
	watching  bool                    // somebody else's
	end       context.CancelFunc
	ended     context.Context
	steps     chan Step     // never closed: a picture may still be on its way when the session ends
	over      chan struct{} // closed at the end, then last is the step "end"
	last      Step
	later     *Step // taken out of steps too early by next
	passwords chan string
	harmless  bool         // nothing is typed there that a false device could want. Only this is allowed on one whose code nobody has compared
	logins    chan login   // only for a desktop
	live      atomic.Value // the terminal or the screen, as soon as it runs. See with
	control   bool         // of a screen: not only seeing it
	copying   copying
	closed    atomic.Bool // by the person
	name      string      // as the page calls it
	before    string      // see Login
	why       string      // the same
	files     bool        // the same

	// See files.go.
	kind      string
	abilities []string // that the person has approved. Set before copies
	target    bool     // with a device without a program of ours
	check     *files.Check
	list      func() access.List // the newest one that this app knows
	folders   atomic.Bool        // it shows folders
	acted     atomic.Uint64      // keys and clicks of the person there
	copies    atomic.Pointer[copies]
	level     atomic.Uint32 // number of our clipboard when the PC's had the same in it, or something newer
	listsMu   sync.Mutex
	lists     []folder // that the page may show, the newest one last
	listed    int
}

// Connect starts a terminal on a device that Devices has listed. Everything else comes from Next.
func (s *Service) Connect(device string, login Login) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	o := terminal.Options{User: login.User, Cols: login.Cols, Rows: login.Rows}
	if login.KeyFile != "" {
		k, err := s.sshKey(login.KeyFile, login.Passphrase)
		if err != nil {
			return "", err
		}
		o.Key = k
	}
	d, listed := s.listed(device)
	if !listed {
		return "", problem(papers.CodeNotFound, nil)
	}
	return s.start(&session{signIn: in.Client, device: d.ID, phone: login.Phone, before: login.Before, why: login.Why, files: login.Files, kind: text.SessionTerminal, harmless: o.Key != nil}, func(x *session) error {
		if o.Key == nil {
			o.Password = x.password
		}
		o.Watched = func(names []string) { x.step(Step{Do: doWatched, Watchers: names}) }
		c, keys, target, err := s.open(x, papers.AskSession{Kind: text.SessionTerminal, Agent: d.ID}, d)
		if err != nil {
			return err
		}
		if o.Device = keys; target != nil {
			o.Other = target.Found.SSH
		}
		defer context.AfterFunc(x.ended, func() { c.Close() })()
		t, err := terminal.Connect(c, o)
		if err != nil {
			return err
		}
		x.live.Store(t)
		x.folders.Store(true)
		defer s.withFiles(x, func() copier { return x.checking(t.Files()) })()
		x.step(Step{Do: doReady})
		for {
			b, err := t.Receive()
			if err != nil {
				return err
			}
			x.step(Step{Do: doOutput, Output: b})
		}
	}), nil
}

// Watch shows a running terminal or screen, which Running has listed, live. Everything else comes
// from Next. Nothing can be typed: this session has nothing that Input, Resize or Act could reach,
// and the device ends it if anything comes. why is as in Login.
func (s *Service) Watch(id string, phone bool, why string) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	s.mu.Lock()
	r, listed := s.running[id]
	s.mu.Unlock()
	if !listed || r.Kind != text.SessionTerminal && !ofScreen(r.Kind) {
		return "", problem(codeGone, nil)
	}
	if r.device == nil {
		return "", problem(codeNoRight, nil)
	}
	return s.start(&session{signIn: in.Client, device: r.device.ID, watching: true, harmless: true, phone: phone, why: why}, func(x *session) error {
		c, keys, _, err := s.open(x, papers.AskSession{Kind: text.SessionWatch, Watch: r.Session}, *r.device)
		if err != nil {
			return gone(err)
		}
		defer context.AfterFunc(x.ended, func() { c.Close() })()
		if ofScreen(r.Kind) {
			v, err := screen.Watch(c, keys)
			if err != nil {
				return err
			}
			x.live.Store(watched{v})
			x.step(Step{Do: doReady})
			return x.pictures(s, v, nil)
		}
		w, err := terminal.Watch(c, keys)
		if err != nil {
			return err
		}
		x.step(Step{Do: doReady})
		for {
			e, err := w.Receive()
			if err != nil {
				return err
			}
			if e.Kind == recording.Resize {
				cols, rows := sizeOf(e.Data)
				x.step(Step{Do: doSize, Cols: cols, Rows: rows})
			} else {
				x.step(Step{Do: doOutput, Output: e.Data})
			}
		}
	}), nil
}

// sizeOf reads recording.SizeData. It comes from the device.
func sizeOf(b []byte) (cols, rows int) {
	if len(b) != 8 {
		return 80, 24
	}
	n := func(b []byte) int { return int(min(max(binary.BigEndian.Uint32(b), 1), terminal.MaxSize)) }
	return n(b), n(b[4:])
}

// start runs a session. run returns only when it has ended, always with an error.
func (s *Service) start(x *session, run func(*session) error) string {
	x.ended, x.end = context.WithCancel(context.Background())
	x.steps, x.over, x.passwords = make(chan Step, 16), make(chan struct{}), make(chan string)
	x.name = papers.NewID().String()
	s.sessionsMu.Lock()
	s.sessions[x.name] = x
	s.takeOver(x.before, x.name)
	s.sessionsMu.Unlock()
	go func() {
		defer awake()()
		x.last = s.reason(x, run(x))
		x.last.Other = x.other
		x.end()
		close(x.over)
	}()
	return x.name
}

// open asks Control for a session with a confirmed device, has the person approve exactly what the
// app wants itself, and makes the link with the device. The login leaves the app only after all of
// this. keys are those of the device at the other end. If d has no program of ours, that is the one that reaches
// it, and target is d.
func (s *Service) open(x *session, q papers.AskSession, d papers.Device) (c *link.Conn, keys text.KeyAgent, target *access.Target, err error) {
	r, err := s.rights(x.ended)
	if err != nil {
		return nil, keys, nil, err
	}
	fails := func(code string, err error) (*link.Conn, text.KeyAgent, *access.Target, error) {
		return nil, keys, nil, problem(code, err)
	}
	device := r.device(d)
	if !device.OK {
		return fails(codeDevice, device.err)
	}
	at := device.place()
	r.onlyKey = r.list.Others(at.Keys) > 0
	critical := r.onlyKey && q.Kind != text.SessionWatch
	_, may := r.list.MayOn(r.me.ID, at, q.Kind)
	switch {
	case !r.signs() && (critical || !r.phone()):
		return fails(papers.CodeNoKey, nil)
	case r.onlyKey && len(r.me.Keys) == 0 && (critical || !r.phone()):
		return fails(papers.CodeOnlyKey, nil)
	case !may:
		return fails(codeNoRight, nil)
	case critical && !access.OnCritical(q.Kind):
		return fails(codeCritical, nil)
	case r.list.ByRule(r.me.ID, at, q.Kind) && !d.Rules:
		return fails(papers.CodeOldAgent, nil)
	}
	knows := d.Rules
	var named *text.Target
	if target = device.target; target != nil {
		if !target.Has(q.Kind) {
			return fails(papers.CodeNotFound, nil)
		}
		between, _ := s.listed(keysName(target.Through))
		if device = r.device(between); !device.OK || device.hash != target.Through {
			return fails(codeDevice, errors.New("the server doesn't show the device that reaches it"))
		}
		d, named = between, target.Named()
	}
	q.Abilities = slices.DeleteFunc(r.list.Abilities(r.me.ID, at, q.Kind, target != nil), func(a string) bool { return !knows && r.list.ByRule(r.me.ID, at, a) }) // an old agent would refuse all of it
	if !x.files {
		q.Abilities = r.list.WithoutMore(r.me.ID, at, q.Kind, q.Abilities)
	}
	if !device.seen { // a hacked server could have put a computer of its own there
		if q.Abilities = nil; !x.harmless && q.Kind != text.SessionScreenView { // to see it brings nothing there, and the question at the PC shows the code
			return fails(codeNotCompared, nil)
		}
	}
	asks := r.list.Asks(r.me.ID, at, q.Kind, q.Abilities...)
	var why *string
	if critical || len(asks.Rules) > 0 {
		q.Why = strings.TrimSpace(x.why)
		if text.CheckWhy(q.Why) != nil || !critical && text.CheckName(q.Why) != nil { // by a rule somebody may read it on the phone
			return fails(codeWhy, nil)
		}
		why = &q.Why
	}
	keys = device.keys
	var asked papers.Asked
	l, err := s.ask(x.ended, "POST", "/v1/app/sessions", q, &asked)
	if err != nil {
		if why != nil {
			err = notAgain(err, papers.CodeLimit)
		}
		return nil, keys, nil, err
	}
	if l.Client != x.signIn {
		return fails(codeSignedOut, nil)
	}
	v, err := read[text.ApprovalConnection](asked)
	if err != nil {
		return nil, keys, nil, err
	}
	want := text.ApprovalConnection{MainKey: r.list.MainKey, Agent: device.hash, Device: device.Name, Target: named, Person: r.me.ID, Username: r.me.Username, App: l.keys, Computer: l.computer, Kind: q.Kind, Abilities: q.Abilities, Access: r.list.Number, Why: why}
	if q.Kind == text.SessionWatch {
		want.Watched = &q.Watch
	}
	if err := access.Fits(v, want); errors.Is(err, access.ErrOldList) {
		return fails(codeOlder, err)
	} else if err != nil {
		return fails(codeAsks, err)
	}
	granted, err := s.approved(x, r, asks, v)
	if err != nil {
		return nil, keys, nil, err
	}
	x.other = ""
	x.step(Step{Do: doApproved})
	ticket, err := papers.OpenTicket(l.working, granted.Ticket)
	if err != nil {
		return fails(codeServer, err)
	}
	got, e1 := text.Bytes(access.Connection(ticket.TicketSession))
	approved, e2 := text.Bytes(v)
	if err := errors.Join(e1, e2); err != nil || !bytes.Equal(got, approved) {
		return fails(codeServer, errors.Join(errors.New("the ticket is for something else than was approved"), err))
	}
	if err := ticket.ForApp(l.way.Self.ID, d.ID, keys); err != nil {
		return fails(codeDevice, err)
	}
	x.id.Store(&ticket.Session)
	s.mu.Lock()
	s.touched[ticket.Session] = true
	s.mu.Unlock()
	x.abilities, x.target, x.check = v.Abilities, target != nil, s.checkOf(x, r, at)
	c, err = l.way.ToAgent(x.ended, ticket, keys)
	return c, keys, target, err
}

// approved shows what is approved and asks for one touch, or waits for the phone. Then it waits for the others, if some have to agree.
func (s *Service) approved(x *session, r *rights, asks access.Asks, v text.ApprovalConnection) (granted papers.Granted, err error) {
	path, mayPhone := "/v1/app/sessions/"+v.Session.String(), r.phone() && (v.Why == nil || !r.onlyKey)
	signs := len(r.me.Keys) > 0 || r.pc != nil && !r.onlyKey
	phone := mayPhone && (x.phone || !signs)
	switch {
	case phone && signs && s.byCode(r):
		x.other = byCode
	case phone && signs:
		x.other = byKey
	case !phone && mayPhone:
		x.other = byPhone
	}
	show := shows(v)
	show.Other, show.Others = x.other, r.list.Lacks(asks, nil)
	path += "/approval"
	if !phone {
		show.Code = s.byCode(r)
		x.step(Step{Do: doApprove, Approve: &show})
		yes, _, err := s.approve(x.ended, r, v, false)
		if err != nil {
			return granted, err
		}
		err = s.withCode(x.ended, yes, func(ctx context.Context) (err error) {
			granted, err = s.othersAgree(ctx, x, r, asks, path, show, &yes)
			return err
		})
		return granted, err
	}
	onIt, err := r.list.OnPhone(r.me.ID, v)
	if err != nil {
		return granted, problem(codeNoPhone, err)
	}
	show.Phone = onPhone(onIt)
	x.step(Step{Do: doApprove, Approve: &show})
	if err := s.ring(x.ended, path[:len(path)-len("/approval")]+"/phone", nil); err != nil {
		return granted, err
	}
	return s.othersAgree(x.ended, x, r, asks, path, show, nil)
}

// step hands something to the page. If the page is slow, this waits, and with it the program
// on the device. It reports whether the session goes on.
func (x *session) step(st Step) bool {
	select {
	case x.steps <- st:
		return true
	case <-x.ended.Done():
		return false
	}
}

func (x *session) password() ([]byte, error) {
	if !x.step(Step{Do: doPassword}) {
		return nil, errors.New("closed")
	}
	select {
	case p := <-x.passwords:
		return []byte(p), nil
	case <-x.ended.Done():
		return nil, errors.New("closed")
	case <-time.After(passwordTime):
		return nil, &terminal.Ended{Why: terminal.WhyTime, Detail: "nobody has typed the password"}
	}
}

// reason is the last step, from the error with which a session has ended.
func (s *Service) reason(x *session, err error) Step {
	if x.closed.Load() {
		return Step{Do: doEnd, Why: terminal.WhyClosed}
	}
	if e, ok := errors.AsType[*terminal.Ended](err); ok {
		st := Step{Do: doEnd, Why: whyScreen(e), Code: e.Code}
		if x.watching && (e.Why == terminal.WhyClosed || slices.Contains(endsOfDesktop, e.Why)) {
			st.Why = whyLeft
		} else if x.kind == text.SessionDesktop {
			st.Why, st.Detail = whyDesktop(e.Why, x.target), e.Detail
		} else if !strings.HasSuffix(e.Detail, "EOF") { // as with bare
			st.Detail = strings.Trim(strconv.Quote(e.Detail), `"`) // it may come from the device
		}
		if e.Why == terminal.WhyNoWindow { // not the window of a web page here
			return Step{Do: doEnd, Why: whyNoWarning}
		}
		if x.target && e.Why == terminal.WhyHostKey {
			return Step{Do: doEnd, Why: codeIdentity}
		}
		return st
	}
	if p, ok := errors.AsType[*Problem](err); ok {
		return Step{Do: doEnd, Why: p.Code, Detail: p.Detail}
	}
	st := Step{Do: doEnd, Why: s.lost(x)}
	if !bare(err) {
		st.Detail = err.Error()
	}
	return st
}

// lost finds out what has broken a connection that has ended without a word.
func (s *Service) lost(x *session) string {
	ctx, cancel := context.WithTimeout(x.ended, lostTime)
	defer cancel()
	var list []papers.Device
	if _, err := s.ask(ctx, "GET", "/v1/app/devices", nil, &list); err != nil {
		switch p, _ := errors.AsType[*Problem](err); {
		case p == nil || slices.Contains([]string{codeRelay, codeBlocked, codeServer}, p.Code):
			return whyLostServer
		case p.Code == papers.CodeNotAllowed:
			return terminal.WhyWithdrawn
		default:
			return p.Code
		}
	}
	i := slices.IndexFunc(list, func(d papers.Device) bool { return d.ID == x.device })
	switch {
	case i < 0:
		return whyLostRemoved
	case !list[i].Connected:
		return whyLostDevice
	}
	return whyLost
}

func (s *Service) session(id string) *session {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	return s.sessions[id]
}

func (s *Service) forget(id string) {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	delete(s.sessions, id)
}

var errNoSession = &Problem{terminal.WhyClosed, "this session has ended"}

// Next waits for the next step of a session. The page asks again as soon as it has shown the
// last one, so a flood of output slows down the device and not the app.
func (s *Service) Next(id string) Step {
	x := s.session(id)
	if x == nil {
		return Step{Do: doEnd, Why: terminal.WhyClosed}
	}
	st := x.next()
	if st.Do == doEnd {
		s.forget(id)
	}
	return st
}

func (x *session) next() Step {
	if x.later != nil {
		st := *x.later
		x.later = nil
		return st
	}
	var st Step
	select {
	case st = <-x.steps:
	case <-x.over:
		select {
		case st = <-x.steps: // what still waits comes first
		default:
			return x.last
		}
	}
	size := func(st Step) (n int) {
		for _, p := range st.Pictures {
			n += len(p.Data)
		}
		return n + len(st.Output)
	}
	for (st.Do == doOutput || st.Do == doPictures) && size(st) < maxOutput {
		select {
		case next := <-x.steps:
			if next.Do != st.Do {
				x.later = &next
				return st
			}
			st.Output, st.Pictures = append(st.Output, next.Output...), append(st.Pictures, next.Pictures...)
		default:
			return st
		}
	}
	return st
}

// Password is the answer to the step "password".
func (s *Service) Password(id, password string) error {
	x := s.session(id)
	if x == nil {
		return errNoSession
	}
	select {
	case x.passwords <- password:
		return nil
	case <-x.ended.Done():
		return errNoSession
	}
}

// with calls f if this session runs and has something of this kind.
func with[T any](s *Service, id string, f func(T) error) error {
	x := s.session(id)
	if x == nil {
		return errNoSession
	}
	if v, ok := x.live.Load().(T); ok {
		return f(v)
	}
	return errNoSession
}

// Input sends keys. The page waits for the answer before it sends the next ones: Wails
// doesn't keep the order of calls.
func (s *Service) Input(id string, keys []byte) error {
	if len(keys) > maxInput {
		return &Problem{"too-long", ""}
	}
	return with(s, id, func(t *terminal.Session) error { return t.Input(keys) })
}

func (s *Service) Resize(id string, cols, rows int) error {
	return with(s, id, func(t *terminal.Session) error { return t.Resize(cols, rows) })
}

// Connections says how many sessions there are, also those that are still being connected.
func (s *Service) Connections() (n int) {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	for _, x := range s.sessions {
		if x.ended.Err() == nil {
			n++
		}
	}
	return n
}

// CloseAll ends all of them, because the person closes the window, and waits until each one is over: only then its
// browser and what a page has stored are gone.
func (s *Service) CloseAll() {
	s.sessionsMu.Lock()
	all := maps.Clone(s.sessions)
	s.sessionsMu.Unlock()
	for id := range all {
		_ = s.Close(id)
	}
	late := time.After(5 * time.Second)
	for _, x := range all {
		select {
		case <-x.over:
		case <-late:
			return
		}
	}
}

// Close ends a session, also one that is still being connected.
func (s *Service) Close(id string) error {
	x := s.session(id)
	if x == nil {
		return nil
	}
	x.closed.Store(true)
	if c := x.copies.Load(); c != nil {
		c.leave()
	}
	_ = with(s, id, func(c io.Closer) error { return c.Close() })
	x.end()
	s.forget(id)
	return nil
}
