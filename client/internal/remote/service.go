// Package remote is the app's part of remote management: who the server is, security keys and who
// may do what, the list of devices, terminals on them, all running connections, live view and
// recordings. Only remote_on.go imports it, so normal builds have nothing of it. What server, device and app say to each other is written down in
// server/docs/internal/first-terminal.md.
package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wg-client/internal/managed"
	"wg-client/internal/remote/browse"

	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/sign"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
	"proidentity/remote/way"
)

const (
	askTime = 20 * time.Second // for one call behind the link. Control asks the device meanwhile
	// Certificates last 24 hours.
	newCertificates = 12 * time.Hour
	// So often at most the app asks for new ones because it can't reach the relay, which may
	// have another address by now.
	otherAddresses = 10 * time.Minute
	// So often at most because of a refusal: the server allows 30 questions an hour.
	afterRefusal = 3 * time.Minute
	maxAnswer    = 4 << 20
	// Of a recording comes the index at once, 4 MB for an hour, and otherwise only a few MB each time.
	maxPart  = 64 << 20
	loadTime = 2 * time.Minute
)

// SignIn is who is signed in on which server.
type SignIn struct {
	Address string // of the server, as the person signed in with it
	Device  string // this installation, as the server knows it
	Client  *managed.Client
}

// Host is what the app gives this package.
type Host struct {
	Folder     string // where the app keeps its files
	SignIn     func() (SignIn, bool)
	ChooseFile func() (string, error)            // the system's dialog
	SaveFile   func(name string) (string, error) // the same, for a new file
	// For copying: see files.go.
	Local        string // folder of this computer in which files wait that lie in the clipboard or are dragged
	Downloads    string // where files from devices arrive, unless the person chooses another place
	ChooseFiles  func() ([]string, error)
	ChooseFolder func() (string, error)
	ShowFolder   func(path string) error
	Clipboard    Clipboard
	// Drag lets the person drag files out of the window. They needn't be there yet: fetch gets them when
	// the button of the mouse is let go.
	Drag func(paths []string, fetch func() error) error
	Tell func(event string, data any) // the page
	// Window opens the one for the web page of a device: see web.go. nil: this system has none.
	Window func(browse.Begin) (PageWindow, error)
	OldMac bool  // it has no safe window, and the page says so
	Pages  fs.FS // that come with the app. VNC has one there
	// Desktop starts the helper for a Remote Desktop: see desktop.go.
	Desktop func() (*DesktopHelper, error)
	OneKey  bool // several people may use the same security key. Only for trying it out
	// InVPN says whether this app is connected with a VPN of the server on which the person is signed in. nil: nobody knows.
	InVPN func() bool
	// Installed says whether this computer has the agent, and Install puts it there: see installers.go. nil: not on this system.
	Installed func() bool
	Install   func(address, lineCode string, fetch Fetch) error
}

// Service is what the page can call.
type Service struct {
	host   Host
	memory memory
	policy attest.Policy
	key    securitykey.Token
	touch  touching

	mu       sync.Mutex // held while the link is made, so that there is only one
	link     *linked
	outside  *tunnel.Client // see outside.go. The connections with devices go through it, too, so it outlives the link
	refused  refusal
	renewed  time.Time         // when a certificate that Control refused was last replaced
	keyFiles map[string]string // chosen by the person in the system's own dialog
	// As last shown, by their IDs: list by pageID. waiting, newKeys and newPhones by their codes, so only what
	// the person has compared can be confirmed.
	list       map[string]papers.Device
	running    map[string]runs
	recordings map[string]papers.Recording
	waiting    map[string]text.KeyAgent
	toScan     map[string]bool             // those of waiting that want to be scanners
	arrived    map[string]appside.Newcomer // by the hash of their keys: these can be let in at once
	installers map[string]papers.Installer
	newKeys    map[string]papers.WaitingKey
	newPhones  map[string]papers.WaitingPhone
	adding     map[text.Hash]*adding // devices without a program of ours, by their entry. nil: made elsewhere
	draft      *draft                // the change that the page has shown last
	asks       map[string]any        // what waits for a yes, as last shown: see waiting.go
	touched    map[text.ID]bool      // connections that this person has approved here, own ones and those of others
	signed     map[text.Hash]bool    // steps of this app, so that nobody is told of what he has just done here
	alerted    time.Time             // when the server was last asked for alerts
	noAlerts   error                 // and why it hasn't given them
	visited    map[string]bool       // of these the page was opened already
	models     map[text.Hash]string  // of security keys

	wantsCode bool   // somebody with a security key confirms with the code from the phone here
	invited   string // the characters that this app shows for a further computer

	making     *making     // set-up that the server doesn't have yet
	registered *furtherKey // that a present one hasn't confirmed yet
	recovery   string      // chosen file

	sessionsMu sync.Mutex
	sessions   map[string]*session
	players    map[string]*player
	copies     []*copies
	dropped    []string // on the window. The page knows only how many
	place      string   // chosen by the person, instead of Downloads
	emptied    sync.Once
	clip       clip
	combos     *combos // nil: not on this system
}

func New(h Host) *Service {
	s := &Service{host: h, memory: memory{folder: h.Folder}, policy: securitykey.Policy(), sessions: map[string]*session{}, players: map[string]*player{}, combos: keyboard}
	s.key = openKey(s)
	s.forgetShown()
	return s
}

// forgetShown drops what belongs to a sign-in and was only shown, chosen or begun.
func (s *Service) forgetShown() {
	s.keyFiles, s.list = map[string]string{}, map[string]papers.Device{}
	s.running, s.recordings = map[string]runs{}, map[string]papers.Recording{}
	s.arrived, s.installers = map[string]appside.Newcomer{}, map[string]papers.Installer{}
	s.toScan = nil
	s.waiting, s.newKeys, s.newPhones = map[string]text.KeyAgent{}, map[string]papers.WaitingKey{}, map[string]papers.WaitingPhone{}
	s.adding, s.visited = map[text.Hash]*adding{}, map[string]bool{}
	s.draft, s.asks, s.touched, s.signed, s.alerted = nil, map[string]any{}, map[text.ID]bool{}, map[text.Hash]bool{}, time.Time{}
	s.noAlerts = nil
	s.making, s.registered, s.recovery, s.models = nil, nil, "", map[text.Hash]string{}
	s.wantsCode, s.invited = false, ""
}

// Problem is an error that the page explains in the person's language, by its code. Detail
// is for support, in English.
type Problem struct{ Code, Detail string }

func (p *Problem) Error() string { return p.Code + ": " + p.Detail }

func problem(code string, err error) error {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p
	}
	if err == nil || bare(err) {
		return &Problem{Code: code}
	}
	return &Problem{code, err.Error()}
}

// bare is for errors that say only that no more bytes come. That helps nobody.
func bare(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

const (
	codeSignedOut = "signed-out"
	codeServer    = "server"    // the server can't be asked, or its answer isn't one
	codeRelay     = "relay"     // Control can't be reached through the relay
	codeTunnel    = "tunnel"    // neither at the private port, nor at that of the tunnel, which is open
	codeOther     = "other-key" // the server has another main key than the remembered one
	codeUnknown   = "not-compared"
	codeDevice    = "device"      // the server shows the device with other keys, another name or group than somebody has confirmed
	codeAccess    = "access"      // the server shows steps of the access list that don't count
	codeOlder     = "older-state" // the server was put back to one, and a device knows a newer access list
	codeAsks      = "asks"        // the server wants something else signed than the person wants
	codeMemory    = "memory"      // remote.json or the app's own key can't be read

	// The same as codeRelay or codeTunnel, although the VPN of this server is connected (unreached).
	codeBlocked = "relay-blocked" // there the port is open for this person
	codeShut    = "relay-right"   // there it isn't, because this person has no right any more
)

// State is what the page shows before anything else.
type State struct {
	// Show is "" if there is nothing to show at all, "ready", "compare" or "changed", and before
	// that "setup" or "confirm".
	Show   string `json:"show"`
	Server string `json:"server"`
	// Code is the short code of the server's main key. With "confirm": what somebody types on the
	// server, or "" if another app has made it.
	Code string `json:"code"`
	// This person sees all running connections, and may end them. Everything else hangs on the
	// signed access list, see Access.
	Running bool `json:"running"`
	End     bool `json:"end"`
	// Own: the company lets this person add this computer, and it isn't there yet. Also for people with no right at all.
	Own bool `json:"own"`
	// None: the server has said that this person has no right here, or none any more. Otherwise with an empty Show it may just be starting.
	None bool `json:"none"`
	// Docker: the server runs in containers, so root types another line there.
	Docker bool `json:"docker"`
	// FileHere: the recovery file lies on this same computer.
	FileHere bool `json:"file_here"`
	// Permit is only for those who manage access. Domain is what the page proposes for the request.
	Permit *PermitState `json:"permit,omitempty"`
	Domain string       `json:"domain"`
}

// State asks the server whether there is something for this person.
func (s *Service) State() (State, error) {
	s.waitingRoom()
	in, ok := s.host.SignIn()
	if !ok {
		return State{}, nil
	}
	status, st, err := s.status(in)
	go s.signedIn(in)
	if status != nil && status.State == papers.StateOn {
		st.Own, st.None = s.mayAdd(in), err == nil && st.Show == ""
	}
	return st, err
}

// signedIn tells the server now and then that the sign-in goes on, which only the web address can hear. Nobody waits for it: everything else has gone over
// the link already, if there is one.
func (s *Service) signedIn(in SignIn) {
	if s.overLink(in) != nil {
		var x papers.Status
		_ = in.Client.Ask("/remote/status", nil, &x)
	}
}

// overLink is the link with Control, if there is one now. It has gone the local way if there is one. While it is just being made, nobody waits here: then
// the question goes to the web address.
func (s *Service) overLink(in SignIn) *http.Client {
	if !s.mu.TryLock() {
		return nil
	}
	defer s.mu.Unlock()
	if s.link == nil || s.link.Client != in.Client {
		return nil
	}
	return s.link.http
}

// asksAs is a question about this sign-in: over the link h, which has the same calls, and without one, or if the server is an older one, at the web
// address at which this person has signed in.
func (s *Service) asksAs(in SignIn, h *http.Client, path string, body, out any) error {
	if h != nil && onLink(h, "/v1/app"+strings.TrimPrefix(path, "/app"), body, out) == nil {
		return nil
	}
	return in.Client.Ask("/remote"+path, body, out)
}

func onLink(h *http.Client, path string, body, out any) error {
	ctx, stop := context.WithTimeout(context.Background(), askTime)
	defer stop()
	method, b := http.MethodGet, []byte(nil)
	if body != nil {
		var err error
		method = http.MethodPost
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	q, err := http.NewRequestWithContext(ctx, method, "http://control"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	res, err := h.Do(q)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(out)
}

func (s *Service) status(in SignIn) (*papers.Status, State, error) {
	return s.statusOver(in, s.overLink(in))
}

func (s *Service) statusOver(in SignIn, h *http.Client) (*papers.Status, State, error) {
	var status papers.Status
	if err := s.asksAs(in, h, "/status", nil, &status); err != nil {
		// A server without remote management doesn't know this call: 404, or its own page.
		if u, ok := errors.AsType[*managed.UnavailableError](err); ok && (u.Status == 0 || u.Status >= 500) {
			return nil, State{}, problem(codeServer, err)
		}
		return nil, State{}, nil
	}
	known, err := s.memory.server(in.Address)
	if err != nil {
		return nil, State{}, err
	}
	switch status.State {
	case papers.StateSetup, papers.StateConfirm:
		st, err := s.beforeOn(in, status.State, known != nil)
		st.Docker = status.Docker
		return nil, st, err
	case papers.StateOn:
	default:
		return nil, State{}, nil
	}
	if status.Server == nil || !slices.Contains(status.Permissions, papers.PermissionUse) {
		return &status, State{}, nil
	}
	if known == nil {
		if known, err = s.memory.isOn(in.Address, status.ServerID, status.MainKey); err != nil {
			return nil, State{}, err
		}
	}
	code, err := mainKeyCode(status.MainKey)
	if err != nil {
		return nil, State{}, problem(codeServer, err)
	}
	st := State{Show: "ready", Server: status.ServerName, Code: code, Docker: status.Docker,
		Running: slices.Contains(status.Permissions, papers.PermissionList), End: slices.Contains(status.Permissions, papers.PermissionEnd)}
	switch {
	case known == nil:
		st.Show = "compare"
	case known.MainKey != status.MainKey || known.ServerID != status.ServerID:
		st.Show = "changed"
	case slices.Contains(status.Permissions, papers.PermissionManage):
		st.FileHere = s.fileHere(in.Address, known)
		st.Permit, st.Domain = permitOf(&status, known.MainKey), domainOf(in.Address)
	}
	return &status, st, nil
}

func mainKeyCode(k text.Pair) (string, error) {
	h, err := text.Sum(text.KeyMain{Keys: k})
	return text.ShortCode(h), err
}

// ServerCompared remembers the server's main key. code is the one that the person has seen
// and compared.
func (s *Service) ServerCompared(code string) error {
	in, ok := s.host.SignIn()
	if !ok {
		return problem(codeSignedOut, nil)
	}
	status, st, err := s.status(in)
	if err != nil {
		return err
	}
	if st.Show != "compare" || st.Code != code {
		return problem(codeOther, errors.New("the server shows another main key now"))
	}
	return s.memory.addServer(in.Address, knownServer{ServerID: status.ServerID, MainKey: status.MainKey})
}

// refusal is the answer to the last question for certificates, if it was a no.
type refusal struct {
	client *managed.Client
	err    error
	at     time.Time
}

// linked is the link with Control, for one sign-in.
type linked struct {
	SignIn
	me       account
	papers   papers.Server // with the working keys of earlier times
	working  papers.Working
	way      way.Way
	keys     text.Hash // of this app
	computer string    // this one's name, as the certificate has it
	server   string    // its name
	made     time.Time
	conn     net.Conn
	http     *http.Client
}

type account struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Admin     bool   `json:"is_admin"`
}

// name is what others see beside the username. nil: the account has none that they could read.
func (a account) name() *string {
	n := strings.TrimSpace(a.FirstName + " " + a.LastName)
	if text.CheckName(n) != nil {
		return nil
	}
	return &n
}

// control returns the link with Control, and makes it if there is none.
func (s *Service) control(ctx context.Context) (*linked, error) {
	in, ok := s.host.SignIn()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != nil && (!ok || s.link.Client != in.Client) { // somebody else's
		s.dropLocked(s.link)
		s.noTunnel()
		s.link = nil
	}
	if !ok {
		return nil, problem(codeSignedOut, nil)
	}
	l, old := s.link, (*linked)(nil)
	if l != nil && time.Since(l.made) > newCertificates { // the new certificates come over the old link, if it is still there
		l, old = nil, l
		defer s.dropLocked(old)
	}
	if l != nil && l.http != nil {
		return l, nil
	}
	if l == nil {
		if r := s.refused; r.client == in.Client && time.Since(r.at) < afterRefusal {
			return nil, r.err
		}
		var err error
		if l, err = s.certificates(in, old); err != nil {
			if p, ok := errors.AsType[*Problem](err); ok && (p.Code == papers.CodeNotAllowed || p.Code == papers.CodeLimit) {
				s.refused = refusal{in.Client, err, time.Now()}
			}
			return nil, err
		}
		s.link = l
	}
	n := *l // whoever has the one before still reads it
	c, err := s.toControl(ctx, &n)
	if err != nil {
		if time.Since(l.made) > otherAddresses {
			s.link = nil
		}
		return nil, s.unreached(in, err)
	}
	n.conn, n.http = c, way.Requests(c)
	s.link = &n
	return &n, nil
}

// unreached says why nobody answers. In the VPN of this server the private port is open for everybody who may use remote management, so there
// "connect your VPN" would help nobody.
func (s *Service) unreached(in SignIn, err error) error {
	p := problem(codeRelay, err).(*Problem)
	if p.Code != codeRelay && p.Code != codeTunnel || !errors.Is(err, way.NotReached) || s.host.InVPN == nil || !s.host.InVPN() {
		return p
	}
	switch status, st, e := s.status(in); {
	case e != nil:
		return e
	case status == nil:
		return problem(papers.CodeOff, err)
	case st.Show == "":
		return &Problem{codeShut, err.Error()}
	}
	return &Problem{codeBlocked, err.Error()}
}

func (s *Service) dropLocked(l *linked) {
	if l.conn != nil {
		l.conn.Close()
	}
	l.conn, l.http = nil, nil
}

// certificates asks for what the link needs. The question and the answer are signed, and go
// over the ordinary way to the server, as this person on this registered computer.
func (s *Service) certificates(in SignIn, old *linked) (*linked, error) {
	var h *http.Client
	if old != nil {
		h = old.http
	}
	status, st, err := s.statusOver(in, h)
	switch {
	case err != nil:
		return nil, err
	case st.Show == "":
		return nil, problem(papers.CodeOff, nil)
	case st.Show == "compare":
		return nil, problem(codeUnknown, nil)
	case st.Show != "ready":
		return nil, problem(codeOther, nil)
	}
	working, err := s.working(in, *status.Server)
	if err != nil {
		return nil, err
	}
	var me account
	if h != nil {
		me = old.me
	} else if me, err = whoIs(in); err != nil {
		return nil, err
	}
	key, err := appKey(in.Address, me.ID)
	if err != nil {
		return nil, problem(codeMemory, err)
	}
	granted, err := s.askCertificates(in, h, working, key, me.ID)
	if err != nil {
		return nil, problem(codeServer, err)
	}
	w, err := way.New(working, key, *granted)
	if err != nil {
		return nil, problem(codeServer, err)
	}
	public, e1 := key.Public()
	classic, e2 := x509.ParseCertificate(w.Classic)
	if err := errors.Join(e1, e2); err != nil {
		return nil, problem(codeServer, err)
	}
	keys, err := text.Sum(text.KeyApp{MainKey: working.MainKey, Keys: public})
	if err != nil {
		return nil, problem(codeServer, err)
	}
	return &linked{SignIn: in, me: me, papers: *status.Server, working: working, way: w, keys: keys, computer: classic.Subject.CommonName, server: status.ServerName, made: time.Now()}, nil
}

// working are the server's working keys, never older ones than this app knows: the server could have been put back, or been hacked with
// stolen ones.
func (s *Service) working(in SignIn, server papers.Server) (papers.Working, error) {
	w, err := server.Working()
	if err != nil {
		return w, problem(codeServer, err)
	}
	return w, s.memory.newerList(in.Address, w.List.Number)
}

func whoIs(in SignIn) (me account, err error) {
	if err = in.Client.Ask("/auth/me", nil, &me); err == nil && (me.ID == "" || me.Username == "") {
		err = errors.New("the server doesn't say who is signed in")
	}
	if err != nil {
		return me, problem(codeServer, err)
	}
	return me, nil
}

func (s *Service) askCertificates(in SignIn, h *http.Client, w papers.Working, key sign.Key, person string) (*text.Certificates, error) {
	public, err := key.Public()
	if err != nil {
		return nil, err
	}
	keys, err := text.Sum(text.KeyApp{MainKey: w.MainKey, Keys: public})
	if err != nil {
		return nil, err
	}
	q := text.QuestionAppCertificate{MainKey: &w.MainKey, Person: person, Installation: in.Device, Public: public}
	rand.Read(q.Random[:])
	signed, err := key.Sign(q)
	if err != nil {
		return nil, err
	}
	var reply text.Signed
	if err := s.asksAs(in, h, "/app/certificate", signed, &reply); err != nil {
		return nil, coded(err)
	}
	a, err := papers.OpenAnswer[text.AnswerAppCertificate](w, keys, q.Random, reply)
	if err != nil {
		return nil, err
	}
	if a.Granted == nil {
		return nil, &Problem{papers.CodeNotAllowed, a.Result}
	}
	return a.Granted, nil
}

// coded gets the code out of a refusal on port 443.
func coded(err error) error {
	var e papers.Error
	if a, ok := errors.AsType[*managed.APIError](err); ok && json.Unmarshal(a.Body, &e) == nil && e.Code != "" {
		return &Problem{e.Code, e.Error}
	}
	return err
}

// ask sends a request to Control, over the link. out is nil if the answer has nothing in it,
// and a *[]byte gets a part of a recording. Control refuses a certificate from before the
// person signed out or got another password, so then the app asks once for a new one. A link
// may have broken long ago, for example while the computer slept: then it makes a new one.
func (s *Service) ask(ctx context.Context, method, path string, body, out any) (*linked, error) {
	l, err := s.askOnce(ctx, method, path, body, out)
	if p, ok := errors.AsType[*Problem](err); ok && (p.Code == papers.CodeNotAllowed && s.renew(l) || p.Code == codeRelay && l != nil) {
		l, err = s.askOnce(ctx, method, path, body, out)
	}
	return l, err
}

func (s *Service) renew(l *linked) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l == nil || time.Since(s.renewed) < afterRefusal {
		return false
	}
	if s.link == l {
		s.dropLocked(l)
		s.link = nil
	}
	s.renewed = time.Now()
	return true
}

// later is for an answer that may not be there yet: 202. nil in out: there is nothing in it.
type later struct {
	out  any
	over bool
	// meanwhile is what a 202 says, if it says something.
	meanwhile any
}

// askOnce returns the link also if it was there but has broken before its time was over.
func (s *Service) askOnce(ctx context.Context, method, path string, body, out any) (*linked, error) {
	most, wait := int64(maxAnswer), askTime
	raw, isRaw := out.(*[]byte)
	if isRaw {
		most, wait = maxPart, loadTime
	}
	switch out.(type) {
	case *papers.Seen, *later: // another device, or ProIdentity, has to answer first
		wait = lookWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	l, err := s.control(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	client := l.http
	s.mu.Unlock()
	if client == nil {
		return nil, problem(codeRelay, errors.New("the link has just ended"))
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://control"+path, strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	if code, ok := ctx.Value(codeFor{}).(string); ok {
		req.Header.Set(papers.CodeHeader, code)
	}
	res, err := client.Do(req)
	var answer []byte
	if err == nil {
		defer res.Body.Close()
		answer, err = io.ReadAll(io.LimitReader(res.Body, most+1))
	}
	if err != nil { // the next one makes a new link
		s.mu.Lock()
		if l.http == client {
			s.dropLocked(l)
		}
		s.mu.Unlock()
		if ctx.Err() != nil {
			l = nil
		}
		return l, problem(codeRelay, err)
	}
	if int64(len(answer)) > most {
		return l, problem(codeTooLarge, nil)
	}
	if res.StatusCode/100 != 2 {
		var e papers.Error
		if json.Unmarshal(answer, &e) != nil || e.Code == "" {
			e = papers.Error{Code: codeServer, Error: res.Status}
		}
		_, isLater := out.(*later)
		if e.Code == papers.CodeOldList && method == http.MethodGet && !isLater { // nobody wants to change anything here
			e.Code = codeOlder
		}
		if e.Until > 0 { // the page says until when
			e.Error = strconv.FormatInt(e.Until, 10)
		}
		return l, &Problem{e.Code, e.Error}
	}
	if x, ok := out.(*later); ok {
		if x.over = res.StatusCode != http.StatusAccepted; x.over {
			out = x.out
		} else if out = x.meanwhile; out == nil || len(answer) == 0 {
			return l, nil
		}
	}
	if isRaw {
		*raw = answer
	} else if out != nil {
		if err := json.Unmarshal(answer, out); err != nil {
			return nil, problem(codeServer, err)
		}
	}
	return l, nil
}

// SignedOut ends everything that belongs to the sign-in.
func (s *Service) SignedOut() {
	s.CancelKey()
	s.sessionsMu.Lock()
	for _, x := range s.sessions {
		x.end()
	}
	for _, p := range s.players {
		p.close()
	}
	clear(s.sessions)
	clear(s.players)
	s.dropped = nil
	s.sessionsMu.Unlock()
	s.forgetCopies(func(*copies) bool { return true })
	_ = os.RemoveAll(s.waitingRoom())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != nil {
		s.dropLocked(s.link)
	}
	s.noTunnel()
	s.link, s.refused = nil, refusal{}
	s.forgetShown()
}
