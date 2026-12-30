//go:build linux

package remote

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/remotehook"
	"proidentity/internal/requestip"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The calls on port 443. They say who the server is and hand out certificates. Nothing here
// opens, joins or watches a connection.

func (c *Control) Routes(open, signedIn chi.Router, who func(*http.Request) remotehook.Caller) {
	c.agentCalls(open.With(afterwards))
	signedIn = signedIn.With(afterwards, ownComputer(who))
	with := func(f func(http.ResponseWriter, *http.Request, remotehook.Caller)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { f(w, r, who(r)) }
	}
	signedIn.Get("/remote/status", with(c.webStatus))
	signedIn.Post("/remote/setup/ask", with(c.maySetUp(c.askSetup)))
	signedIn.Post("/remote/setup", with(c.maySetUp(c.takeSetup)))
	signedIn.Post("/remote/app/certificate", with(c.appCertificate))
	signedIn.Post("/remote/app/tunnel", with(c.appTunnel))
	signedIn.Get("/remote/own", with(c.own))
	signedIn.Get("/remote/computer", with(c.newComputer))
	c.panelRoutes(signedIn, who)
}

// ownComputer stands before every call of somebody who is signed in. As with all changes under
// /admin/, a sign-in of an app changes something only from its own computer. A copied one lacks the
// proof.
func ownComputer(who func(*http.Request) remotehook.Caller) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := who(r); r.Method != http.MethodGet && p.SignedInOn != "" && p.Installation == "" {
				refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this sign-in belongs to a computer, and the request doesn't come from there"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

const (
	maxQuestion   = 64 << 10
	mostStrangers = 4 // whose question is looked at in the same moment
)

var errOff = errors.New("remote management is off")

// afterwards stands before every call, on 443, at the local place and over a link: the answer goes out when the call has returned. Many calls write it
// while they hold c.mu, and whoever took no byte of it would hold everybody.
func afterwards(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := &answered{ResponseWriter: w}
		h.ServeHTTP(a, r)
		if a.status != 0 {
			w.WriteHeader(a.status)
			_, _ = w.Write(a.body.Bytes())
		}
	})
}

type answered struct {
	http.ResponseWriter
	status int // 0: nothing was written, or it has gone out already
	body   bytes.Buffer
}

func (a *answered) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answered) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

// atOnce is only for files and the line to a device, which hold nothing meanwhile.
func atOnce(w http.ResponseWriter) http.ResponseWriter {
	if a, ok := w.(*answered); ok {
		return a.ResponseWriter
	}
	return w
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code string, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	e := papers.Error{Error: err.Error(), Code: code}
	if l, ok := errors.AsType[*later](err); ok {
		e.Until = l.until.Unix()
	}
	_ = json.NewEncoder(w).Encode(e)
}

// refusePerson tells a refusal from a database that doesn't answer.
func refusePerson(w http.ResponseWriter, err error) {
	if errors.Is(err, errNotAllowed) {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, err)
		return
	}
	log.Printf("ERROR: remote management: %v", err)
	refuse(w, http.StatusServiceUnavailable, papers.CodeOff, errors.New("the server's database doesn't answer"))
}

func body[T any](w http.ResponseWriter, r *http.Request, v *T) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxQuestion)).Decode(v)
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
	}
	return err == nil
}

// working are the keys while remote management is on, otherwise nil.
func (c *Control) working() *keys {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return nil
	}
	return c.keys
}

func signInOf(who remotehook.Caller) signIn {
	return signIn{Person: who.Person, Installation: who.Installation, TokenVersion: who.TokenVersion, Session: who.Session, Until: who.Until}
}

func (c *Control) webStatus(w http.ResponseWriter, _ *http.Request, who remotehook.Caller) {
	p, err := c.people.account(who.Person)
	if err != nil {
		refusePerson(w, err)
		return
	}
	c.renewed(who)
	name := c.people.serverName()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := papers.Status{State: c.state(), Docker: c.host.Containers}
	if out.State != papers.StateOn {
		if p.Admin { // the panel is where a full admin switches it on, and the app where one sets it up
			out.Permissions = []string{papers.PermissionPanel}
		}
		if p.Admin && out.State != papers.StateOff {
			out.Permissions = append(out.Permissions, papers.PermissionUse)
		}
		reply(w, out)
		return
	}
	if s := c.standing(who.Person, p); s.use {
		out.ServerID, out.ServerName, out.Server, out.Permit, out.Local = c.keys.private.Server, name, &c.keys.server, c.permit.Signed, c.local()
		for permission, has := range map[string]bool{papers.PermissionUse: true, papers.PermissionList: true, papers.PermissionManage: s.manages,
			papers.PermissionEnd: s.manages || s.admin, papers.PermissionPanel: s.admin, papers.PermissionWatch: s.watch, papers.PermissionRecordings: s.recordings} {
			if has {
				out.Permissions = append(out.Permissions, permission)
			}
		}
		slices.Sort(out.Permissions)
	}
	reply(w, out)
}

// renewed finds the app that this sign-in has entered, and notes that the sign-in lasts longer
// now. So a terminal ends when a sign-in has run out, but not when the app has renewed it.
func (c *Control) renewed(who remotehook.Caller) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return
	}
	i := slices.IndexFunc(c.setup.Apps, func(a app) bool {
		return a.Installation == who.SignedInOn && a.Person == who.Person && a.Session == who.Session && a.TokenVersion == who.TokenVersion
	})
	if i < 0 || who.Until <= c.setup.Apps[i].Until {
		return
	}
	c.setup.Apps[i].Until = who.Until
	if err := c.save(); err != nil {
		log.Printf("ERROR: remote management: %v", err)
	}
}

// question reads what a device sends to 443. Whoever doesn't name our main key hears the same as from a server on which it is off, so nobody on
// the internet finds out here that remote management is on. Of all who aren't known here only a few are looked at in the same moment, or a flood
// of signatures would take the time of the VPN server: a known device has its own place. done ends it.
func (c *Control) question(w http.ResponseWriter, r *http.Request) (k *keys, s text.Signed, done func()) {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxQuestion)).Decode(&s) // first, so that it lasts as long as when it is off
	var asker text.Hash
	if k = c.working(); k != nil && err == nil {
		asker, err = papers.Asker(k.MainKey, s)
	}
	if k == nil || err != nil {
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return nil, s, nil
	}
	if _, here := c.publicKeyOf(asker); here {
		return k, s, func() {}
	}
	select {
	case c.strangers <- struct{}{}:
		return k, s, func() { <-c.strangers }
	default:
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errTooMany)
		return nil, s, nil
	}
}

// ask answers the devices. Everybody can send something here, so only signatures count. A device
// that is known here counts by its keys: strangers can't use up its place, whatever addresses they
// have. Over its link (over isn't nil) a device asks only for itself: from there nobody could tell where somebody else has come from.
func (c *Control) ask(w http.ResponseWriter, r *http.Request, over *device) {
	k, s, done := c.question(w, r)
	if k == nil {
		return
	}
	defer done()
	if asker, err := papers.Asker(k.MainKey, s); over != nil && (err != nil || asker != over.sum) {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this link belongs to another device"))
		return
	}
	address := requestip.ClientIP(r)
	var answer func() (text.Labeled, error)
	var known text.Hash
	var err error
	switch text.LabelOf(s.Text) {
	case text.Label(text.QuestionJoin{}):
		answer = func() (text.Labeled, error) { return c.join(k, s, address) }
		if q, _, e := papers.OpenJoin(k.MainKey, s); e == nil {
			if _, here := c.publicKeyOf(q.Keys); here { // a branch office may have one address for all
				known = q.Keys
			}
		}
	case text.Label(text.QuestionUpdate{}):
		var q text.QuestionUpdate
		if q, err = papers.OpenQuestion[text.QuestionUpdate](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceUpdate(k, q) }
		}
	case text.Label(text.QuestionGone{}):
		var q text.QuestionGone
		if q, err = papers.OpenQuestion[text.QuestionGone](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceGone(k, q) }
		}
	case text.Label(text.QuestionStatus{}):
		var q text.QuestionStatus
		if q, err = papers.OpenQuestion[text.QuestionStatus](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceStatus(k, q) }
		}
	case text.Label(text.QuestionCertificate{}):
		var q text.QuestionCertificate
		if q, err = papers.OpenQuestion[text.QuestionCertificate](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceCertificate(k, q) }
		}
	case text.Label(text.QuestionVPN{}):
		var q text.QuestionVPN
		if q, err = papers.OpenQuestion[text.QuestionVPN](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceVPN(k, q, address) }
		}
	case text.Label(text.QuestionTunnel{}):
		var q text.QuestionTunnel
		if q, err = papers.OpenQuestion[text.QuestionTunnel](k.MainKey, s, c.publicKeyOf); err == nil {
			known, answer = q.Keys, func() (text.Labeled, error) { return c.deviceTunnel(k, q) }
		}
	default:
		err = errors.New("unknown question")
	}
	if known != (text.Hash{}) && !c.limits.ok("device "+name(known), 20, time.Minute) || known == (text.Hash{}) && !c.limits.stranger("ask", address, 20, time.Minute) {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many questions"))
		return
	}
	var a text.Labeled
	if err == nil {
		a, err = answer()
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
		return
	}
	if _, err := c.isAt(known, address, address); err != nil { // its question has come through the VPN. An agent of 0.8.0 says no more than that
		log.Printf("ERROR: remote management: %v", err)
	}
	c.sign(w, k, a)
}

func (c *Control) sign(w http.ResponseWriter, k *keys, answer text.Labeled) {
	signed, err := k.settings.Sign(answer)
	if err != nil {
		log.Printf("ERROR: remote management: %v", err)
		refuse(w, http.StatusInternalServerError, papers.CodeInvalid, errors.New("the answer can't be signed"))
		return
	}
	reply(w, signed)
}

// appAsks reads a question of an app on port 443: of somebody who may use remote management, on an own computer that has proven itself by
// encrypting this question. k is nil if it was refused.
func (c *Control) appAsks(w http.ResponseWriter, r *http.Request, who remotehook.Caller, what string) (k *keys, in signIn, p person, s text.Signed) {
	k = c.working()
	if k == nil {
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return
	}
	in = signInOf(who)
	err := errNotAllowed
	if who.Installation != "" {
		p, err = c.people.person(in)
	}
	if err != nil {
		refusePerson(w, err)
		return nil, in, p, s
	}
	if err := c.fits(mayUse, app{signIn: in}, p); err != nil {
		refuseWith(w, err)
		return nil, in, p, s
	}
	if !c.limits.ok(what+" "+who.Installation, 30, time.Hour) {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many questions of this computer"))
		return nil, in, p, s
	}
	if !body(w, r, &s) {
		return nil, in, p, s
	}
	return k, in, p, s
}

// appCertificate lets an app in for a day.
func (c *Control) appCertificate(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	k, in, p, s := c.appAsks(w, r, who, "certificate")
	if k == nil {
		return
	}
	q, sum, err := papers.OpenAppCertificate(k.MainKey, s)
	if err == nil && (q.Person != who.Person || q.Installation != who.Installation) {
		err = errors.New("the question is of another person or computer than the sign-in")
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
		return
	}
	id, addresses, err := c.enter(app{signIn: in, Keys: q.Public, Since: time.Now().Unix(), Address: requestip.ClientIP(r)})
	if err != nil {
		log.Printf("ERROR: remote management: %v", err)
		refuse(w, http.StatusInternalServerError, papers.CodeInvalid, errors.New("the server can't store it"))
		return
	}
	granted, err := k.certificates(link.Identity{Role: link.App, ID: id}, p.Computer, q.Public, addresses)
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
		return
	}
	c.sign(w, k, text.AnswerAppCertificate{Granted: granted,
		AnswerHead: text.AnswerHead{MainKey: k.MainKey, Keys: sum, Random: q.Random, Time: uint64(time.Now().Unix()), Result: "ok"}})
}

// enter notes the app of an installation in place of the one before. With the same person
// and keys it stays the same. Otherwise it gets a new ID, and the old certificates end here.
func (c *Control) enter(a app) (text.ID, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return a.ID, nil, errOff
	}
	before := c.setup.Apps
	a.ID = papers.NewID()
	for _, o := range before {
		if o.Installation == a.Installation && o.Person == a.Person && o.Keys == a.Keys {
			a.ID = o.ID
		}
	}
	c.setup.Apps = append(slices.DeleteFunc(slices.Clone(before), func(o app) bool {
		return o.Installation == a.Installation || time.Since(time.Unix(o.Since, 0)) > 30*24*time.Hour
	}), a)
	if err := c.save(); err != nil {
		c.setup.Apps = before
		return a.ID, nil, err
	}
	return a.ID, c.relayAddresses(), nil
}

// relayAddresses are where apps and devices try to reach the relay.
func (c *Control) relayAddresses() (list []string) {
	if c.host.Containers { // Docker has opened it there, and passes it on
		for _, a := range c.setup.Listen {
			list = append(list, netip.AddrPortFrom(a, c.setup.Port).String())
		}
	}
	for _, s := range c.wanted(&c.relay) {
		if s.Net == "tcp" && !s.Own {
			list = append(list, s.Addr.String())
		}
	}
	return list
}
