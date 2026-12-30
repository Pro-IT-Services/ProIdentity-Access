//go:build linux

package remote

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// session is what Control knows of a terminal, a screen, or somebody who watches one: who, on which
// device and since when. What goes through it nobody here can read.
type session struct {
	app     app
	person  person
	device  *device
	target  *access.Target // the session is with this one, which the device reaches. Nil: with the device itself
	name    string         // of the device or the target, when it began
	through string         // of the device, if there is a target
	value   chan text.Random
	ticket  text.TicketSession // what the person has to approve, once the device has given its value
	granted bool               // everybody has approved it who has to, and the ticket is signed
	by      access.By          // who has approved it, once it is granted. The session ends with the key in it
	others  *others            // while others have to agree to it
	agreers today              // those who have said yes by a rule, when somebody has looked last
	asked   time.Time          // when it was allowed to go on the last time
	until   time.Time
	runs    bool // the device or the relay has said that app and device have met
	relayed bool // the relay has said it
	hidden  bool // the log says that the relay doesn't
	since   int64
	watched *text.ID // the session that this one watches
	scans   *text.ID // the session whose files a scanner checks here. Nobody sees this one: it ends with the other
	logged  bool     // that it watches
	gap     bool     // the device can't record it now
	ender   string   // who has ended it
}

func (s *session) kind() string { return s.ticket.Kind }

// where is the line in the list of devices with which the session is.
func (s *session) where() text.ID {
	if s.target != nil {
		return s.target.ID
	}
	return s.device.ID
}

// kindWords are for the log.
var kindWords = map[string]string{text.SessionTerminal: "the terminal", text.SessionScreen: "the screen session", text.SessionScreenView: "the screen session (only sees)",
	text.SessionWatch: "the live view", text.SessionScan: "the check of files", text.SessionWeb: "the web page", text.SessionDesktop: "the remote desktop", text.SessionVNC: "the VNC session"}

// abilityWords stand behind them.
func abilityWords(abilities []string) string {
	to, from := slices.Contains(abilities, text.AbilityCopyTo), slices.Contains(abilities, text.AbilityCopyFrom)
	switch {
	case to && from:
		return " with copying files to the device and from it"
	case to:
		return " with copying files to the device"
	case from:
		return " with copying files from the device"
	}
	return ""
}

// still is nil if the person may do today what was approved, or is about to be. The caller holds c.mu.
func (s *session) still(c *Control, p person) error {
	if s.scans != nil {
		o := c.sessions[*s.scans]
		if _, ok := c.list.Scanner(s.device.sum); !ok || o == nil || !o.granted || o.app.ID != s.app.ID {
			return errNoLonger
		}
		return o.still(c, p)
	}
	if s.granted {
		switch err := c.now(s.app.Person, p, s.agreers).Still(s.by, place(s.device, s.target), s.kind(), s.ticket.Abilities...); {
		case errors.Is(err, access.ErrKeyGone):
			return errKeyGone
		case errors.Is(err, access.ErrOthers) && c.list.Others(place(s.device, s.target).Keys) == 0:
			return errAgreed
		case errors.Is(err, access.ErrOthers), errors.Is(err, access.ErrOnlyKey):
			return errCritical
		case errors.Is(err, access.ErrCritical):
			return errNotThere
		case err != nil && s.by.Until > 0 && time.Now().Unix() >= int64(s.by.Until):
			return errLimited
		case err != nil:
			return errNoLonger
		}
	}
	if !c.can(s.app.Person, p, s.device, s.target, s.kind()) || slices.ContainsFunc(s.ticket.Abilities, func(a string) bool { return !c.can(s.app.Person, p, s.device, s.target, a) }) {
		return errNoLonger
	}
	return nil
}

func (s *session) words() string {
	return fmt.Sprintf("%s of %q from %q", kindWords[s.kind()], s.person.Username, s.person.Computer)
}

const (
	maxSessions = 7 // of one app and on one device, beside their link with Control
	valueTime   = 10 * time.Second
	// approveTime is as long as the device remembers its value (access.Values).
	approveTime = 15 * time.Minute
	// A device asks every 20 seconds. If it doesn't, the session ends here, too.
	silence = 90 * time.Second
	// So long a device may be gone. Without this somebody would type into a window whose device
	// has no power any more.
	away = 10 * time.Second
	// After a new start this server knows no session any more. So long the relay lets them go
	// on. Meanwhile the devices are back, ask, and can tell the people why it ends.
	afterStart = 30 * time.Second
	// The relay names a new session at once, and all of them every ten seconds.
	relayTime = 15 * time.Second
)

// goodbye is how long a device has to tell the person why a session ends. Then the relay cuts it.
var goodbye = 3 * time.Second

// newSession asks the device for a one-time value, and gives the text that the person has to
// approve. Nothing is open yet.
func (c *Control) newSession(w http.ResponseWriter, r *http.Request, a app, p person) {
	var ask papers.AskSession
	if !body(w, r, &ask) {
		return
	}
	id, s, err := c.begin(a, p, ask)
	if err != nil {
		refuseWith(w, err)
		return
	}
	ready := false
	defer func() {
		if !ready {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.end(id, "it wasn't opened")
		}
	}()
	if err := c.nobodyLeft(id, s); err != nil {
		refuseWith(w, err)
		return
	}
	var value text.Random
	select {
	case value = <-s.value:
	case <-time.After(valueTime):
		refuse(w, http.StatusConflict, papers.CodeNotConnected, errors.New("the device doesn't answer"))
		return
	case <-r.Context().Done():
		return
	}
	c.mu.Lock()
	s.ticket.AgentValue = value
	b, err := text.Bytes(access.Connection(s.ticket))
	c.mu.Unlock()
	if err != nil {
		refuseWith(w, err)
		return
	}
	ready = true
	reply(w, papers.Asked{Text: b})
}

// begin notes a session if it may be, by the signed list and by today's tables.
func (c *Control) begin(a app, p person, ask papers.AskSession) (id text.ID, s *session, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return id, nil, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	var watched *text.ID
	d, target := c.at(ask.Agent)
	shows := c.shows(a.Person, p)
	switch ask.Kind {
	case text.SessionTerminal, text.SessionScreen, text.SessionScreenView, text.SessionWeb, text.SessionDesktop, text.SessionVNC:
		if !shows(d, target) {
			return id, nil, errNoTarget
		}
		if target != nil && !target.Has(ask.Kind) || target == nil && (ask.Kind == text.SessionWeb || ask.Kind == text.SessionVNC) {
			return id, nil, invalid("this device has nothing of that kind, or nobody has looked there yet")
		}
		if target == nil && ask.Kind == text.SessionDesktop && !d.can.Desktop {
			return id, nil, invalid("Remote Desktop is switched off on %q, or it isn't a Windows Server", d.Name)
		}
	case text.SessionWatch:
		o := c.sessions[ask.Watch]
		if o == nil || !o.runs || o.watched != nil || o.scans != nil || !c.can(a.Person, p, o.device, o.target, ask.Kind) {
			return id, nil, errNotRunning
		}
		if err := c.older(false); err != nil {
			return id, nil, err
		}
		d, target, watched = o.device, o.target, &ask.Watch
	default:
		return id, nil, invalid("unknown kind of session")
	}
	if err := papers.CheckAbilities(ask.Kind, target != nil, ask.Abilities); err != nil {
		return id, nil, invalid("%v", err)
	}
	me, ok := c.list.Person(a.Person)
	list, at := c.now(a.Person, p), place(d, target)
	abilities := list.Abilities(a.Person, at, ask.Kind, target != nil)
	switch {
	case !ok || len(me.Keys)+len(me.Computers)+len(me.Phones) == 0:
		return id, nil, &refusal{http.StatusForbidden, papers.CodeNoKey, "nobody has confirmed a security key or phone of this person yet"}
	case !c.can(a.Person, p, d, target, ask.Kind):
		return id, nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this person has no right to that on this device"}
	case slices.ContainsFunc(ask.Abilities, func(a string) bool { return !slices.Contains(abilities, a) }):
		return id, nil, &refusal{http.StatusConflict, papers.CodeOldList, "this person may not copy files there, or not any more"}
	case !d.Rules && list.ByRule(a.Person, at, append([]string{ask.Kind}, ask.Abilities...)...):
		return id, nil, &refusal{http.StatusConflict, papers.CodeOldAgent, fmt.Sprintf("the agent on %q doesn't know rules for one machine yet. It updates itself, and then this works", d.Name)}
	}
	why, err := c.reason(list, a.Person, at, ask)
	if err != nil {
		return id, nil, err
	}
	if ask.Kind == text.SessionTerminal && target == nil {
		if why := c.unusable(d, shows); why != nil {
			return id, nil, why
		}
	}
	if d.events == nil {
		return id, nil, &refusal{http.StatusConflict, papers.CodeNotConnected, "the device isn't connected"}
	}
	// Somebody who asks for the same once more has given up the first one.
	where := d.ID
	if target != nil {
		where = target.ID
	}
	for other, o := range c.sessions {
		if (o.app.ID == a.ID || o.others != nil && o.app.Person == a.Person) && o.where() == where && !o.granted && (o.watched == nil) == (watched == nil) {
			c.end(other, "it was asked for again")
		}
	}
	ofApp, onDevice := 0, 0
	for _, o := range c.sessions {
		if o.app.ID == a.ID && o.scans == nil {
			ofApp++
		}
		if o.device == d && o.granted {
			onDevice++
		}
	}
	if ofApp >= maxSessions || onDevice >= maxSessions || !c.limits.ok("session "+a.ID.String(), 10, time.Minute) {
		return id, nil, &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many sessions"}
	}
	k := c.keys
	appKeys, err := text.Sum(text.KeyApp{MainKey: k.MainKey, Keys: a.Keys})
	if err != nil {
		return id, nil, err
	}
	now := time.Now()
	id = papers.NewID()
	s = &session{app: a, person: p, device: d, name: d.Name, value: make(chan text.Random, 1), asked: now, until: now.Add(access.Longest), watched: watched}
	s.person.Username = me.Username // the list names people. The device checks that
	s.ticket = text.TicketSession{MainKey: k.MainKey, List: k.List.Number, Session: id, Agent: d.ID, AgentKeys: d.sum, Device: d.Name, App: a.ID, AppKeys: appKeys, Computer: p.Computer,
		Person: a.Person, Username: me.Username, Kind: ask.Kind, Watched: watched, Abilities: ask.Abilities, Access: c.list.Number, Asked: uint64(now.Unix()), Until: uint64(s.until.Unix()), Why: why}
	if target != nil {
		s.target, s.name, s.through, s.ticket.Target = target, target.Name, d.Name, target.Named()
	}
	c.sessions[id] = s
	d.events.send(papers.Event{Do: papers.DoValue, Session: id})
	return id, s, nil
}

// approve is the person's approval with a security key.
func (c *Control) approve(w http.ResponseWriter, r *http.Request, a app, p person) {
	var yes papers.Approval
	if !body(w, r, &yes) {
		return
	}
	id, s, err := c.waitsFor(r.PathValue("id"), a)
	if err == nil && yes.Phone != nil {
		err = errOnlyAsked
	}
	if err == nil && !c.limits.ok("approval "+a.ID.String(), 20, time.Minute) {
		err = &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many tries"}
	}
	var t text.Signed
	if err == nil {
		t, err = c.grant(id, s, p, yes, func() error {
			if yes.Computer == nil {
				return nil
			}
			return c.code(r, a, p)
		})
	}
	if errors.Is(err, access.ErrOthers) { // nobody is asked before everything about the own approval is right, also its code
		if err = nil; yes.Computer != nil {
			err = c.code(r, a, p)
		}
		if err == nil {
			err = c.askOthers(id, s, yes)
		}
		if err == nil {
			c.mu.Lock()
			missing := c.list.Lacks(s.asks(*c.list), nil)
			c.mu.Unlock()
			c.stillWaits(w, s, nil, missing)
			return
		}
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Granted{Ticket: t})
}

// waitsFor finds a session of this app that nobody has approved yet.
func (c *Control) waitsFor(session string, a app) (id text.ID, s *session, err error) {
	id, err = text.ParseID(session)
	c.mu.Lock()
	defer c.mu.Unlock()
	if s = c.sessions[id]; err != nil || s == nil || s.app.ID != a.ID || s.granted || s.ticket.AgentValue == (text.Random{}) {
		return id, nil, &refusal{http.StatusNotFound, papers.CodeNotFound, "nobody waits for this approval any more"}
	}
	return id, s, nil
}

// grant signs the ticket if the person has approved exactly this session, and enough others have, too, if they have to. The device checks all of it once more, by itself (access.Door), so an error here opens nothing there.
// access.ErrOthers: only those are missing. last is what is asked when everything else is right: the code from the phone.
func (c *Control) grant(id text.ID, s *session, p person, yes papers.Approval, last func() error, others ...papers.Approval) (t text.Signed, err error) {
	gone := &refusal{http.StatusConflict, papers.CodeNotConnected, "the device isn't connected any more"}
	c.mu.Lock()
	if !c.on() || c.sessions[id] != s || s.granted || s.device.State != accepted {
		c.mu.Unlock()
		return t, gone
	}
	list, device, ticket := c.now(s.app.Person, p, s.agreers), s.device.entry, s.ticket
	ticket.Made = uint64(time.Now().Unix())
	line := s.line(sessionApproved, id)
	line.Detail = kindWords[s.kind()] + abilityWords(s.ticket.Abilities) + ", "
	if s.watched != nil {
		line.Kind = watchBegin
		if o := c.sessions[*s.watched]; o != nil {
			line.Detail = o.words() + ", number " + s.watched.String() + ", "
		}
	}
	c.mu.Unlock()
	by, err := list.AllowsThrough(c.policy, device, s.target, ticket, yes, others...)
	if errors.Is(err, access.ErrOthers) {
		return t, err
	}
	if err != nil {
		log.Printf("remote management: the approval of %q for %q is refused: %v", s.person.Username, s.name, err)
		switch {
		case errors.Is(err, access.ErrOnlyKey):
			return t, errOnlyKey
		case errors.Is(err, access.ErrNobody):
			return t, errNobody
		case errors.Is(err, access.ErrWhy):
			return t, &refusal{http.StatusConflict, papers.CodeOldList, "somebody has just changed who has to agree to this. Connect again"}
		}
		return t, &refusal{http.StatusForbidden, papers.CodeNotAllowed, err.Error()}
	}
	if last != nil {
		if err := last(); err != nil {
			return t, err
		}
	}
	line.Detail += "approved with " + with(yes, by.Key)
	if ticket.Why != nil {
		line.Reason = *ticket.Why
	}
	if len(by.Agreed) > 0 {
		var names []string
		for _, o := range by.Agreed {
			names = append(names, fmt.Sprintf("%q", o.Username))
		}
		line.Detail += ", agreed by " + strings.Join(names, ", ")
	}
	if err := c.record(line); err != nil {
		return t, err
	}
	if by.Critical && by.Alone {
		line.Kind, line.Detail, line.Reason = papers.AlertAlone, kindWords[s.kind()], ""
		if err := c.record(line); err != nil {
			return t, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() || c.sessions[id] != s || s.granted || s.device.events == nil {
		return t, gone
	}
	if s.others != nil && s.others.no != "" { // since a moment, too
		return t, &refusal{http.StatusForbidden, papers.CodeRefused, fmt.Sprintf("%q has said no", s.others.no)}
	}
	s.granted, s.by = true, by
	if err := s.still(c, p); err != nil { // since a moment
		s.granted = false
		return t, &refusal{http.StatusForbidden, papers.CodeNotAllowed, err.Error()}
	}
	if t, err = c.keys.tickets.Sign(ticket); err != nil {
		s.granted = false
		return t, err
	}
	s.logged, s.asked, s.others = s.watched != nil, time.Now(), nil
	s.device.events.send(papers.Event{Do: papers.DoTicket, Session: id, Ticket: &t, Approval: &yes, Others: others})
	return t, nil
}

// with names the key of an approval, for the log.
func with(a papers.Approval, key text.Hash) string {
	if a.Phone != nil {
		return "the phone " + text.ShortCode(key)
	}
	if a.Computer != nil {
		return "the code from the phone, on the computer " + text.ShortCode(key)
	}
	return "the security key " + text.ShortCode(key)
}

// value is the device's one-time value for a session.
func (c *Control) value(w http.ResponseWriter, r *http.Request, d *device) {
	var v papers.Value
	if !body(w, r, &v) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[v.Session]
	if s == nil || s.device != d || len(v.Value) != len(text.Random{}) {
		refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("no such session"))
		return
	}
	select {
	case s.value <- text.Random(v.Value):
	default: // it has given one already
	}
	w.WriteHeader(http.StatusNoContent)
}

// goOn is what a device asks every 20 seconds. So a session ends soon after its person was
// blocked, has signed out, or has left a role. The first question puts the session into the list
// and the log: a hacked relay can't hide it.
func (c *Control) goOn(w http.ResponseWriter, r *http.Request, d *device) {
	var g papers.GoOn
	if !body(w, r, &g) {
		return
	}
	c.mu.Lock()
	s := c.sessions[g.Session]
	granted := s != nil && s.device == d && s.granted
	var said []string
	if granted {
		for _, y := range s.by.Agreed {
			said = append(said, y.ID)
		}
		said = c.byRules(s, said)
	}
	c.mu.Unlock()
	unknown := errors.New("the server doesn't know this session, for example after a new start")
	if !granted {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, unknown)
		return
	}
	if g.Nothing != "" { // it has ended by itself
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.sessions[g.Session] == s {
			c.begun(g.Session, s) // it may be the first word about it, too
			c.over(g.Session, nothingSeen(g.Nothing))
			c.leaves(g.Session)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	_, p, err := c.may(s.app.ID)
	var now today
	if err == nil {
		now, err = c.lookUp(said) // whoever has said yes to it may be blocked by now, or out of the role
	}
	if err != nil && !errors.Is(err, errNotAllowed) {
		// Nobody knows, because the database doesn't answer. Without any answer the device
		// goes on for a while (60 seconds), and so do we.
		log.Printf("ERROR: remote management: %v", err)
		panic(http.ErrAbortHandler)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessions[g.Session] != s { // it has ended meanwhile
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, unknown)
		return
	}
	if s.agreers = now; err != nil {
		err = errNoLonger
	} else if err = s.still(c, p); err == nil && time.Now().After(s.until) {
		err = errTime
	}
	if err != nil {
		c.end(g.Session, err.Error())
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, err)
		return
	}
	s.asked, s.gap = time.Now(), g.Gap
	c.begun(g.Session, s)
	if !s.relayed && !s.hidden && s.scans == nil && time.Since(time.Unix(s.since, 0)) > relayTime {
		s.hidden = true
		log.Printf("ERROR: remote management: the relay doesn't name the %s %v on %q, although it runs", s.kind(), g.Session, s.name)
		e := s.line(sessionHidden, g.Session)
		e.Detail = "it runs, but the relay doesn't name it. Somebody may have changed the relay"
		c.note(e)
	}
	w.WriteHeader(http.StatusNoContent)
}

// begun puts a session into the list, and into the log.
func (c *Control) begun(id text.ID, s *session) {
	if s.runs {
		return
	}
	s.runs, s.since = true, time.Now().Unix()
	if s.scans != nil {
		return // the copy itself stands in the log, and so does a threat
	}
	log.Printf("remote management: %s %v on %q by %q from %q has begun", s.kind(), id, s.name, s.person.Username, s.person.Computer)
	if s.watched == nil {
		line := s.line(sessionBegin, id)
		line.Detail = kindWords[s.kind()]
		c.note(line)
	}
}

// nothingSeen is why a session has ended of which nobody has seen anything, for the log.
func nothingSeen(why string) string { return "before there was anything to see: " + wordsOf(why) }

// wordsOf says it in words. The word comes from the device, and with reach.ByApp only from the app.
func wordsOf(why string) string {
	why, byApp := strings.CutPrefix(why, reach.ByApp)
	words, ok := map[string]string{
		terminal.WhyExit: "the shell ended", terminal.WhyEnded: "somebody else ended it", terminal.WhyShutDown: "the device or its program was stopped", terminal.WhyError: "something went wrong on the device",
		terminal.WhyNoWindow: "the warning that the server has no permit couldn't be shown there",
		terminal.WhyClosed:   "it was closed", terminal.WhyLogin: "the login was refused", terminal.WhyLoginKind: "this kind of login isn't taken there", terminal.WhyNoSSH: "no SSH server answers there",
		terminal.WhyHostKey: "the SSH server showed another key than its own", terminal.WhyNoRecording: "the device couldn't record it", terminal.WhyWithdrawn: "it may not go on", terminal.WhyTime: "nobody signed in in time",
		reach.WhyNotOpened: "Windows didn't open the desktop in time", reach.WhyNoDesktop: "Remote Desktop doesn't answer there", reach.WhyChanged: "it showed another certificate than its own",
		reach.WhyAccount: "the account is switched off, locked or has run out", reach.WhyPassword: "the password has to be changed first", reach.WhyRestricted: "the login was refused, or isn't allowed from here", reach.WhyNoRight: "the account may not use Remote Desktop there",
		screen.WhyRefused: "somebody at the computer said no", screen.WhyNoAnswer: "nobody at the computer answered", screen.WhyNobody: "nobody works at the computer, or its screen is locked",
		screen.WhyBusy: "somebody else had the screen already", screen.WhyNoScreen: "the computer can't show its screen", screen.WhyThere: "the person at the computer ended it",
		screen.WhyNoBar: "the bar that names whoever is connected couldn't be shown there", screen.WhyLeft: "the person has left the computer or the desktop", // reach.WhyLeft is the same word
		reach.WhyForbidden: "something came that is never let through", reach.WhyLost: "the app said nothing any more", reach.WhyNoNLA: "it shows its screen before anybody has signed in, so it isn't opened",
		reach.WhyTaken: "somebody signed in there with the same account", reach.WhySignedOut: "the person signed out in Windows", reach.WhyIdle: "Windows ended it because nobody used it",
		reach.WhyFrozen: "Windows sent no picture any more", reach.WhyWindows: "Windows or an administrator there ended it",
	}[why]
	if !ok {
		words = fmt.Sprintf("%q", why[:min(len(why), 40)])
	}
	if byApp {
		words = "by the word of the app: " + words
	}
	return words
}

var errNotRunning = &refusal{http.StatusNotFound, papers.CodeNotFound, "this session doesn't run any more"}

var (
	errTime     = fmt.Errorf("it has reached the longest time of %.0f hours", access.Longest.Hours())
	errKeyGone  = errors.New("the security key, computer or phone that has approved it doesn't count any more")
	errLimited  = errors.New("the access for a limited time is over")
	errCritical = errors.New("this device is a critical one now. It needs a security key, and others who agree first")
	errAgreed   = errors.New("somebody else has to agree to this now, or whoever has done so may not any more")
	errNotThere = errors.New("this isn't possible any more with a critical device")
	errNoLonger = errors.New("this person or computer may no longer use it: blocked, signed out, or without the right")
)

// relayed takes over which sessions go through the relay now. One that it has named before and
// doesn't name any more has ended.
func (c *Control) relayed(list []text.ID) {
	for id, s := range c.sessions {
		if s.granted && slices.Contains(list, id) {
			c.begun(id, s)
			s.relayed = true
		} else if s.relayed {
			c.over(id, "it was closed")
		}
	}
	if time.Since(c.began) < afterStart {
		return
	}
	var unknown []text.ID // for example after a new start of this server
	for _, id := range list {
		if c.sessions[id] == nil && !c.leaving[id] {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		c.cut(unknown...)
	}
}

// sweep ends what has gone on for too long, or that no device asks for any more.
func (c *Control) sweep() {
	for id, s := range c.sessions {
		if !s.granted {
			if time.Since(s.asked) > approveTime || s.others != nil && time.Since(s.others.seen) > othersSeen {
				c.end(id, "nobody has approved it")
			}
		} else if time.Now().After(s.until) {
			c.end(id, errTime.Error())
		} else if s.by.Until > 0 && time.Now().Unix() > int64(s.by.Until) { // the device does it by itself, a moment earlier
			c.end(id, errLimited.Error())
		} else if s.device.events == nil && time.Since(time.Unix(s.device.LastSeen, 0)) > away {
			c.end(id, "the device isn't connected any more")
		} else if time.Since(s.asked) > silence {
			c.end(id, "the device no longer asks whether it may go on")
		}
	}
}

// end is the end of a session that Control decides. From here on it isn't in the list any more.
// Its device tells the person why, and in a moment the relay cuts it, whatever the device does.
func (c *Control) end(id text.ID, why string) {
	s := c.sessions[id]
	if s == nil {
		return
	}
	c.over(id, why)
	if !s.granted {
		return // nothing is open
	}
	if s.device.events != nil {
		s.device.events.send(papers.Event{Do: papers.DoEnd, Session: id, By: s.ender, Why: why})
	}
	c.leaves(id)
}

// leaves cuts a session in a moment that isn't in the list any more. Until then its device tells the person why.
func (c *Control) leaves(id text.ID) {
	c.leaving[id] = true
	c.work.Go("cut", func() {
		time.Sleep(goodbye)
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.leaving, id)
		c.cut(id)
	})
}

// over takes a session out of the list, with a line in the log.
func (c *Control) over(id text.ID, why string) {
	s := c.sessions[id]
	delete(c.sessions, id)
	for other, o := range c.sessions {
		if o.scans != nil && *o.scans == id {
			c.end(other, why)
		}
	}
	if !s.runs && !s.logged || s.scans != nil {
		return // nobody has opened it
	}
	log.Printf("remote management: %s %v on %q by %q from %q has ended: %s", s.kind(), id, s.name, s.person.Username, s.person.Computer, why)
	e := s.line(sessionEnd, id)
	if s.watched != nil {
		e.Kind = watchEnd
	}
	e.Detail = why
	c.note(e)
}

// endSession is "End" in the app and in the panel. The person who works there reads the name.
// Without all only an own one.
func (c *Control) endSession(w http.ResponseWriter, session string, by store.Event, all bool) {
	id, err := text.ParseID(session)
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[id]
	if err == nil && s != nil && !s.granted && s.app.Person == by.Person { // the person doesn't wait for the others any more
		c.end(id, "it was taken back")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil || s == nil || !s.granted || !all && s.app.Person != by.Person { // whoever may not end it doesn't hear that it is there
		refuseWith(w, errNotRunning)
		return
	}
	e := s.line(sessionEndedBy, id)
	e.Person, e.Username, e.Computer = by.Person, by.Username, by.Computer
	e.Detail = s.words()
	c.note(e)
	s.ender = by.Username
	c.end(id, fmt.Sprintf("%q has ended it", by.Username))
	w.WriteHeader(http.StatusNoContent)
}

// running are all sessions that run now, oldest first.
func (c *Control) running() []papers.Running {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := []papers.Running{}
	for id, s := range c.sessions {
		if !s.runs || s.scans != nil {
			continue
		}
		r := papers.Running{Session: id, Kind: s.kind(), Agent: s.where(), Device: s.name, Through: s.through, Person: s.app.Person, Username: s.person.Username,
			Computer: s.person.Computer, Since: s.since, Watchers: []string{}, Gap: s.gap}
		for _, o := range c.sessions {
			if o.runs && o.watched != nil && *o.watched == id {
				r.Watchers = append(r.Watchers, o.person.Username)
			}
		}
		slices.Sort(r.Watchers)
		list = append(list, r)
	}
	slices.SortFunc(list, func(a, b papers.Running) int {
		return cmp.Or(cmp.Compare(a.Since, b.Since), strings.Compare(a.Session.String(), b.Session.String()))
	})
	return list
}

// cut ends the connections of apps, devices and sessions, at the relay and here.
func (c *Control) cut(ids ...text.ID) {
	for raw, id := range c.links {
		if slices.Contains(ids, id) {
			raw.Close()
		}
	}
	if c.relay.conn != nil {
		c.relay.send(local.Message{Do: "cut", IDs: ids})
	}
}

// endAll is for when remote management is switched off or paused.
func (c *Control) endAll() {
	for id := range c.sessions {
		c.end(id, "remote management isn't on any more")
	}
	for raw := range c.links {
		raw.Close()
	}
}
