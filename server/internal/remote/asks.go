//go:build linux

package remote

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What somebody asks the others for: a yes to a connection with a critical device, or access for a limited time.
// This server only passes questions and answers on. A yes counts because a person has signed it, and the devices
// check that themselves.

const (
	mostAsks  = 5 // open questions of one person
	askLasts  = 24 * time.Hour
	afterNo   = 5 * time.Minute // for this person and device
	mostHours = int(access.LimitedFor / time.Hour)
	// othersSeen: a question goes away if the app of whoever has asked doesn't look at it any more.
	othersSeen = time.Minute
)

// others is what a session still lacks: the person has touched the key for it, and others have to agree.
type others struct {
	yes    papers.Approval
	needed int
	agreed []papers.Approval
	names  []string
	who    []string // user IDs
	no     string   // who has refused it
	seen   time.Time
}

// reason is the line that says why, exactly with a critical device. The caller holds c.mu.
func (c *Control) reason(l access.List, person string, at access.Place, ask papers.AskSession) (*string, error) {
	if l.Others(at.Keys) == 0 || ask.Kind == text.SessionWatch {
		if ask.Why != "" {
			return nil, &refusal{http.StatusConflict, papers.CodeOldList, "this isn't a critical device, or not any more"}
		}
		return nil, nil
	}
	if !access.OnCritical(ask.Kind) {
		return nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this is a critical device, and " + kindWords[ask.Kind] + " isn't possible there"}
	}
	if ask.Why == "" {
		return nil, &refusal{http.StatusConflict, papers.CodeOldList, "this is a critical device now. Say why you connect"}
	}
	if err := text.CheckWhy(ask.Why); err != nil {
		return nil, invalid("why: %v", err)
	}
	return &ask.Why, c.notAgain(person, at.Keys)
}

func askName(person string, device text.Hash) string { return person + " " + name(device) }

// notAgain is an error for some minutes after somebody has said no to this person for this device. The caller holds c.mu.
func (c *Control) notAgain(person string, device text.Hash) error {
	if until := c.noes[askName(person, device)]; time.Now().Before(until) {
		return &later{refusal{http.StatusConflict, papers.CodeLimit, "somebody has just said no to this. Speak with them first"}, until}
	}
	return nil
}

func (c *Control) saysNo(person string, device text.Hash) {
	for k, until := range c.noes {
		if time.Now().After(until) {
			delete(c.noes, k)
		}
	}
	c.noes[askName(person, device)] = time.Now().Add(afterNo)
}

// open are the questions of a person that wait, but the one with this session. The caller holds c.mu.
func (c *Control) open(person string, but *session) (n int) {
	for _, s := range c.sessions {
		if s != but && s.others != nil && s.others.no == "" && s.app.Person == person {
			n++
		}
	}
	for _, q := range c.access.Asks {
		if q.Person == person && fresh(q) {
			n++
		}
	}
	return n
}

func fresh(q papers.AskedLimited) bool { return time.Since(time.Unix(q.Asked, 0)) < askLasts }

var errAsks = &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many of your questions wait already"}

// --- a connection with a critical device ----------------------------------------------------

// askOthers: the person has touched the key, and now the others hear of it.
func (c *Control) askOthers(id text.ID, s *session, yes papers.Approval) error {
	c.mu.Lock()
	at := place(s.device, s.target)
	needed, again, before := c.list.Others(at.Keys), s.others != nil, c.questions(s)
	full := c.open(s.app.Person, s)-len(before) >= mostAsks
	c.mu.Unlock()
	switch {
	case again: // the app has sent it twice
		return nil
	case full || !c.limits.ok("critical "+s.app.Person, 20, time.Hour): // each one is a message to all others
		return errAsks
	}
	line := s.line(criticalAsked, id)
	line.Detail, line.Reason = fmt.Sprintf("%s%s. Others who have to agree: %d", kindWords[s.kind()], abilityWords(s.ticket.Abilities), needed), *s.ticket.Why
	if err := c.record(line); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessions[id] != s || s.granted || s.others != nil {
		return errGone
	}
	for _, o := range c.questions(s) {
		c.end(o, "the person has asked anew")
	}
	s.others = &others{yes: yes, needed: needed, names: []string{}, seen: time.Now()}
	return nil
}

// questions are the other ones of the same person for the same device that wait. The caller holds c.mu.
func (c *Control) questions(s *session) (list []text.ID) {
	at := place(s.device, s.target)
	for id, o := range c.sessions {
		if o != s && o.others != nil && o.app.Person == s.app.Person && place(o.device, o.target) == at {
			list = append(list, id)
		}
	}
	return list
}

func (c *Control) stillWaits(w http.ResponseWriter, s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.others == nil {
		refuseWith(w, errGone)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	reply(w, papers.Missing{Others: s.others.needed, Agreed: s.others.names, Until: s.asked.Add(approveTime).Unix()})
}

// howItStands is what the app asks every second or two while the person waits: for the own phone, or for others. The
// ticket is made only here, so while the app is there.
func (c *Control) howItStands(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, err := text.ParseID(r.PathValue("id"))
	c.mu.Lock()
	s := c.sessions[id]
	if err != nil || s == nil || s.app.ID != a.ID || s.others == nil {
		c.mu.Unlock()
		c.phoneAnswer("")(w, r, a, p)
		return
	}
	o := s.others
	o.seen = time.Now()
	no, yes, agreed, enough := o.no, o.yes, slices.Clone(o.agreed), len(o.agreed) >= o.needed
	if no != "" {
		c.end(id, "others have refused it")
	}
	c.mu.Unlock()
	switch {
	case no != "":
		refuse(w, http.StatusForbidden, papers.CodeRefused, fmt.Errorf("%q has said no", no))
		return
	case !enough:
		c.stillWaits(w, s)
		return
	}
	t, err := c.grant(id, s, p, yes, nil, agreed...) // with a critical device no code counts
	if errors.Is(err, access.ErrOthers) { // one of them doesn't count any more, or it needs more now
		c.mu.Lock()
		o.agreed, o.who, o.names, o.needed = nil, nil, []string{}, max(c.list.Others(place(s.device, s.target).Keys), 1)
		for _, a := range agreed {
			if who, err := c.list.Agreed(c.policy, access.Connection(s.ticket), a); err == nil {
				o.agreed, o.who, o.names = append(o.agreed, a), append(o.who, who.ID), append(o.names, who.Username)
			}
		}
		c.mu.Unlock()
		c.stillWaits(w, s)
		return
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Granted{Ticket: t})
}

// waitsForOthers finds a connection of somebody else that waits for this person's yes.
func (c *Control) waitsForOthers(session, person string) (id text.ID, s *session, err error) {
	id, err = text.ParseID(session)
	c.mu.Lock()
	defer c.mu.Unlock()
	if s = c.sessions[id]; err != nil || s == nil || s.others == nil || s.others.no != "" || s.app.Person == person {
		return id, nil, errGone
	}
	return id, s, nil
}

// agree is the yes of somebody else who may confirm changes. Whether it counts, the signed list says, here and on the
// device.
func (c *Control) agree(w http.ResponseWriter, r *http.Request, a app, p person) {
	var yes papers.Approval
	if !body(w, r, &yes) {
		return
	}
	id, s, err := c.waitsForOthers(r.PathValue("id"), a.Person)
	if err == nil && !c.limits.ok("agree "+a.Person, 20, time.Minute) {
		err = &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many tries"}
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	list, line := *c.list, s.line(criticalAgreed, id)
	c.mu.Unlock()
	who, err := list.Agreed(c.policy, access.Connection(s.ticket), yes)
	if err != nil || who.ID != a.Person {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, fmt.Errorf("this isn't a yes of this person to this connection: %v", err))
		return
	}
	line.Detail = "to " + s.words()
	line.Person, line.Username, line.Computer = a.Person, p.Username, p.Computer
	if err := c.record(line); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	o := s.others
	if c.sessions[id] != s || o == nil || o.no != "" {
		refuseWith(w, errGone)
		return
	}
	if !slices.Contains(o.who, a.Person) {
		o.agreed, o.who, o.names = append(o.agreed, yes), append(o.who, a.Person), append(o.names, who.Username)
	}
	w.WriteHeader(http.StatusNoContent)
}

// disagree is a no. One is enough, also if the connection is open already: then it ends.
func (c *Control) disagree(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, err := text.ParseID(r.PathValue("id"))
	c.mu.Lock()
	s := c.sessions[id]
	if err != nil || s == nil || s.app.Person == a.Person || (s.others == nil || s.others.no != "") && !(s.granted && s.by.Critical) {
		c.mu.Unlock()
		refuseWith(w, errGone)
		return
	}
	line := s.line(criticalRefused, id)
	line.Detail = s.words()
	c.mu.Unlock()
	line.Person, line.Username, line.Computer = a.Person, p.Username, p.Computer
	if err := c.record(line); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.saysNo(s.app.Person, place(s.device, s.target).Keys)
	if s.others == nil { // it is open
		s.ender = p.Username
		c.end(id, fmt.Sprintf("%q has said no", p.Username))
	} else {
		s.others.no = p.Username
	}
	w.WriteHeader(http.StatusNoContent)
}

// getAsks is what waits for this person's yes, and what this person has asked for.
func (c *Control) getAsks(w http.ResponseWriter, _ *http.Request, a app, p person) {
	out := papers.Asks{Connections: []papers.AskedConnection{}, Limited: []papers.AskedLimited{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	manages := c.standing(a.Person, p).manages
	for id, s := range c.sessions {
		if o := s.others; manages && o != nil && o.no == "" && s.app.Person != a.Person && !slices.Contains(o.who, a.Person) {
			b, err := text.Bytes(access.Connection(s.ticket))
			if err != nil {
				refuseWith(w, err)
				return
			}
			out.Connections = append(out.Connections, papers.AskedConnection{Session: id, Text: b, Approval: o.yes, Until: s.asked.Add(approveTime).Unix()})
		}
	}
	slices.SortFunc(out.Connections, func(a, b papers.AskedConnection) int { return int(a.Until - b.Until) })
	for _, q := range c.access.Asks {
		if fresh(q) && (manages || q.Person == a.Person) {
			out.Limited = append(out.Limited, q)
		}
	}
	reply(w, out)
}

// --- access for a limited time ---------------------------------------------------------------

// askLimited lets somebody ask for a right that this person doesn't have. It is only a question: whoever agrees signs
// a step of his own.
func (c *Control) askLimited(w http.ResponseWriter, r *http.Request, a app, p person) {
	var q papers.AskLimited
	if !body(w, r, &q) {
		return
	}
	line, asked, err := c.mayAsk(a, p, q)
	if err == nil {
		err = c.record(line)
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := c.access
	next.Asks = append(slices.DeleteFunc(slices.Clone(next.Asks), func(o papers.AskedLimited) bool {
		return !fresh(o) || o.Person == a.Person && o.Device == q.Device
	}), asked)
	if err := c.saveRights(next); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) mayAsk(a app, p person, q papers.AskLimited) (line store.Event, asked papers.AskedLimited, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return line, asked, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	me, _ := c.list.Person(a.Person)
	d, t := c.at(q.Device)
	switch {
	case len(me.Keys)+len(me.Computers)+len(me.Phones) == 0:
		return line, asked, &refusal{http.StatusForbidden, papers.CodeNoKey, "nobody has confirmed a security key or phone of this person yet"}
	case d == nil:
		return line, asked, errNoTarget
	case q.Hours < 1 || q.Hours > mostHours:
		return line, asked, invalid("between 1 hour and %d days", mostHours/24)
	}
	if err := text.CheckWhy(q.Why); err != nil {
		return line, asked, invalid("why: %v", err)
	}
	at := place(d, t)
	// The very step that somebody would sign has to be possible.
	step := c.list.Change(uint64(time.Now().Unix()))
	step.Limited = []text.AccessLimited{{Person: a.Person, Device: at.Keys, Kinds: q.Kinds, Until: step.Made + uint64(q.Hours)*3600}}
	if len(q.Kinds) == 0 || len(q.Kinds) > len(rightWords) {
		return line, asked, invalid("without a kind")
	}
	if err := c.list.After(step); err != nil {
		return line, asked, invalid("%v", err)
	}
	if !slices.ContainsFunc(q.Kinds, func(kind string) bool { return !c.can(a.Person, p, d, t, kind) }) {
		return line, asked, invalid("this person may do that already")
	}
	if err := c.notAgain(a.Person, at.Keys); err != nil {
		return line, asked, err
	}
	again := slices.ContainsFunc(c.access.Asks, func(o papers.AskedLimited) bool {
		return o.Person == a.Person && o.Device == q.Device && fresh(o)
	})
	if !again && c.open(a.Person, nil) >= mostAsks || !c.limits.ok("ask "+a.Person, 20, time.Hour) {
		return line, asked, errAsks
	}
	asked = papers.AskedLimited{ID: papers.NewID(), Person: a.Person, Username: me.Username, Asked: time.Now().Unix(), AskLimited: q}
	line = askLine(limitedAsked, a, p, d, t)
	line.Detail, line.Reason = fmt.Sprintf("for %s: %s", hours(q.Hours), rightNames(q.Kinds)), q.Why
	return line, asked, nil
}

func hours(n int) string {
	switch {
	case n == 1:
		return "1 hour"
	case n > 24 && n%24 == 0:
		return fmt.Sprintf("%d days", n/24)
	}
	return fmt.Sprintf("%d hours", n)
}

func askLine(kind string, a app, p person, d *device, t *access.Target) store.Event {
	e := store.Event{Kind: kind, Person: a.Person, Username: p.Username, Computer: p.Computer, Agent: d.ID.String(), Device: d.Name}
	if t != nil {
		e.Agent, e.Device, e.Through = t.ID.String(), t.Name, d.Name
	}
	return e
}

// given says whether a question has got its yes: the list gives all of it. The caller holds c.mu.
func (c *Control) given(l access.List, q papers.AskedLimited) bool {
	d, t := c.at(q.Device)
	return !fresh(q) || d == nil || !slices.ContainsFunc(q.Kinds, func(kind string) bool { _, ok := l.MayOn(q.Person, place(d, t), kind); return !ok })
}

// refuseAsk is somebody's no, or the person has thought better of it.
func (c *Control) refuseAsk(w http.ResponseWriter, r *http.Request, a app, p person) {
	c.mu.Lock()
	manages, all := c.standing(a.Person, p).manages, c.access.Asks
	i := slices.IndexFunc(all, func(q papers.AskedLimited) bool {
		return q.ID.String() == r.PathValue("id") && fresh(q) && (manages || q.Person == a.Person)
	})
	var q papers.AskedLimited
	line := store.Event{Kind: limitedRefused, Person: a.Person, Username: p.Username, Computer: p.Computer}
	if i >= 0 {
		q = all[i]
		if d, t := c.at(q.Device); d != nil {
			line = askLine(limitedRefused, a, p, d, t)
		}
		line.Detail = strings.TrimSpace(fmt.Sprintf("the question of %q: %s", q.Username, rightNames(q.Kinds)))
	}
	c.mu.Unlock()
	if i < 0 {
		refuseWith(w, errGone)
		return
	}
	if err := c.record(line); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := c.access
	next.Asks = slices.DeleteFunc(slices.Clone(next.Asks), func(o papers.AskedLimited) bool { return o.ID == q.ID })
	if err := c.saveRights(next); err != nil {
		refuseWith(w, err)
		return
	}
	if d, t := c.at(q.Device); d != nil && q.Person != a.Person {
		c.saysNo(q.Person, place(d, t).Keys)
	}
	w.WriteHeader(http.StatusNoContent)
}
