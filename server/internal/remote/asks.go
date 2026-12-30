//go:build linux

package remote

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/phones"
	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What somebody asks the others for: a yes to a connection, with a critical device or by a rule on one machine, or access for a limited time.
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
	agreed []papers.Approval
	who    []string // beside each of them the user ID
	no     string   // who has refused it
	seen   time.Time
}

// connection is what the person of a session has approved, and what the others approve.
func (s *session) connection() text.ApprovalConnection { return access.Connection(s.ticket) }

// asks is whose yes a session needs by this list.
func (s *session) asks(l access.List) access.Asks {
	return l.Asks(s.app.Person, place(s.device, s.target), s.kind(), s.ticket.Abilities...)
}

// mayAgree says whether a session of somebody else needs the yes of this person. The caller holds c.mu.
func (c *Control) mayAgree(l access.List, person string, s *session) bool {
	return l.MayAgree(person, place(s.device, s.target), s.connection())
}

// reason is the line that says why, exactly if others have to agree. The caller holds c.mu.
func (c *Control) reason(l access.List, person string, at access.Place, ask papers.AskSession) (*string, error) {
	critical, rules := l.Others(at.Keys) > 0 && ask.Kind != text.SessionWatch, l.Asks(person, at, ask.Kind, ask.Abilities...).Rules
	switch {
	case len(rules) > 0 && len(c.list.Asks(person, at, ask.Kind, ask.Abilities...).Rules) == 0: // app and device go by the signed roles
		return nil, &refusal{http.StatusConflict, papers.CodeRoles, "the roles of this person have changed. Somebody who confirms changes has to confirm that first"}
	case !critical && len(rules) == 0 && ask.Why == "":
		return nil, nil
	case !critical && len(rules) == 0:
		return nil, &refusal{http.StatusConflict, papers.CodeOldList, "nobody else has to agree to this, or not any more"}
	case critical && !access.OnCritical(ask.Kind):
		return nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this is a critical device, and " + kindWords[ask.Kind] + " isn't possible there"}
	case ask.Why == "":
		return nil, &refusal{http.StatusConflict, papers.CodeOldList, "others have to agree to this now. Say why you connect"}
	}
	err := text.CheckWhy(ask.Why)
	if err == nil && !critical { // a phone shows it, too
		err = text.CheckName(ask.Why)
	}
	if err != nil {
		return nil, invalid("why: %v", err)
	}
	return &ask.Why, c.notAgain(person, at.Keys)
}

// byRules are those of these people whose yes a session needs by a rule. The caller holds c.mu.
func (c *Control) byRules(s *session, ids []string) (list []string) {
	asks := s.asks(*c.list)
	for _, id := range ids {
		if slices.ContainsFunc(asks.Rules, func(who []string) bool { return slices.Contains(who, id) }) {
			list = append(list, id)
		}
	}
	return list
}

// nobodyLeft refuses a session for which a rule asks for somebody's yes if nobody is left who could give it for just that rule, also because by
// today's tables all of them are blocked or out of the role. Those who confirm changes hear of it.
func (c *Control) nobodyLeft(id text.ID, s *session) error {
	c.mu.Lock()
	var could []string
	for _, who := range s.asks(*c.list).Rules {
		could = append(could, who...)
	}
	c.mu.Unlock()
	now, err := c.lookUp(could)
	if err != nil {
		return err
	}
	c.mu.Lock()
	nobody, line := s.asks(c.now(s.app.Person, s.person, now)).Nobody(), s.line(papers.AlertNobody, id)
	c.mu.Unlock()
	if !nobody {
		return nil
	}
	if line.Detail = s.words(); c.limits.ok("nobody "+askName(s.app.Person, place(s.device, s.target).Keys), 1, time.Hour) {
		if err := c.record(line); err != nil {
			return err
		}
	}
	return errNobody
}

var errNobody = &refusal{http.StatusConflict, papers.CodeNobody, "somebody has to say yes to this, and nobody is left who could. Those who manage access hear of it"}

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

// --- a connection to which others have to agree ----------------------------------------------

// askOthers: the person has touched the key, and now the others hear of it.
func (c *Control) askOthers(id text.ID, s *session, yes papers.Approval) error {
	c.mu.Lock()
	needed, again, before := c.list.Lacks(s.asks(*c.list), nil), s.others != nil, c.questions(s)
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
	s.others = &others{yes: yes, seen: time.Now()}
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

// stillWaits says who has agreed so far, and how many are still missing at least.
func (c *Control) stillWaits(w http.ResponseWriter, s *session, agreed []access.Yes, missing int) {
	names := []string{}
	for _, y := range agreed {
		names = append(names, y.Username)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	reply(w, papers.Missing{Others: len(names) + missing, Agreed: names, Until: s.asked.Add(approveTime).Unix()})
}

// howItStands is what the app asks every second or two while the person waits: for the own phone, or for others. The
// ticket is made only here, so while the app is there. What counts now is asked each time: whoever has lost a key or the right to say yes since
// is asked again, or somebody else is.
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
	no, yes, all, said := o.no, o.yes, slices.Clone(o.agreed), c.byRules(s, o.who)
	if no != "" {
		c.end(id, "others have refused it")
	}
	c.mu.Unlock()
	if no != "" {
		refuse(w, http.StatusForbidden, papers.CodeRefused, fmt.Errorf("%q has said no", no))
		return
	}
	now, err := c.lookUp(said) // somebody may have been blocked, or have left the role, after his yes
	if err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	s.agreers = now
	list := c.now(a.Person, p, now)
	c.mu.Unlock()
	var agreed []access.Yes
	var count []papers.Approval
	for _, x := range all {
		if who, err := list.Agreed(c.policy, place(s.device, s.target), s.connection(), x); err == nil {
			agreed, count = append(agreed, who), append(count, x)
		}
	}
	if missing := list.Lacks(s.asks(list), agreed); missing > 0 {
		c.mu.Lock()
		if len(o.agreed) == len(all) {
			o.agreed, o.who = count, nil
			for _, y := range agreed {
				o.who = append(o.who, y.ID)
			}
		}
		c.mu.Unlock()
		c.stillWaits(w, s, agreed, missing)
		return
	}
	t, err := c.grant(id, s, p, yes, nil, count...) // a code was checked when the person has approved it
	if errors.Is(err, access.ErrOthers) {           // since a moment. The next question says it
		c.stillWaits(w, s, nil, 1)
		return
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Granted{Ticket: t})
}

// waitsForOthers finds a connection of somebody else that waits for this person's yes. list is the one that counts for this person now.
func (c *Control) waitsForOthers(session string, a app, p person) (id text.ID, s *session, list access.List, err error) {
	id, err = text.ParseID(session)
	c.mu.Lock()
	defer c.mu.Unlock()
	if s = c.sessions[id]; err != nil || s == nil || s.others == nil || s.others.no != "" {
		return id, nil, list, errGone
	}
	if list = c.now(a.Person, p); !c.mayAgree(list, a.Person, s) { // it doesn't hear that there is one
		return id, nil, list, errGone
	}
	if len(c.byRules(s, []string{a.Person})) > 0 && (s.app.Installation == a.Installation || strings.EqualFold(s.person.Computer, p.Computer)) {
		return id, nil, list, errSamePC
	}
	return id, s, list, nil
}

// errSamePC: nobody can see who sits there, so with a second account one person could say yes to himself. Each account, and each user of Windows, has
// an installation of its own, so the name of the computer says it, too. An app that somebody has changed can give another name.
var errSamePC = &refusal{http.StatusConflict, papers.CodeSamePC, "this is the computer from which somebody wants to connect. Say yes on another one"}

// agree is the yes of somebody else, with a security key or the code from the phone. Whether it counts, the signed list says, here and on the
// device.
func (c *Control) agree(w http.ResponseWriter, r *http.Request, a app, p person) {
	var yes papers.Approval
	if !body(w, r, &yes) {
		return
	}
	id, s, list, err := c.waitsForOthers(r.PathValue("id"), a, p)
	if err == nil && yes.Phone != nil {
		err = errOnlyAsked
	}
	if err == nil && !c.limits.ok("agree "+a.Person, 20, time.Minute) {
		err = &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many tries"}
	}
	if err == nil {
		err = c.takeYes(id, s, list, a, p, yes, func() error {
			if yes.Computer == nil {
				return nil
			}
			return c.code(r, a, p)
		})
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// takeYes notes somebody's yes, if it is one. last is what is asked when everything else is right.
func (c *Control) takeYes(id text.ID, s *session, list access.List, a app, p person, yes papers.Approval, last func() error) error {
	who, err := list.Agreed(c.policy, place(s.device, s.target), s.connection(), yes)
	if err != nil || who.ID != a.Person {
		return &refusal{http.StatusForbidden, papers.CodeNotAllowed, fmt.Sprintf("this isn't a yes of this person to this connection: %v", err)}
	}
	if err := last(); err != nil {
		return err
	}
	c.mu.Lock()
	line := s.line(criticalAgreed, id)
	c.mu.Unlock()
	line.Detail = "to " + s.words() + ", with " + with(yes, who.Key)
	line.Person, line.Username, line.Computer = a.Person, p.Username, p.Computer
	if err := c.record(line); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	o := s.others
	if c.sessions[id] != s || o == nil || o.no != "" {
		return errGone
	}
	if !slices.Contains(o.who, a.Person) {
		o.agreed, o.who = append(o.agreed, yes), append(o.who, a.Person)
	}
	return nil
}

// agreeing names what a phone is asked for when somebody else connects.
func agreeing(id text.ID) string { return "agree " + id.String() }

// agreeOnPhone lets this person say yes on the own phone, which shows who connects, to what, and why.
func (c *Control) agreeOnPhone(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, s, list, err := c.waitsForOthers(r.PathValue("id"), a, p)
	if err != nil {
		refuseWith(w, err)
		return
	}
	q, err := list.OnPhone(a.Person, s.connection())
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	line := s.line("", id)
	c.mu.Unlock()
	line.Detail = "for " + s.words()
	line.Person, line.Username, line.Computer = a.Person, p.Username, p.Computer
	c.onPhone(w, a, p, agreeing(id), q, line, func(p person, _ phones.Key, yes papers.Approval) (any, error) {
		_, s, list, err := c.waitsForOthers(id.String(), a, p) // after these minutes
		if err != nil {
			return nil, err
		}
		return nil, c.takeYes(id, s, list, a, p, yes, func() error { return nil })
	})
}

// agreed is what the app of that person asks until the phone has answered.
func (c *Control) agreed(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, err := text.ParseID(r.PathValue("id"))
	if err != nil {
		refuseWith(w, errGone)
		return
	}
	c.phoneAnswer(agreeing(id))(w, r, a, p)
}

// disagree is a no. One is enough, also if the connection is open already: then it ends.
func (c *Control) disagree(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, err := text.ParseID(r.PathValue("id"))
	if err != nil {
		err = errGone
	} else {
		err = c.saysNoTo(id, a, p)
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) saysNoTo(id text.ID, a app, p person) error {
	c.mu.Lock()
	s := c.sessions[id]
	if s == nil || (s.others == nil || s.others.no != "") && !s.granted || !c.mayAgree(c.now(a.Person, p), a.Person, s) {
		c.mu.Unlock()
		return errGone
	}
	line := s.line(criticalRefused, id)
	line.Detail = s.words()
	c.mu.Unlock()
	line.Person, line.Username, line.Computer = a.Person, p.Username, p.Computer
	if err := c.record(line); err != nil {
		return err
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
	return nil
}

// getAsks is what waits for this person's yes, and what this person has asked for.
func (c *Control) getAsks(w http.ResponseWriter, _ *http.Request, a app, p person) {
	out := papers.Asks{Connections: []papers.AskedConnection{}, Limited: []papers.AskedLimited{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	manages, list := c.standing(a.Person, p).manages, c.now(a.Person, p)
	for id, s := range c.sessions {
		if o := s.others; o != nil && o.no == "" && !slices.Contains(o.who, a.Person) && c.mayAgree(list, a.Person, s) {
			b, err := text.Bytes(s.connection())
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

// askLimited lets somebody ask for a further right on a device that he sees. It is only a question: whoever agrees signs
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
	if d, t := c.at(q.Device); !c.on() || !c.shows(a.Person, p)(d, t) { // somebody has taken it away since a moment
		refuseWith(w, errNoTarget)
		return
	}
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
	case !c.shows(a.Person, p)(d, t):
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
	if now := c.now(a.Person, p); !slices.ContainsFunc(q.Kinds, func(kind string) bool { _, ok := now.MayAlone(a.Person, at, kind); return !ok }) {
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
	return !fresh(q) || d == nil || !slices.ContainsFunc(q.Kinds, func(kind string) bool { _, ok := l.MayAlone(q.Person, place(d, t), kind); return !ok })
}

// couldSee says whether the person of a question sees its device by this list, whose entries are in r. The caller holds c.mu.
func (c *Control) couldSee(l access.List, r rights, q papers.AskedLimited) bool {
	if t := r.target(func(t access.Target) bool { return t.ID == q.Device }); t != nil {
		return sees(l, q.Person, t.Place(), "", t)
	}
	d := c.deviceOf(q.Device)
	if d == nil {
		return false
	}
	e, err := l.Device(r.Entries[name(d.sum)])
	return err == nil && sees(l, q.Person, access.Place{Keys: d.sum, Group: e.Group}, d.System, nil)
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
