//go:build linux

package remote

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/phones"
	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Approving in the ProIdentity app (docs/internal/first-terminal.md, stage 7). The phone signs what it
// shows, and the devices check that with the phone's key in the signed list. So neither this server nor
// ProIdentity can approve anything. What this server does is asking, and seeing to it that nobody is
// worn down.

// phoneService is ProIdentity, or its stand-in.
type phoneService interface {
	Ask(ctx context.Context, user string, r approval.PhoneRequest, keys []text.Hash) (phones.Asked, error)
	AskEmail(ctx context.Context, email string, r approval.PhoneRequest) (phones.Asked, error)
	Answer(ctx context.Context, id string) (a *approval.PhoneAnswer, over bool, err error)
	Keys(ctx context.Context, user string) ([]phones.Key, error)
	KeyOf(ctx context.Context, user string, a approval.PhoneAnswer) (phones.Key, error)
	Check(ctx context.Context) (state string, said error)
}

// proIdentity is the client for the API key that the panel has now, with the way in which it is used.
type proIdentity struct {
	account pushauth.Account
	service phoneService // nil: there is no key
	state   string       // papers.Phones…, and empty until somebody has tried the key
	tried   time.Time
}

// bell is what this server remembers of a person's phones, only in memory.
type bell struct {
	last  *phoneAsk
	rung  []time.Time // in the last 10 minutes, without those that were approved
	noes  int         // in a row, also those that nobody has answered. Only an approval sets it back
	quiet time.Time   // until then nothing rings
}

// phoneAsk is one request on the phones of a person, whatever it is for.
type phoneAsk struct {
	app   text.ID
	what  string // the number of a session, one of the two below, or agreeing
	rung  time.Time
	until time.Time
	seen  time.Time // when the app has asked for the answer the last time
	over  bool
	reply any // for the app
	err   error
}

const (
	aStep    = "step"
	newPhone = "phone"
)

const (
	mostRings = 5
	ringsIn   = 10 * time.Minute
	mostNoes  = 2
	quietFor  = 15 * time.Minute // and after each further no twice as long, up to 4 hours
	mostOfAll = 20               // in a minute
)

// Tests are faster.
var (
	phoneEvery = 2 * time.Second
	phoneSeen  = 10 * time.Second // an answer counts only if the app has asked for it since
	phoneTime  = phones.Life + 10*time.Second
)

var (
	errPhonesOff = &refusal{http.StatusConflict, papers.CodeOff, "approving on the phone isn't set up on this server"}
	errNoPhone   = &refusal{http.StatusConflict, papers.CodeNoPhone, "there is no phone of this person in the ProIdentity app that can do this"}
	errPhoneAway = &refusal{http.StatusConflict, papers.CodePhoneAway, "ProIdentity can't be reached now. Use the security key"}
	errNoAnswer  = &refusal{http.StatusConflict, papers.CodeNoAnswer, "nobody has answered on the phone"}
	errDenied    = &refusal{http.StatusForbidden, papers.CodeDenied, "it was denied on the phone"}
	// errOnlyAsked: otherwise somebody with the API key could ask the phone without any limit.
	errOnlyAsked = &refusal{http.StatusBadRequest, papers.CodeInvalid, "the answer of a phone counts only if this server has asked for it"}
)

// --- the API key -----------------------------------------------------------------------------

// proIdentity reads the key at each use, so another one in the panel counts at once. Nil: there is none.
func (c *Control) proIdentity() (phoneService, error) {
	account, err := c.people.proIdentity()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || account == c.phones.account {
		return c.phones.service, err
	}
	c.phones = proIdentity{account: account}
	if account.APIKey != "" {
		s, err := phonesWith(c.host.State, account)
		if err != nil {
			c.phones = proIdentity{}
			return nil, err
		}
		c.phones.service = s
	}
	return c.phones.service, nil
}

// tryKey says whether the key can ask phones. It is tried when it has changed and once an hour, and sooner
// if something is wrong and somebody looks at the sentence in the panel.
func (c *Control) tryKey(looks bool) (state string, err error) {
	service, err := c.proIdentity()
	if err != nil || service == nil {
		return papers.PhonesNoKey, err
	}
	c.mu.Lock()
	p, patience := c.phones, time.Hour
	c.mu.Unlock()
	if looks && p.state != papers.PhonesReady {
		patience = 20 * time.Second
	} else if p.state == papers.PhonesAway {
		patience = time.Minute
	}
	if p.state != "" && time.Since(p.tried) < patience {
		return p.state, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	state, said := service.Check(ctx)
	if said != nil {
		log.Printf("remote management: ProIdentity doesn't take our API key (%s): %v", state, said)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.phones.account == p.account {
		c.phones.state, c.phones.tried = state, time.Now()
	}
	return state, nil
}

// keepTrying looks every few seconds whether there is a key that nobody has tried, so whoever has just set up
// remote management, or entered the key, finds "Add phone" in the app.
func (c *Control) keepTrying() {
	for said := ""; ; time.Sleep(5 * time.Second) {
		if c.working() == nil {
			continue
		}
		_, err := c.tryKey(false)
		if err != nil && err.Error() != said {
			log.Printf("ERROR: remote management: the API key for ProIdentity: %v", err)
		}
		said = fmt.Sprint(err)
	}
}

// --- asking ----------------------------------------------------------------------------------

// ring begins a request if the phone of this person may ring now. Only the person's own app gets here.
func (c *Control) ring(a app, what string) (x *phoneAsk, me text.AccessPerson, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return nil, me, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	me, _ = c.list.Person(a.Person)
	if what != newPhone && (!c.list.Settings.Phones || len(me.Phones) == 0) {
		return nil, me, errNoPhone
	}
	b, now := c.bells[a.Person], time.Now()
	if b == nil {
		b = &bell{}
		c.bells[a.Person] = b
	}
	b.rung = slices.DeleteFunc(b.rung, func(t time.Time) bool { return now.Sub(t) >= ringsIn })
	switch {
	case b.last != nil && !b.last.over && now.Before(b.last.until):
		return nil, me, &later{refusal{http.StatusConflict, papers.CodePhoneBusy, "there is a request on the phone already. If you didn't just ask for it here, deny it"}, b.last.until}
	case now.Before(b.quiet):
		return nil, me, &later{refusal{http.StatusConflict, papers.CodePhonePause, "requests to this phone were denied or not answered, so it isn't asked for a while"}, b.quiet}
	case len(b.rung) >= mostRings:
		return nil, me, &later{refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many requests to this phone"}, b.rung[0].Add(ringsIn)}
	case !c.limits.ok("phones", mostOfAll, time.Minute):
		return nil, me, &later{refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many requests to phones"}, now.Add(time.Minute)}
	}
	x = &phoneAsk{app: a.ID, what: what, rung: now, until: now.Add(phoneTime), seen: now}
	b.last, b.rung = x, append(b.rung, now)
	return x, me, nil
}

// send asks the phones that the signed list names and ProIdentity still lists, so one that was withdrawn
// there gets nothing any more. For a new phone it asks those that the list doesn't name. Only for the first
// one it goes by the email address of the account. made: there may be a request now.
func send(service phoneService, me text.AccessPerson, email string, q approval.PhoneRequest, what string) (sent phones.Asked, made bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second) // not the time of the app, which may go away
	defer cancel()
	if len(me.Phones) == 0 {
		if email == "" {
			return sent, false, phones.ErrUnsupported
		}
		sent, err = service.AskEmail(ctx, email, q)
	} else {
		user := me.Phones[0].User
		listed, no := service.Keys(ctx, user)
		if no != nil {
			return sent, false, no
		}
		var ids []text.Hash
		for _, k := range listed {
			if known := slices.ContainsFunc(me.Phones, func(p text.AccessPhone) bool { return p.Key == k.P256Key }); known == (what != newPhone) {
				ids = append(ids, approval.PhoneKey{Public: k.P256Key}.ID())
			}
		}
		sent, err = service.Ask(ctx, user, q, ids)
	}
	return sent, err == nil || !isNo(err), err
}

// isNo tells a no of ProIdentity from an error after which nobody knows whether there is a request.
func isNo(err error) bool {
	r, ok := pushauth.AsAPIError(err)
	return ok && r.Status < 500 || errors.Is(err, phones.ErrUnsupported)
}

// onPhone is the only place that makes a phone ring. take gets what the phone has signed, once it was checked
// against q, and what it gives back is for the app, which asks for it with phoneAnswer. The key is only for a new
// phone. line is for the log.
func (c *Control) onPhone(w http.ResponseWriter, a app, p person, what string, q approval.PhoneRequest, line store.Event, take func(person, phones.Key, papers.Approval) (any, error)) {
	service, err := c.proIdentity()
	if err == nil && service == nil {
		err = errPhonesOff
	}
	var x *phoneAsk
	var me text.AccessPerson
	if err == nil {
		x, me, err = c.ring(a, what)
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	sent, made, err := send(service, me, p.Email, q, what)
	if err != nil {
		c.mu.Lock()
		err = c.why(line, err)
		x.over, x.err = !made, err // if nobody knows whether there is one, it counts as open until its time is over
		c.mu.Unlock()
		refuseWith(w, err)
		return
	}
	c.work.Go("phone", func() {
		reply, err := c.answered(service, a, x, sent, q, line, take)
		c.mu.Lock()
		defer c.mu.Unlock()
		x.over, x.reply, x.err = true, reply, err
	})
	w.WriteHeader(http.StatusAccepted)
}

// why is an error of ProIdentity in our words. The caller holds c.mu.
func (c *Control) why(line store.Event, err error) error {
	r, _ := pushauth.AsAPIError(err)
	switch {
	case errors.Is(err, phones.ErrUnsupported) || r != nil && r.Status == http.StatusNotFound:
		return errNoPhone
	case r != nil && r.Code == "paused_after_denials":
		until := time.Now().Add(cmp.Or(r.RetryAfter, time.Minute))
		c.bells[line.Person].quiet = until
		c.pauses(line, until)
		return &later{refusal{http.StatusConflict, papers.CodePhonePause, "ProIdentity doesn't ask this phone for a while, because several requests were denied on it"}, until}
	}
	log.Printf("remote management: ProIdentity: %v", err)
	if r != nil && (r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden) {
		c.phones.tried = time.Time{} // the panel says what is wrong with the key
		return errPhonesOff
	}
	return errPhoneAway
}

// answered waits until somebody has answered, also if the app has given up meanwhile: as long as the
// request is on the phone there is no second one, and a no counts.
func (c *Control) answered(service phoneService, a app, x *phoneAsk, sent phones.Asked, q approval.PhoneRequest, line store.Event, take func(person, phones.Key, papers.Approval) (any, error)) (any, error) {
	ctx, cancel := context.WithDeadline(context.Background(), x.until)
	defer cancel()
	var answer *approval.PhoneAnswer
	for said := ""; answer == nil; {
		time.Sleep(phoneEvery)
		found, over, err := service.Answer(ctx, sent.ID)
		if found == nil && (over || ctx.Err() != nil) {
			return nil, c.noYes(a.Person, line, phoneNoAnswer, errNoAnswer)
		}
		if err != nil && err.Error() != said {
			said = err.Error()
			log.Printf("remote management: ProIdentity: %v", err) // the next try may work
		}
		answer = found
	}
	c.mu.Lock()
	var keys []approval.PhoneKey // those that count now, not when it was sent
	if c.list != nil {
		me, _ := c.list.Person(a.Person)
		keys = access.Phones(me)
	}
	c.mu.Unlock()
	var key phones.Key
	if x.what == newPhone {
		var err error
		if key, err = service.KeyOf(ctx, sent.User, *answer); err != nil {
			log.Printf("remote management: ProIdentity doesn't list the phone that has answered: %v", err)
			return nil, errPhoneAway
		}
		keys = []approval.PhoneKey{{Person: a.Person, User: sent.User, Organisation: sent.Organisation, Public: key.P256Key}}
	}
	by, err := approval.CheckAnswer(keys, q, *answer)
	no := errors.Is(err, approval.ErrDenied)
	if (err == nil || no) && !sent.Answers(by) {
		no, err = false, errors.New("it belongs to another request")
	}
	if err != nil && !no {
		log.Printf("ERROR: remote management: a false answer from a phone of %q: %v", line.Username, err)
		return nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, "the answer of the phone doesn't count"}
	}
	if no {
		err := c.noYes(a.Person, line, phoneDenied, errDenied)
		if id, e := text.ParseID(x.what); e == nil {
			c.mu.Lock()
			c.end(id, errDenied.why)
			c.mu.Unlock()
		}
		if s, others := strings.CutPrefix(x.what, "agree "); others { // a no on the phone is one to the connection of the other person
			if id, e := text.ParseID(s); e == nil {
				if _, p, e := c.may(a.ID); e == nil {
					_ = c.saysNoTo(id, a, p) // it may be over already
				}
			}
		}
		return nil, err
	}
	c.mu.Lock()
	b, listens := c.bells[a.Person], time.Since(x.seen) < phoneSeen
	b.noes = 0 // whoever approves is at work, and may connect to many devices
	b.rung = slices.DeleteFunc(b.rung, x.rung.Equal)
	c.mu.Unlock()
	if !listens {
		return nil, errNoAnswer
	}
	_, p, err := c.may(a.ID) // still, after these minutes
	if err != nil {
		return nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, err.Error()}
	}
	return take(p, key, papers.ByPhone(*answer))
}

// noYes counts a no, and a request that nobody has answered just the same: otherwise somebody with a stolen
// password could have the phone ring all night. why is for the app.
func (c *Control) noYes(person string, line store.Event, kind string, why error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bells[person]
	b.noes++
	line.Kind = kind
	c.note(line)
	if b.noes >= mostNoes {
		b.quiet = time.Now().Add(quietFor << min(b.noes-mostNoes, 4))
		c.pauses(line, b.quiet)
	}
	return why
}

// pauses tells everybody who manages access that nothing rings on somebody's phone for a while: perhaps a password was stolen.
func (c *Control) pauses(line store.Event, until time.Time) {
	line.Kind, line.Detail = papers.AlertPhone, "requests to this phone were denied or not answered, so there are none until "+until.UTC().Format("15:04 UTC")
	c.note(line)
}

// phoneAnswer is what the app asks every second or two. what is empty for a session.
func (c *Control) phoneAnswer(what string) func(http.ResponseWriter, *http.Request, app, person) {
	return func(w http.ResponseWriter, r *http.Request, a app, _ person) {
		what := cmp.Or(what, r.PathValue("id"))
		c.mu.Lock()
		defer c.mu.Unlock()
		b, now := c.bells[a.Person], time.Now()
		if b == nil || b.last == nil || b.last.app != a.ID || b.last.what != what {
			refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("nobody was asked on a phone"))
			return
		}
		switch x := b.last; {
		case !x.over && now.Before(x.until):
			x.seen = now
			w.WriteHeader(http.StatusAccepted)
		case !x.over:
			refuseWith(w, errNoAnswer)
		case x.err != nil:
			refuseWith(w, x.err)
		case x.reply == nil:
			w.WriteHeader(http.StatusNoContent)
		default:
			reply(w, x.reply)
		}
	}
}

// --- what it is for --------------------------------------------------------------------------

// askSession lets the person approve a connection on the phone. The app shows its code meanwhile, and the
// person compares it with the one on the phone.
func (c *Control) askSession(w http.ResponseWriter, r *http.Request, a app, p person) {
	id, s, err := c.waitsFor(r.PathValue("id"), a)
	if err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	q, err := approval.PhoneRequest{}, error(errOff)
	if c.list != nil {
		q, err = c.list.OnPhone(a.Person, s.connection())
	}
	line := s.line("", id)
	line.Detail = kindWords[s.kind()] + abilityWords(s.ticket.Abilities)
	c.mu.Unlock()
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.onPhone(w, a, p, id.String(), q, line, func(p person, _ phones.Key, yes papers.Approval) (any, error) {
		t, err := c.grant(id, s, p, yes, nil)
		if errors.Is(err, access.ErrOthers) { // from now on howItStands says how far these are
			return nil, c.askOthers(id, s, yes)
		}
		if err != nil {
			return nil, err
		}
		return papers.Granted{Ticket: t}, nil
	})
}

// askStep lets somebody remove a phone with the own phone. The phone shows nothing but this one,
// so nothing else may be in the step (access.List.ForPhone), nor beside it.
func (c *Control) askStep(w http.ResponseWriter, r *http.Request, a app, p person) {
	var n papers.NewStep
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStep)).Decode(&n); err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	step, err := text.Read[text.ApprovalAccess](n.Text)
	if err != nil || n.Whole != nil || n.By != nil || len(n.Devices)+len(n.Targets)+len(n.Locked)+len(n.Recordings) > 0 {
		refuseWith(w, invalid("a phone can't confirm this: %v", err))
		return
	}
	c.mu.Lock()
	var q approval.PhoneRequest
	if c.list == nil || step.Previous == nil || *step.Previous != c.list.Hash {
		err = &refusal{http.StatusConflict, papers.CodeOldList, "somebody else has changed this meanwhile. Look at it again"}
	} else if q, err = c.list.ForPhone(step); err != nil {
		err = invalid("%v", err)
	} else { // nothing rings for a phone that we wouldn't take afterwards
		before, _ := c.list.Person(step.People[0].ID)
		err = c.access.checkPhones(*c.list, step.People[0], before)
	}
	c.mu.Unlock()
	if err != nil {
		refuseWith(w, err)
		return
	}
	line := store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer, Detail: q.Title + " of " + step.People[0].Username}
	c.onPhone(w, a, p, aStep, q, line, func(p person, _ phones.Key, yes papers.Approval) (any, error) {
		n.By = &yes
		return nil, c.takeStep(n, a.Person, store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer}, nil)
	})
}

// addPhone is "Add phone": the phone agrees to belong to this person. It gives nobody anything until somebody
// who may has compared its code and signed a step with it.
func (c *Control) addPhone(w http.ResponseWriter, _ *http.Request, a app, p person) {
	k := c.working()
	if k == nil {
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return
	}
	v := text.ApprovalRegisterPhone{MainKey: k.MainKey, Person: a.Person}
	rand.Read(v.Random[:]) // it counts once: only the request that begins here ever looks for it
	extra := approval.Extra{Username: p.Username, Server: c.people.serverName()}
	if p.Name != "" {
		extra.Name = &p.Name
	}
	b, err := text.Bytes(v)
	q, e := approval.ForPhone(v, extra)
	if err := errors.Join(err, e); err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	line := store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer, Detail: q.Title}
	c.onPhone(w, a, p, newPhone, q, line, func(_ person, key phones.Key, yes papers.Approval) (any, error) {
		return c.phoneWaits(papers.WaitingPhone{Person: a.Person, Username: p.Username, Name: p.Name, Server: extra.Server, Computer: p.Computer,
			Asked: time.Now().Unix(), Register: b, Key: key.P256Key[:], Reset: key.Reset, Answer: *yes.Phone})
	})
}

// phoneWaits keeps the newest phone of a person until somebody confirms it, and one that waits for a second person's yes.
func (c *Control) phoneWaits(n papers.WaitingPhone) (any, error) {
	c.mu.Lock()
	list := c.list
	c.mu.Unlock()
	if list == nil {
		return nil, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	k, code, err := access.NewPhone(list.MainKey, n) // as everybody checks it who relies on it
	if err != nil {
		return nil, invalid("%v", err)
	}
	me, known := list.Person(n.Person)
	if !known {
		me = text.AccessPerson{ID: n.Person, Username: n.Username}
	}
	if err := list.After(list.AddPhone(me, k, 0)); err != nil { // for example the phone of somebody else
		return nil, invalid("%v", err)
	}
	line := store.Event{Kind: phoneWaiting, Person: n.Person, Username: n.Username, Computer: n.Computer, Detail: "phone " + code}
	if err := c.record(line); err != nil {
		return nil, err
	}
	if n.Reset {
		line.Kind, line.Detail = papers.AlertReset, "ProIdentity has reset this account, and this phone came afterwards. Ask the person before anybody lets it in"
		if err := c.record(line); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := c.access
	next.Phones = append(slices.DeleteFunc(slices.Clone(next.Phones), func(o papers.WaitingPhone) bool {
		return (o.Person == n.Person || !waits(o.Asked)) && !inWaiting(c.list, hasPhone(o.Key))
	}), n)
	if err := c.saveRights(next); err != nil {
		return nil, err
	}
	log.Printf("remote management: a phone of %q waits for somebody who confirms it: %s", n.Username, code)
	return n, nil
}

// waits says whether a key or phone that nobody has confirmed still may be.
func waits(asked int64) bool { return time.Since(time.Unix(asked, 0)) < waitKey }

// checkPhones: a new phone in a step is the one that waits here for exactly this person.
func (r rights) checkPhones(l access.List, p, before text.AccessPerson) error {
	for _, k := range p.Phones {
		same := access.SamePhone(k) // whether its code was compared is for those to say who sign
		if slices.ContainsFunc(before.Phones, same) {
			continue
		}
		i := slices.IndexFunc(r.Phones, func(w papers.WaitingPhone) bool {
			n, _, err := access.NewPhone(l.MainKey, w)
			return err == nil && w.Person == p.ID && (waits(w.Asked) || inWaiting(&l, hasPhone(w.Key))) && same(n)
		})
		if i < 0 {
			return invalid("a phone for %q that hasn't asked here", p.Username)
		}
	}
	return nil
}
