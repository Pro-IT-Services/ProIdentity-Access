//go:build linux

package remote

import (
	"cmp"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The calls of the app about who may do what. The app checks everything it gets here once more,
// beginning at the main key that it knows.

func (c *Control) getAccess(w http.ResponseWriter, r *http.Request, a app, p person) {
	after, err := strconv.ParseUint(cmp.Or(r.FormValue("after"), "0"), 10, 64)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	list, all, manages := *c.list, c.codes, c.standing(a.Person, p).manages
	c.mu.Unlock()
	changed := c.newCodes(list, all, func(id string) bool { return id == a.Person || manages })
	c.mu.Lock()
	defer c.mu.Unlock()
	out := papers.Access{NewCodes: changed, Steps: c.access.after(after), Locked: c.access.Locked[a.Person], Recordings: c.access.Recordings[a.Person], Docker: c.host.Containers, Rules: true}
	me := c.standing(a.Person, p)
	for _, x := range c.access.Waiting {
		if (me.manages || x.Person == a.Person) && (waits(x.Asked) || inWaiting(c.list, x.in)) {
			out.Waiting = append(out.Waiting, x.WaitingKey)
		}
	}
	for _, x := range c.access.Phones {
		if (me.manages || x.Person == a.Person) && (waits(x.Asked) || inWaiting(c.list, hasPhone(x.Key))) {
			out.Phones = append(out.Phones, x)
		}
	}
	if me.manages {
		for _, w := range c.list.Waiting {
			n := c.access.Beside[w.Change.Number]
			out.Entries = append(append(out.Entries, n.Devices...), n.Targets...)
		}
	}
	_, listed := c.list.Person(a.Person)
	recovers := listed || me.admin // whoever may open with the recovery file, whatever his rights. Without the file it opens nothing
	if recovers {
		out.Recovery = c.access.Recovery
	}
	for _, o := range c.access.Older {
		k := papers.OlderKey{Key: o.Key}
		if me.recordings {
			k.Box, k.Mine = o.Box, o.People[a.Person]
		}
		if recovers {
			k.Recovery = o.Recovery
		}
		if k.Box != nil || k.Mine != nil || k.Recovery != nil {
			out.Older = append(out.Older, k)
		}
	}
	out.AddPhone = c.phones.state == papers.PhonesReady
	shows := c.shows(a.Person, p)
	for _, d := range c.setup.Agents {
		if d.State == accepted && d.Proven > max(c.list.Number, out.Newer) {
			if out.Newer, out.NewerOn, out.NewerBy = d.Proven, "", d.ProvenBy; shows(d, nil) {
				out.NewerOn = d.Name
			}
		}
	}
	reply(w, out)
}

func (c *Control) postStep(w http.ResponseWriter, r *http.Request, a app, p person) {
	var n papers.NewStep
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStep)).Decode(&n); err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	if n.By != nil && n.By.Phone != nil {
		refuseWith(w, errOnlyAsked)
		return
	}
	if err := c.takeStep(n, a.Person, store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer}, func() error { return c.code(r, a, p) }); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// askKey gives the text that a new security key signs when it is registered.
func (c *Control) askKey(w http.ResponseWriter, _ *http.Request, a app, p person) {
	k := c.working()
	if k == nil || !c.limits.ok("key "+a.Installation, 10, time.Hour) { // not for the person: a stolen computer would use it up for the new one
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many tries"))
		return
	}
	v, err := c.oneTime.Open(func(v text.OneTimeValue) text.ApprovalRegisterKey {
		return text.ApprovalRegisterKey{Server: k.private.Server, Person: a.Person, Username: p.Username, OneTimeValue: v}
	})
	b, e := text.Bytes(v)
	if err := errors.Join(err, e); err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Asked{Text: b})
}

// in says whether a change brings this key or computer.
func (w waitingKey) in(c text.ApprovalAccess) bool {
	id, err := w.idOf()
	return err == nil && slices.ContainsFunc(c.People, func(p text.AccessPerson) bool { return (access.List{ApprovalAccess: text.ApprovalAccess{People: []text.AccessPerson{p}, Settings: &text.AccessSettings{}}}).Counts(p.ID, id) })
}

func sameKey(w waitingKey, id text.Hash) bool { own, err := w.idOf(); return err == nil && own == id }

// postKey lets a security key, or a computer, wait. It gives nobody anything until somebody who may has compared
// its code and signed a step with it.
func (c *Control) postKey(w0 http.ResponseWriter, r *http.Request, a app, p person) {
	var n papers.NewKey
	k := c.working()
	if k == nil || !body(w0, r, &n) {
		return
	}
	w := waitingKey{Locked: n.Locked, WaitingKey: papers.WaitingKey{Person: a.Person, Username: p.Username, Name: p.Name, Computer: p.Computer,
		Asked: time.Now().Unix(), Register: n.Register, Object: n.Object, HPKE: n.HPKE}}
	var code string
	var err error
	if n.Computer != nil {
		w.New, w.Secret, w.Proof, w.Address = n.Computer, &n.Secret, n.Proof, a.Address
		if w.Which, err = c.second.Which(a.Person); err == nil && w.Which == "" {
			err = notReady("this account has no two-factor sign-in, so there is no code. Switch it on first")
		}
		if err != nil {
			refuseWith(w0, err)
			return
		}
		_, code, err = access.NewComputer(k.private.Server, a.Person, n.Register, n.Computer, n.Secret, n.HPKE)
	} else {
		w.Access, code, err = access.Proven(c.policy, k.private.Server, a.Person, n)
	}
	var v text.ApprovalRegisterKey
	if err == nil {
		v, err = text.Read[text.ApprovalRegisterKey](n.Register)
	}
	if err == nil {
		err = c.oneTime.Use(v)
	}
	if err != nil {
		refuseWith(w0, invalid("%v", err))
		return
	}
	if err := c.record(store.Event{Kind: keyWaits, Person: a.Person, Username: p.Username, Computer: p.Computer, Detail: w.what() + " " + code}); err != nil {
		refuseWith(w0, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.list == nil {
		refuse(w0, http.StatusNotFound, papers.CodeOff, errOff)
		return
	}
	if slices.ContainsFunc(c.list.People, func(o text.AccessPerson) bool { return w.in(text.ApprovalAccess{People: []text.AccessPerson{o}}) }) {
		refuseWith(w0, invalid("this %s is registered already", w.what()))
		return
	}
	id, _ := w.idOf()
	next, mine := c.access, 0
	next.Waiting = nil
	for _, o := range slices.Backward(c.access.Waiting) { // the newest ones stay
		if !inWaiting(c.list, o.in) { // one that waits for a second person's yes stays anyway
			if o.Person == a.Person {
				mine++
			}
			if o.Person == a.Person && mine >= maxKeys || !waits(o.Asked) || sameKey(o, id) {
				continue
			}
		}
		next.Waiting = append(next.Waiting, o)
	}
	slices.Reverse(next.Waiting)
	next.Waiting = append(next.Waiting, w)
	if err := c.saveRights(next); err != nil {
		refuseWith(w0, err)
		return
	}
	log.Printf("remote management: a %s of %q waits for somebody who confirms it: %s", w.what(), p.Username, code)
	w0.WriteHeader(http.StatusNoContent)
}

func (c *Control) getPeople(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	all, err := c.people.everybody()
	if err != nil {
		refusePerson(w, err)
		return
	}
	reply(w, all)
}

// invite lets somebody register a security key or a phone in the app. It gives no right to any device.
func (c *Control) invite(w http.ResponseWriter, r *http.Request, a app, p person) {
	id := r.PathValue("id")
	who, err := c.people.account(id)
	if errors.Is(err, errNotAllowed) {
		refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("there is no such person, or this one is blocked"))
		return
	}
	if err != nil {
		refusePerson(w, err)
		return
	}
	if err := c.record(store.Event{Kind: personInvited, Person: a.Person, Username: p.Username, Computer: p.Computer, Detail: who.Username + " may register a security key or a phone in the app"}); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next, now := c.access, time.Now()
	next.Invited = map[string]int64{id: now.Add(waitKey).Unix()}
	for o, until := range maps.All(c.access.Invited) {
		if o != id && now.Unix() < until {
			next.Invited[o] = until
		}
	}
	if err := c.saveRights(next); err != nil {
		refuseWith(w, err)
		return
	}
	c.update()
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) appJoin(w http.ResponseWriter, _ *http.Request, _ app, p person) {
	j, err := c.newJoin(p.Username)
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, j)
}
