//go:build linux

package remote

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Whoever has no security key signs with a key of the app on this computer (text.AccessComputer) and types the 6-digit code from the phone. Devices
// check the signature, and only this server the code. Which second factor the codes of a person come from stands here and not in the database:
// otherwise one stolen code would be enough to put another phone there, and with it to have all later ones.

const fileCodes = "codes"

// codes is that file, by user ID. What the pointers show is never changed, only replaced.
type codes map[string]codesOf

type codesOf struct {
	Which string  `json:"which"`           // the second factor whose codes count (remotehook.Codes)
	Next  int64   `json:"next,omitempty"`  // root has reset it: until then the next one counts without more
	Wrong []int64 `json:"wrong,omitempty"` // when somebody has typed wrong ones, in the last 24 hours. A right one changes nothing about them
}

const (
	afterReset = time.Hour
	fewWrong   = 5
	firstPause = 15 * time.Minute
	countWrong = 24 * time.Hour
)

// pause is until when no further code is looked at.
func (x codesOf) pause() time.Time {
	n := len(x.Wrong)
	if n < fewWrong {
		return time.Time{}
	}
	return time.Unix(x.Wrong[n-1], 0).Add(min(firstPause<<min(n-fewWrong, 10), countWrong))
}

func (x codesOf) recent(now time.Time) codesOf {
	x.Wrong = slices.DeleteFunc(slices.Clone(x.Wrong), func(at int64) bool { return now.Sub(time.Unix(at, 0)) >= countWrong })
	return x
}

// setCodes stores what counts for a person from now on. The caller holds c.mu.
func (c *Control) setCodes(person string, x codesOf) error {
	next := codes{person: x}
	for id, o := range c.codes {
		if id != person {
			next[id] = o
		}
	}
	if err := c.store(fileCodes, next); err != nil {
		return err
	}
	c.codes = next
	return nil
}

// code is the last check of whatever somebody has signed on a computer, after everything else about it is right. So nobody finds out whether a
// code is right without that key, and a code counts for exactly one thing.
func (c *Control) code(r *http.Request, a app, p person) error {
	c.typing.Lock() // two at once would both be the fifth try
	defer c.typing.Unlock()
	c.mu.Lock()
	x := c.codes[a.Person].recent(time.Now())
	c.mu.Unlock()
	typed := r.Header.Get(papers.CodeHeader)
	which, err := c.second.Which(a.Person)
	switch {
	case err != nil:
		return errCantSay(err)
	case which == "" || which != x.Which && time.Now().Unix() >= x.Next:
		return &refusal{http.StatusConflict, papers.CodeNewPhone, "the codes of this person come from another phone than before, and nobody has confirmed that yet"}
	case typed == "":
		return &refusal{http.StatusConflict, papers.CodeNeeded, "the 6-digit code from the phone is missing"}
	case time.Now().Before(x.pause()):
		return errPause(x)
	}
	if which != x.Which { // the first one after root has reset it
		x.Which, x.Next = which, 0
	}
	verdict, err := c.second.Check(a.Person, which, typed)
	if err != nil {
		return errCantSay(err)
	}
	switch verdict {
	case remotehook.CodeUsed:
		return &refusal{http.StatusConflict, papers.CodeUsed, "this code was used already"}
	case remotehook.CodeBusy:
		return &later{refusal{http.StatusConflict, papers.CodePause, "ProIdentity is asked too often at the moment"}, time.Now().Add(time.Minute)}
	case remotehook.CodeRight:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.setCodes(a.Person, x)
	case remotehook.CodeOther:
		return &refusal{http.StatusConflict, papers.CodeNewPhone, "this person has another phone since a moment"}
	}
	x.Wrong = append(x.Wrong, time.Now().Unix())
	c.mu.Lock()
	err = c.setCodes(a.Person, x)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if n := len(x.Wrong); n >= fewWrong {
		c.note(store.Event{Kind: papers.AlertCodes, Person: a.Person, Username: p.Username, Computer: p.Computer,
			Detail: fmt.Sprintf("%d wrong codes in 24 hours, signed with the key of a computer of this person. If that wasn't this person, block the computer named here in the panel at once: Servers, your server, Devices, Revoke. Somebody has that key, so afterwards take the computer out in the Access app, Who may what, or with the recovery file", n)})
		return errPause(x)
	}
	return &refusal{http.StatusForbidden, papers.CodeWrong, "wrong code"}
}

func errPause(x codesOf) error {
	return &later{refusal{http.StatusTooManyRequests, papers.CodePause, "too many wrong codes"}, x.pause()}
}

func errCantSay(err error) error {
	log.Printf("ERROR: remote management: a code can't be checked: %v", err)
	return &refusal{http.StatusServiceUnavailable, papers.CodePhoneAway, "nobody can say at the moment whether this code is right"}
}

// remember lets the codes count that this person's phone shows now. The caller holds c.mu, and names the second factor it means.
func (c *Control) remember(person, which string) error {
	x := c.codes[person]
	x.Which, x.Next = which, 0
	return c.setCodes(person, x)
}

// newCodes are people with a computer in the list whose second factor is another one than before.
func (c *Control) newCodes(l access.List, all codes, only func(id string) bool) (list []papers.NewCodes) {
	for _, p := range l.People {
		if len(p.Computers) == 0 || !only(p.ID) {
			continue
		}
		which, err := c.second.Which(p.ID)
		if x := all[p.ID]; err != nil || which == "" || which == x.Which || time.Now().Unix() < x.Next {
			continue
		}
		list = append(list, papers.NewCodes{Person: p.ID, Username: p.Username, Code: text.ShortCode(codesHash(p.ID, which))})
	}
	return list
}

func codesHash(person, which string) text.Hash {
	sum, err := text.Sum(text.ApprovalCodes{MainKey: text.Fingerprint{1}, Person: person, Username: which, Codes: text.Hash{1}, OneTimeValue: text.OneTimeValue{Random: text.Random{1}}})
	if err != nil {
		return text.Hash{}
	}
	return sum
}

// confirmCodes is root, who types the code that the app of such a person shows. The caller holds c.mu.
func (c *Control) confirmCodes(code string) (said string, found bool, err error) {
	for _, n := range c.newCodes(*c.list, c.codes, func(string) bool { return true }) {
		if n.Code != code {
			continue
		}
		which, err := c.second.Which(n.Person)
		if err == nil && text.ShortCode(codesHash(n.Person, which)) == code {
			err = c.remember(n.Person, which)
		}
		if err != nil {
			return "", true, err
		}
		c.note(store.Event{Kind: papers.AlertNewCodes, Person: n.Person, Username: n.Username, Detail: "the codes come from a new phone. Root has confirmed that on the server"})
		return fmt.Sprintf("Done. The codes from the new phone of %q count now.", n.Username), true, nil
	}
	return "", false, nil
}

// resetSecond is "proidentity remote reset-2fa NAME", for somebody alone who has lost the phone: nobody else could reset it in the panel. The
// second factor that this person sets up in the next hour counts at once.
func (c *Control) resetSecond(username string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return "", errOff
	}
	i := slices.IndexFunc(c.list.People, func(p text.AccessPerson) bool { return p.Username == username })
	if i < 0 {
		return "", errors.New("nobody in remote management has this username. A full admin resets the 2FA of others in the panel")
	}
	p := c.list.People[i]
	if err := c.setCodes(p.ID, codesOf{Next: time.Now().Add(afterReset).Unix()}); err != nil { // the wrong ones from before are forgotten, too
		return "", err
	}
	if err := c.second.Reset(p.ID); err != nil {
		return "", err
	}
	c.note(store.Event{Kind: papers.AlertNewCodes, Person: p.ID, Username: p.Username, Detail: "root has reset the 2FA on the server. The next phone that this person sets up counts"})
	log.Printf("remote management: root has reset the 2FA of %q", p.Username)
	return fmt.Sprintf("Done. %q signs in with the password now and sets up the 2FA anew, within one hour.", p.Username), nil
}

// askCodes gives the text with which somebody lets the codes of a new phone count: the person with a security key, or somebody else who may
// confirm changes.
func (c *Control) askCodes(w http.ResponseWriter, r *http.Request, a app, p person) {
	var ask papers.AskCodes
	if !body(w, r, &ask) {
		return
	}
	c.mu.Lock()
	list, all := *c.list, c.codes
	manages := c.standing(a.Person, p).manages
	c.mu.Unlock()
	who, _ := list.Person(ask.Person)
	changed := c.newCodes(list, all, func(id string) bool { return id == ask.Person })
	which, err := c.second.Which(ask.Person)
	if err != nil {
		refuseWith(w, errCantSay(err))
		return
	}
	if len(changed) == 0 || ask.Person != a.Person && !manages {
		refuseWith(w, errGone)
		return
	}
	v, err := c.oneTime.Open(func(v text.OneTimeValue) text.ApprovalCodes {
		return text.ApprovalCodes{MainKey: list.MainKey, Person: who.ID, Username: who.Username, Codes: codesHash(who.ID, which), OneTimeValue: v}
	})
	b, e := text.Bytes(v)
	if err := errors.Join(err, e); err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Asked{Text: b})
}

func (c *Control) takeCodes(w http.ResponseWriter, r *http.Request, a app, p person) {
	var o papers.ApprovedCodes
	if !body(w, r, &o) {
		return
	}
	v, err := text.Read[text.ApprovalCodes](o.Text)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	list := *c.list
	c.mu.Unlock()
	me, _ := list.Person(a.Person)
	switch _, err := list.Approved(c.policy, me, v, o.Approval); {
	case err != nil:
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, err)
		return
	case o.Approval.Phone != nil, v.Person == a.Person && o.Approval.Computer != nil, v.Person != a.Person && !me.Manages: // a new phone doesn't confirm itself
		refuse(w, http.StatusForbidden, papers.CodeOnlyKey, errors.New("this needs a security key, or somebody else who may confirm changes"))
		return
	}
	if o.Approval.Computer != nil {
		err = c.code(r, a, p)
	}
	which, e := c.second.Which(v.Person)
	if err = errors.Join(err, e); err == nil && codesHash(v.Person, which) != v.Codes {
		err = errGone
	}
	if err == nil {
		err = c.oneTime.Use(v)
	}
	if err == nil {
		err = c.record(store.Event{Kind: papers.AlertNewCodes, Person: a.Person, Username: p.Username, Computer: p.Computer, Detail: fmt.Sprintf("the codes of %q come from a new phone, and count now", v.Username)})
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.remember(v.Person, which); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- a further computer ----------------------------------------------------------------------

// invitation is what the first computer of a person has left here for a further one. Only in memory, one for each person.
type invitation struct {
	proof papers.Bytes
	until time.Time
}

const invited = 15 * time.Minute

// inviteComputer: this computer shows 16 characters now, which are typed on the new one.
func (c *Control) inviteComputer(w http.ResponseWriter, r *http.Request, a app, _ person) {
	var i papers.Invitation
	if !body(w, r, &i) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if me, _ := c.list.Person(a.Person); len(me.Keys)+len(me.Computers) == 0 || !c.list.Settings.Codes || len(i.Proof) != 32 {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("only somebody who confirms connections adds a computer, and only as long as codes are allowed"))
		return
	}
	c.invitations[a.Person] = invitation{i.Proof, time.Now().Add(invited)}
	w.WriteHeader(http.StatusNoContent)
}

// newComputer gives it to the new computer, over the ordinary way: that one doesn't know yet whether this is the right server.
func (c *Control) newComputer(w http.ResponseWriter, _ *http.Request, who remotehook.Caller) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i, ok := c.invitations[who.Person]
	if !c.on() || who.SignedInOn == "" || !ok || time.Now().After(i.until) {
		refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("no other computer of this person shows a code at the moment"))
		return
	}
	reply(w, papers.Invitation{Proof: i.proof})
}

// idOf names the key or computer that stands for w in the list, for what is locked for it.
func (w waitingKey) idOf() (text.Hash, error) {
	if w.New != nil {
		x, err := w.New.Access()
		if err != nil {
			return text.Hash{}, err
		}
		return approval.Computer{AccessComputer: x}.ID()
	}
	return approval.Key{Credential: w.Access.Credential, Public: w.Access.Key}.ID()
}
