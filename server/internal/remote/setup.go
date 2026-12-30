//go:build linux

package remote

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Setting up, once: the first admin's app makes the main key and signs with it the keys of this
// server and the first list. It counts only after root has typed the code that the app shows. So a
// stolen sign-in can't set up anything, and this server never has the main key.

// asked is what this server has offered an app to sign. It lies only in memory.
type asked struct {
	mainKey  text.Pair
	private  papers.Private
	paper    []byte
	register text.ApprovalRegisterKey
}

// pending is a set-up that waits for root.
type pending struct {
	Installation string       `json:"installation"`
	Person       string       `json:"person"`
	Username     string       `json:"username"`
	Computer     string       `json:"computer"`
	At           int64        `json:"at"`
	Keys         serverKeys   `json:"keys"`
	Setup        papers.Setup `json:"setup"`
}

const (
	maxPending = 5
	setupTime  = 24 * time.Hour
)

func (c *Control) state() string {
	if c.paused() != "" {
		return papers.StateOff
	}
	return c.stage()
}

// stage is how far somebody has got with it, also while it is paused.
func (c *Control) stage() string {
	switch {
	case c.setup == nil || c.off:
		return papers.StateOff
	case c.keys != nil:
		return papers.StateOn
	case len(c.waitingSetups()) > 0:
		return papers.StateConfirm
	}
	return papers.StateSetup
}

func (c *Control) waitingSetups() []*pending {
	return slices.DeleteFunc(slices.Clone(c.setup.Pending), func(p *pending) bool { return time.Since(time.Unix(p.At, 0)) > setupTime })
}

// maySetUp lets in full admins on a registered computer, while nobody has set it up.
func (c *Control) maySetUp(f func(http.ResponseWriter, *http.Request, remotehook.Caller, person)) func(http.ResponseWriter, *http.Request, remotehook.Caller) {
	return func(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
		c.mu.Lock()
		state := c.state()
		c.mu.Unlock()
		switch p, err := c.people.person(signInOf(who)); {
		case state == papers.StateOff:
			refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		case state == papers.StateOn:
			refuse(w, http.StatusConflict, papers.CodeNotAllowed, errors.New("remote management is set up already"))
		case who.Installation == "" || err == nil && !p.Admin:
			refusePerson(w, errNotAllowed)
		case err != nil:
			refusePerson(w, err)
		case !c.limits.ok("setup "+who.Installation, 20, time.Hour):
			refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many tries"))
		default:
			f(w, r, who, p)
		}
	}
}

func (c *Control) askSetup(w http.ResponseWriter, r *http.Request, who remotehook.Caller, p person) {
	var ask papers.SetupAsk
	if !body(w, r, &ask) {
		return
	}
	known, err := text.FingerprintOf(ask.MainKey)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	tunnelKey := c.setup.Key.Private.Public()
	c.mu.Unlock()
	private, paper, err := papers.NewPrivate(known, papers.NewID(), 1, text.WireGuardKey(tunnelKey), time.Now())
	if err != nil {
		refuseWith(w, err)
		return
	}
	a := &asked{mainKey: ask.MainKey, private: private}
	if a.paper, err = text.Bytes(paper); err == nil {
		a.register, err = c.oneTime.Open(func(v text.OneTimeValue) text.ApprovalRegisterKey {
			return text.ApprovalRegisterKey{Server: private.Server, Person: who.Person, Username: p.Username, OneTimeValue: v}
		})
	}
	register, e := text.Bytes(a.register)
	if err := errors.Join(err, e); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.asked) >= maxPending && c.asked[who.Installation] == nil {
		clear(c.asked) // full admins only. Whoever is in the middle of it begins again
	}
	c.asked[who.Installation] = a
	reply(w, papers.SetupAsked{Paper: a.paper, Register: register})
}

func (c *Control) takeSetup(w http.ResponseWriter, r *http.Request, who remotehook.Caller, p person) {
	var s papers.Setup
	if !body(w, r, &s) {
		return
	}
	c.mu.Lock()
	a := c.asked[who.Installation]
	c.mu.Unlock()
	if a == nil {
		refuseWith(w, invalid("this app hasn't asked, or too long ago. Begin again"))
		return
	}
	if err := c.checkSetup(a, s, who.Person, p); err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	code, err := access.Code(s.First)
	if err == nil {
		err = c.oneTime.Use(a.register)
	}
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.asked, who.Installation)
	if c.state() == papers.StateOn || c.setup == nil {
		refuse(w, http.StatusConflict, papers.CodeNotAllowed, errors.New("somebody else has set it up meanwhile"))
		return
	}
	// One for each person: a stolen sign-in takes neither all places nor that of somebody else.
	list := slices.DeleteFunc(c.waitingSetups(), func(o *pending) bool { return o.Person == who.Person })
	if len(list) >= maxPending {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("several people have set it up already, and nobody has typed the code on the server"))
		return
	}
	c.setup.Pending = append(list, &pending{Installation: who.Installation, Person: who.Person, Username: p.Username, Computer: p.Computer, At: time.Now().Unix(),
		Keys: serverKeys{Private: a.private, Server: papers.Server{MainKey: s.MainKey, Papers: []text.Signed{s.Paper}}}, Setup: s})
	if err := c.save(); err != nil {
		refuseWith(w, err)
		return
	}
	log.Printf("remote management: %q has set it up on %q. It counts once root has typed the code that the app shows (%s…)", p.Username, p.Computer, code[:4])
	w.WriteHeader(http.StatusNoContent)
}

// checkSetup: the main key has signed exactly the paper that this server has offered, and a list
// with nobody but this person, whose security key proves its maker.
func (c *Control) checkSetup(a *asked, s papers.Setup, id string, p person) error {
	if s.MainKey != a.mainKey || !bytes.Equal(s.Paper.Text, a.paper) {
		return errors.New("this isn't what the server has offered")
	}
	server := papers.Server{MainKey: s.MainKey, Papers: []text.Signed{s.Paper}}
	if _, err := server.Working(); err != nil {
		return err
	}
	l, _, err := access.Next(s.MainKey, nil, s.First)
	if err != nil {
		return err
	}
	if l.Server != a.private.Server || len(l.People) != 1 || len(l.Devices) > 0 || len(l.Roles) > 0 {
		return errors.New("the first list has to be for this server, with one person and no device")
	}
	me := l.People[0]
	if me.ID != id || me.Username != a.register.Username || me.Name != nil && *me.Name != p.Name || len(me.Keys)+len(me.Computers) != 1 || me.HPKE == nil || !me.Recordings || len(me.Phones) > 0 {
		return errors.New("the first list has to name the person who is signed in, with one security key or one computer")
	}
	register, err := text.Bytes(a.register)
	if err != nil {
		return err
	}
	if len(s.Recordings) == 0 || len(s.Recovery) == 0 || len(s.Locked.Box) == 0 {
		return errors.New("something is missing")
	}
	if len(me.Computers) == 1 { // without a code: root's line proves this person
		_, _, err := access.NewComputer(a.private.Server, id, register, papers.ComputerOf(me.Computers[0]), s.Secret, me.HPKE[:])
		return err
	}
	k, _, err := access.Proven(c.policy, a.private.Server, id, papers.NewKey{Register: register, Object: me.Keys[0].Object, Secret: s.Secret, HPKE: me.HPKE[:]})
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(k, me.Keys[0]) {
		return errors.New("the list names another security key")
	}
	return nil
}

// confirm is "proidentity remote confirm CODE": root says with the code that this is the main key,
// the person and the security key that the app shows. Once it is set up, it is for the second person.
func (c *Control) confirm(typed string) (string, error) {
	code, err := text.TypedCode(typed)
	if err != nil {
		return "", errors.New("this isn't a code. It has 16 letters and digits, as the Access app shows them")
	}
	c.changing.Lock()
	defer c.changing.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.state() {
	case papers.StateOff:
		return "", errOff
	case papers.StateOn:
		return c.confirmSecond(code)
	}
	for _, p := range c.waitingSetups() {
		if have, err := access.Code(p.Setup.First); err != nil || have != code {
			continue
		}
		k, err := p.Keys.open()
		if err != nil {
			return "", err
		}
		l, _, err := access.Next(p.Setup.MainKey, nil, p.Setup.First)
		if err != nil {
			return "", err
		}
		r := rights{Steps: []papers.Step{p.Setup.First}, numbers: []uint64{l.Number}, Entries: map[string]papers.Bytes{}, Invited: map[string]int64{},
			Locked: map[string][]papers.Locked{p.Person: {p.Setup.Locked}}, Recordings: map[string]papers.Bytes{p.Person: p.Setup.Recordings}, Recovery: p.Setup.Recovery}
		if len(l.People[0].Computers) > 0 { // from now on the codes of the phone count that this person signs in with
			which, err := c.second.Which(p.Person)
			if err == nil && which == "" {
				err = fmt.Errorf("%q has no 2FA any more. Switch it on first", p.Username)
			}
			if err == nil {
				err = c.remember(p.Person, which)
			}
			if err != nil {
				return "", err
			}
		}
		if err := c.saveRights(r); err != nil { // without the keys it counts for nothing yet
			return "", err
		}
		before := *c.setup
		c.setup.Keys, c.setup.Pending = &p.Keys, nil
		if err := c.save(); err != nil {
			*c.setup = before
			return "", err
		}
		c.keys, c.list = k, &l
		clear(c.asked)
		c.relay.hasKey = false // it has got none so far
		c.update()
		words, err := between(access.List{}, l)
		words, _ = shown(words, "", err)
		c.note(store.Event{Kind: setupDone, Person: p.Person, Username: p.Username, Computer: p.Computer, Detail: words})
		log.Printf("remote management: root has confirmed the set-up of %q", p.Username)
		with := "the security key"
		if len(l.People[0].Computers) > 0 {
			with = "the code from the phone"
		}
		return fmt.Sprintf("Done. %q can use remote management now, with %s.", p.Username, with), nil
	}
	return "", errors.New("nobody has set it up with this code. Compare it with the one in the Access app")
}

// confirmSecond: as long as there has never been a second person who may confirm changes, root says with the code
// which security key belongs to that one. Afterwards the two of them agree in the app. The caller holds c.changing
// and c.mu.
func (c *Control) confirmSecond(code string) (string, error) {
	if said, found, err := c.confirmCodes(code); found {
		return said, err
	}
	if c.list.Settings.OneAdmin {
		return "", errors.New("nobody has to type a code here. Whoever set this up confirms the security key in the Access app")
	}
	if c.list.Two {
		return "", errors.New("two people confirm this in the Access app, not here. If that isn't possible any more, the recovery file does it")
	}
	for i, w := range c.access.Waiting {
		if have, err := c.codeOf(w); err != nil || have != code || !waits(w.Asked) {
			continue
		}
		next := c.access
		next.Waiting = slices.Clone(next.Waiting)
		next.Waiting[i].Root = true
		if err := c.saveRights(next); err != nil {
			return "", err
		}
		c.note(store.Event{Kind: rootTyped, Person: w.Person, Username: w.Username, Computer: w.Computer, Detail: w.what() + " " + code})
		log.Printf("remote management: root has confirmed the %s %s of %q", w.what(), code, w.Username)
		return fmt.Sprintf("Done. Whoever has set this up lets %q in now, in the Access app.", w.Username), nil
	}
	return "", errors.New("no security key with this code waits here. Compare it with the one in the Access app")
}

// Files of stage 2. The first one has a main key in it.
var oldFiles = []string{"lab", "viewers"}

// forgetEverything is for a server that begins anew: devices join again. The recordings go, too,
// because nobody could open them any more.
func (c *Control) forgetEverything() (err error) {
	for _, f := range append(oldFiles, fileSetup, fileAccess, fileInstallers, fileScanners, fileUpdates, fileOutside, filePermit, fileCodes, fileCleared, "recordings", "halves", "sessions", "seen") {
		err = errors.Join(err, os.RemoveAll(filepath.Join(c.host.State, f)))
	}
	return err
}
