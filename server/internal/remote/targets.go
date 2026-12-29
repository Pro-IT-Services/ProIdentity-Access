//go:build linux

package remote

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Devices without a program of ours. People reach them through another device, so here they have
// neither keys nor a state: only their entry in the signed list, and what was found there. This server
// can change neither of them.

// readTargets finds them among the entries. All other ones are devices with our agent.
func (r *rights) readTargets(l access.List) error {
	r.targets = nil
	for _, h := range l.Devices {
		entry := r.Entries[name(h.Keys)]
		if text.LabelOf(entry) != text.Label(text.AccessTarget{}) {
			continue
		}
		t, err := l.Target(entry, r.found(h.Keys))
		if err != nil {
			return err
		}
		r.targets = append(r.targets, t)
	}
	return nil
}

func (r rights) target(fits func(access.Target) bool) *access.Target {
	if i := slices.IndexFunc(r.targets, fits); i >= 0 {
		return &r.targets[i]
	}
	return nil
}

func (r rights) found(sum text.Hash) *text.Signed {
	if f, ok := r.Found[name(sum)]; ok {
		return &f
	}
	return nil
}

// at finds what a line of the list of devices stands for: a device with our agent, or one without a
// program of ours (t) and the one that reaches it. The caller holds c.mu.
func (c *Control) at(id text.ID) (d *device, t *access.Target) {
	if d = c.deviceOf(id); d != nil {
		return d, nil
	}
	if t = c.access.target(func(t access.Target) bool { return t.ID == id }); t == nil {
		return nil, nil
	}
	return c.device(func(d *device) bool { return d.sum == t.Through && d.State == accepted }), t
}

// checkMark refuses a critical device without its mark.
func checkMark(l access.List, t *access.Target, all []access.Target) error {
	if o := l.Unmarked(*t, all); o != nil {
		return invalid("%q is the same device as the critical %q, by its address or its SSH host key, so it has to be marked with as many others", t.Name, o.Name)
	}
	return nil
}

// checkTarget: it is reached through a device that is there. The caller holds c.mu.
func (c *Control) checkTarget(l access.List, t *access.Target) error {
	if o := c.device(func(o *device) bool { return o.sum == t.Through }); o == nil || !slices.ContainsFunc(l.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == t.Through }) {
		return invalid("the device that reaches %q isn't there, or not any more. Whoever removes it removes %[1]q, too", t.Name)
	}
	if c.device(func(o *device) bool { return o.ID == t.ID }) != nil {
		return invalid("%q has the number of another device", t.Name)
	}
	return nil
}

// look is a question to a device about another one, which somebody has just added.
type look struct {
	target text.ID
	seen   chan papers.Seen
}

// lookTime is how long a device may take for it.
const lookTime = 30 * time.Second

// askLook lets a device look at another one that it shall reach. The app gets the answer as the device
// has signed it.
func (c *Control) askLook(w http.ResponseWriter, r *http.Request, _ app, _ person) {
	id, err := text.ParseID(r.PathValue("id"))
	c.mu.Lock()
	d, t := c.at(id)
	switch {
	case err != nil || t == nil || d == nil:
		err = errNoTarget
	case t.Found != nil:
		err = errFound
	case d.events == nil:
		err = &refusal{http.StatusConflict, papers.CodeNotConnected, fmt.Sprintf("%q isn't connected", d.Name)}
	case c.looks[d.ID] != nil || !c.limits.ok("look "+d.ID.String(), 10, time.Minute):
		err = &refusal{http.StatusTooManyRequests, papers.CodeLimit, fmt.Sprintf("%q is just looking at another device. Try again in a moment", d.Name)}
	}
	if err != nil {
		c.mu.Unlock()
		refuseWith(w, err)
		return
	}
	x := &look{id, make(chan papers.Seen, 1)}
	c.looks[d.ID] = x
	d.events.send(papers.Event{Do: papers.DoLook, Target: id})
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.looks, d.ID)
	}()
	select {
	case v := <-x.seen:
		reply(w, v)
	case <-time.After(lookTime):
		refuse(w, http.StatusConflict, papers.CodeNotConnected, errors.New("the device doesn't answer"))
	case <-r.Context().Done():
	}
}

var (
	errNoTarget = &refusal{http.StatusNotFound, papers.CodeNotFound, "there is no such device"}
	errFound    = &refusal{http.StatusConflict, papers.CodeInvalid, "what there is at this device is known already. To look again, confirm it anew"}
)

// looked is the device's answer. Only the app can check what it has signed.
func (c *Control) looked(w http.ResponseWriter, r *http.Request, d *device) {
	var v papers.Seen
	if !body(w, r, &v) {
		return
	}
	c.mu.Lock()
	x := c.looks[d.ID]
	c.mu.Unlock()
	if x == nil || x.target != v.Target {
		refuseWith(w, errNoTarget)
		return
	}
	if (v.Seen == nil) == (v.Why == "") || v.Why != "" && !slices.Contains(papers.LookWhys, v.Why) {
		refuseWith(w, invalid("neither something found nor why not"))
		return
	}
	select {
	case x.seen <- v:
	default: // it has answered already
	}
	w.WriteHeader(http.StatusNoContent)
}

// takeFound keeps what the app has made fast: the first one for each entry, and never another one.
func (c *Control) takeFound(w http.ResponseWriter, r *http.Request, a app, p person) {
	var f text.Signed
	id, err := text.ParseID(r.PathValue("id"))
	if err != nil {
		refuseWith(w, errNoTarget)
		return
	}
	if !body(w, r, &f) {
		return
	}
	c.changing.Lock() // so nobody confirms another entry meanwhile
	defer c.changing.Unlock()
	c.mu.Lock()
	d, t := c.at(id)
	r0, l := c.access, c.list
	c.mu.Unlock()
	switch {
	case t == nil || d == nil:
		err = errNoTarget
	case t.Found != nil:
		err = errFound
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	at := name(t.Stands.Keys)
	known, err := l.Target(r0.Entries[at], &f)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	c.mu.Lock()
	err = errors.Join(checkMark(*l, &known, r0.targets), c.checkTarget(*l, &known))
	c.mu.Unlock()
	if err != nil {
		refuseWith(w, err)
		return
	}
	if err := c.record(store.Event{Kind: accessChanged, Person: a.Person, Username: p.Username, Computer: p.Computer, Agent: id.String(), Device: t.Name, Through: d.Name, Detail: foundWords(*known.Found)}); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() || c.list != l {
		refuseWith(w, errNoTarget)
		return
	}
	next := c.access
	if next.Found = maps.Clone(next.Found); next.Found == nil {
		next.Found = map[string]text.Signed{}
	}
	next.Found[at] = f
	if err = next.readTargets(*l); err == nil {
		err = c.saveRights(next)
	}
	if err == nil {
		err = c.apply()
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	log.Printf("remote management: %q, which %q reaches, %s", t.Name, d.Name, foundWords(*known.Found))
	w.WriteHeader(http.StatusNoContent)
}

func foundWords(f text.Found) string {
	how := func(plain, old bool) string {
		switch {
		case plain:
			return " without encryption"
		case old:
			return " with old encryption"
		}
		return ""
	}
	var words []string
	for _, w := range f.Web {
		words = append(words, fmt.Sprintf("web page on port %d%s", w.Port, how(w.Certificate == nil, w.Old)))
	}
	if f.SSH != nil {
		words = append(words, "SSH"+how(false, f.SSH.Old))
	}
	if f.RDP != nil {
		words = append(words, "Remote Desktop")
	}
	if f.VNC {
		words = append(words, "VNC")
	}
	return "was found at " + f.Address + ": " + strings.Join(words, ", ")
}
