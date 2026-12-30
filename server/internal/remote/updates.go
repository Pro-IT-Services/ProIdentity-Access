//go:build linux

package remote

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/internal/requestip"
	"proidentity/remote/access"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/update"
)

// Which device has which version of the agent, and who gets the new one when (update.Rollout). Each device checks by itself what it
// takes, so nothing here can put another program on it.

const fileUpdates = "updates"

// updates is that file.
type updates struct {
	Rollout update.Rollout       `json:"rollout"`
	Groups  []papers.UpdateGroup `json:"groups"`
	Devices map[string]*runsNow  `json:"devices"` // by keys hash
}

// runsNow is what a device has said about its agent.
type runsNow struct {
	Version string         `json:"version"`
	Since   int64          `json:"since"`
	Trying  bool           `json:"trying,omitempty"`
	Lowest  string         `json:"lowest,omitempty"`
	Offered string         `json:"offered,omitempty"` // the newest version that it was offered
	Back    *text.WentBack `json:"back,omitempty"`
	Gone    int64          `json:"gone,omitempty"` // somebody has taken the agent away there
}

func (a *agents) load(folder string) { load(folder, fileUpdates, &a.updates) }

func (c *Control) saveUpdates() {
	for keys := range c.agents.Devices {
		if d := c.device(func(d *device) bool { return name(d.sum) == keys }); d == nil || d.State == removed {
			delete(c.agents.Devices, keys)
		}
	}
	if err := c.store(fileUpdates, c.agents.updates); err != nil {
		log.Printf("ERROR: remote management: %v", err) // the devices say it again
	}
}

var versionRe = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){2}$`)

// runs notes the version that a device says. The caller holds c.mu.
func (c *Control) runs(d *device, version string) (x *runsNow, changed bool) {
	if c.agents.Devices == nil {
		c.agents.Devices = map[string]*runsNow{}
	}
	if x = c.agents.Devices[name(d.sum)]; x == nil {
		x = &runsNow{}
		c.agents.Devices[name(d.sum)] = x
	}
	if versionRe.MatchString(version) && x.Version != version {
		x.Version, x.Since, changed = version, time.Now().Unix(), true
	}
	if x.Gone != 0 {
		x.Gone, changed = 0, true
	}
	return x, changed
}

// newRelease begins to give out the version that came with this server. The caller holds c.mu.
func (c *Control) newRelease() {
	if v := c.agents.pack.Version; c.agents.Rollout.Version != v {
		c.agents.Rollout = update.Rollout{Version: v, State: update.Testing}
		if c.setup != nil {
			c.saveUpdates()
		}
	}
}

func (c *Control) deviceUpdate(k *keys, q text.QuestionUpdate) (text.Labeled, error) {
	if !versionRe.MatchString(q.Version) || !versionRe.MatchString(q.Lowest) || q.Back != nil && (!versionRe.MatchString(q.Back.Version) || q.Back.Why != update.WhyCrashed && q.Back.Why != update.WhyNoLink) {
		return nil, errors.New("this isn't what an agent says")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == q.Keys })
	if d == nil {
		return nil, papers.ErrUnknownKeys
	}
	answer := text.AnswerUpdate{AnswerHead: k.answer(q.QuestionHead, "none")}
	if d.State != accepted {
		return answer, nil
	}
	x, changed := c.runs(d, q.Version)
	changed = changed || x.Trying != q.Trying || x.Lowest != q.Lowest
	x.Trying, x.Lowest = q.Trying, q.Lowest
	if q.Back != nil && (x.Back == nil || *x.Back != *q.Back) {
		x.Back, changed = q.Back, true
		why := "it ended again and again"
		if q.Back.Why == update.WhyNoLink {
			why = "it got no connection"
		}
		c.note(store.Event{Kind: papers.AlertBack, Agent: d.ID.String(), Device: d.Name, Detail: fmt.Sprintf("version %s didn't work there, because %s. Version %s runs again", q.Back.Version, why, q.Version)})
	}
	if pack := c.agents.pack; pack != nil {
		all, me := []update.Device{}, update.Device{}
		for _, o := range c.setup.Agents {
			if o.State == accepted {
				all = append(all, c.updateOf(o))
				if o == d {
					me = all[len(all)-1]
				}
			}
		}
		r := &c.agents.Rollout
		before := *r
		if r.Look(all, time.Now()) {
			c.note(store.Event{Kind: papers.AlertStopped, Device: r.Why, Detail: fmt.Sprintf("version %s of the agent isn't given to further computers, because %s went back. Somebody has to say so before it goes on", r.Version, r.Why)})
		}
		if r.Offers(me, all) {
			answer.Result = "offer"
			answer.Offer = &text.Offer{Release: pack.Text, Signatures: []byte(pack.Signatures), Now: r.Now}
			if g := c.updateGroup(d.entry.Group); g.From != g.To {
				answer.Offer.Hours = &text.Hours{From: uint64(g.From), To: uint64(g.To)}
			}
			changed, x.Offered = changed || x.Offered != r.Version, r.Version
		}
		changed = changed || *r != before
	}
	if changed {
		c.saveUpdates()
	}
	return answer, nil
}

// updateOf is a device as the rollout sees it.
func (c *Control) updateOf(d *device) update.Device {
	x := c.agents.Devices[name(d.sum)]
	if x == nil {
		x = &runsNow{}
	}
	return update.Device{Name: d.Name, Test: c.updateGroup(d.entry.Group).Test, Version: orNone(x.Version), Lowest: orNone(x.Lowest), Since: time.Unix(x.Since, 0),
		Connected: d.events != nil, Offered: x.Offered != "" && x.Offered == c.agents.Rollout.Version, Back: x.Back}
}

func orNone(version string) string {
	if version == "" {
		return "0.0.0"
	}
	return version
}

func (c *Control) updateGroup(id text.ID) papers.UpdateGroup {
	if i := slices.IndexFunc(c.agents.Groups, func(g papers.UpdateGroup) bool { return g.Group == id }); i >= 0 {
		return c.agents.Groups[i]
	}
	return papers.UpdateGroup{Group: id}
}

// deviceGone is the last word of an agent that somebody takes away at the computer. People still have to take the device out of the
// list: nobody else can.
func (c *Control) deviceGone(k *keys, q text.QuestionGone) (text.Labeled, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == q.Keys })
	if d == nil {
		return nil, papers.ErrUnknownKeys
	}
	switch d.State {
	case waiting:
		c.setup.Agents = slices.DeleteFunc(slices.Clone(c.setup.Agents), func(o *device) bool { return o == d })
		if err := errors.Join(c.save(), c.left(d.sum)); err != nil {
			return nil, err
		}
	case accepted:
		if x, _ := c.runs(d, ""); x.Gone == 0 {
			x.Gone = time.Now().Unix()
			c.saveUpdates()
			c.note(store.Event{Kind: deviceGone, Agent: d.ID.String(), Device: d.Name, Detail: "somebody has taken the agent away at the computer. Remove it in the Access app, too"})
		}
	}
	return text.AnswerGone{AnswerHead: k.answer(q.QuestionHead, "ok")}, nil
}

// steps are who may do what, for a device that somebody has let in and that isn't connected. One that was taken out since reads here the
// signed step that says so, and nothing that came after it. Whoever only waits gets nothing: names of people and devices stand in it.
func (c *Control) steps(w http.ResponseWriter, r *http.Request) {
	k, s, done := c.question(w, r)
	if k == nil {
		return
	}
	defer done()
	q, err := papers.OpenQuestion[text.QuestionStatus](k.MainKey, s, c.publicKeyOf)
	known := err == nil
	if known && !c.limits.ok("steps "+name(q.Keys), 10, time.Hour) || !known && !c.limits.stranger("steps", requestip.ClientIP(r), 20, time.Minute) {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many questions"))
		return
	}
	c.mu.Lock()
	d, all := c.device(func(d *device) bool { return d.sum == q.Keys }), c.access
	in, out := d != nil && d.State == accepted, d != nil && d.State == removed
	c.mu.Unlock()
	switch {
	case known && in:
		reply(w, papers.Proof{Steps: all.after(0)})
	case known && out:
		steps, err := all.until(k.server.MainKey, q.Keys)
		if err != nil {
			refuseWith(w, err)
			return
		}
		reply(w, papers.Proof{Steps: steps})
	default:
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("nobody has let this device in"))
	}
}

// until are the steps to the one that has taken this device out the last time, from the newest whole list before it on.
func (r rights) until(mainKey text.Pair, keys text.Hash) (steps []papers.Step, err error) {
	var l *access.List
	whole, was := 0, false
	for i, s := range r.Steps {
		next, _, err := access.Next(mainKey, l, s)
		if err != nil {
			return nil, err
		}
		l = &next
		if s.Whole != nil {
			whole = i
		}
		is := slices.ContainsFunc(l.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == keys })
		if was && !is {
			steps = r.Steps[whole : i+1]
		}
		was = is
	}
	if steps == nil {
		return nil, errors.New("no step has taken this device out")
	}
	return steps, nil
}

// works says whether a device that gets here could also be connected. If it isn't, then the network is the reason, or its new version.
func (c *Control) works() bool {
	p := &c.relay
	return c.on() && p.conn != nil && time.Since(p.heard) < 30*time.Second &&
		!slices.ContainsFunc(c.wanted(p), func(s local.Socket) bool { return !slices.Contains(p.has, s) })
}

// --- the page ------------------------------------------------------------------------------------

func (c *Control) allUpdates() papers.Updates {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := papers.Updates{Groups: []papers.UpdateGroup{}, Devices: []papers.UpdateLine{}, Trouble: c.agents.trouble}
	if !c.on() {
		return out
	}
	if p := c.agents.pack; p != nil {
		out.Release, out.Signatures, out.Version, out.State, out.Stopped = p.Text, papers.Bytes(p.Signatures), p.Version, c.agents.Rollout.State, c.agents.Rollout.Why
	}
	for _, g := range c.list.MachineGroups() {
		x := c.updateGroup(g.ID)
		x.Name = g.Name
		out.Groups = append(out.Groups, x)
	}
	for _, d := range c.setup.Agents {
		if d.State == accepted {
			x := papers.UpdateLine{Device: d.ID, Name: d.Name}
			if r := c.agents.Devices[name(d.sum)]; r != nil {
				x.Version, x.Trying, x.Since, x.Back = r.Version, r.Trying, r.Since, r.Back
			}
			out.Devices = append(out.Devices, x)
		}
	}
	slices.SortFunc(out.Devices, func(a, b papers.UpdateLine) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func (c *Control) setUpdates(s papers.SetUpdates, by store.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	groups := slices.Clone(c.agents.Groups)
	groups = slices.DeleteFunc(groups, func(g papers.UpdateGroup) bool { return c.groupName(g.Group) == "" })
	for _, g := range s.Groups {
		if c.groupName(g.Group) == "" || min(g.From, g.To) < 0 || max(g.From, g.To) > 23 {
			return invalid("there is no such group, or no such hour")
		}
		g.Name = ""
		groups = append(slices.DeleteFunc(groups, func(o papers.UpdateGroup) bool { return o.Group == g.Group }), g)
	}
	c.agents.Groups = groups
	if s.Now || s.GoOn {
		if c.agents.pack == nil {
			return errNoAgents
		}
		c.agents.Rollout.GoOn(s.Now)
		by.Kind, by.Detail = updatesNow, "version "+c.agents.Rollout.Version+" of the agent goes to all computers"
		if s.Now {
			by.Detail += ", at once"
		}
		c.note(by)
		for _, d := range c.setup.Agents {
			if d.events != nil {
				d.events.send(papers.Event{Do: papers.DoUpdate})
			}
		}
	}
	return c.store(fileUpdates, c.agents.updates)
}

func (c *Control) appUpdates(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	reply(w, c.allUpdates())
}

func (c *Control) appSetUpdates(w http.ResponseWriter, r *http.Request, a app, p person) {
	c.postUpdates(w, r, store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer})
}

func (c *Control) panelUpdates(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) {
	x := c.allUpdates()
	x.Release, x.Signatures = nil, nil // only an app can check them
	reply(w, x)
}

func (c *Control) panelSetUpdates(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	c.postUpdates(w, r, store.Event{Person: who.Person, Username: who.Username})
}

func (c *Control) postUpdates(w http.ResponseWriter, r *http.Request, by store.Event) {
	var s papers.SetUpdates
	if !body(w, r, &s) {
		return
	}
	if err := c.setUpdates(s, by); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
