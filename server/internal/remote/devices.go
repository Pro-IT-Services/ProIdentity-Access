//go:build linux

package remote

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// device is a computer that has asked to be one. What counts are its keys: a person has
// compared them, and the signed list names them with name and group. What it says about itself
// is only shown.
type device struct {
	ID       text.ID      `json:"id"`
	State    string       `json:"state"` // the results that it hears. It follows the list (apply)
	Name     string       `json:"name,omitempty"`
	Keys     papers.Bytes `json:"keys"` // text.KeyAgent
	Computer string       `json:"computer"`
	System   string       `json:"system"`
	Version  string       `json:"version"`
	Address  string       `json:"address"`   // where it asked from
	Asked    int64        `json:"asked"`     // the first time
	LastSeen int64        `json:"last_seen"` // while it waits: when it asked last, to the hour
	// HostKeys are all that its SSH server has, as the device has proven them.
	HostKeys []papers.Bytes `json:"host_keys,omitempty"`
	Question *text.Signed   `json:"question,omitempty"` // text.QuestionJoin, while it waits
	Lost     text.ID        `json:"lost,omitzero"`      // it says that it was here before and has lost its keys: the installer that it came with
	Knows    uint64         `json:"knows,omitempty"`    // number of its newest list, as it says
	Proven   uint64         `json:"proven,omitempty"`   // the same, if it was newer than ours and signed (takeProof)
	Rules    bool           `json:"rules,omitempty"`    // its agent has said over the last link that it knows rules on one machine (papers.Can)
	// ProvenBy are the usernames of those who have signed what we don't have there. None: the main key.
	ProvenBy []string `json:"proven_by,omitempty"`

	keys   text.KeyAgent     // Keys, read
	sum    text.Hash         // its keys hash
	entry  text.AccessDevice // while it is accepted: what somebody has confirmed about it
	vpn    string            // ID of the VPN session in which it was last (isAt)
	events *stream           // while it is connected
	can    papers.Can        // the same

	scanned time.Time // when a scanner got a copy last

	// blocked is since when it reaches us on 443, but not the tunnel, and blockedAt when it has said so last. It says it again and again.
	blocked, blockedAt int64
	shutAt             time.Time // when it has said last that it doesn't reach the private port, while computers outside were switched off
}

func (d *device) isBlocked() int64 {
	if time.Since(time.Unix(d.blockedAt, 0)) > 5*time.Minute { // now it is switched off
		return 0
	}
	return d.blocked
}

func (d *device) provenBy() string {
	return cmp.Or(strings.Join(d.ProvenBy, ", "), "the recovery file")
}

const (
	waiting  = "waiting"
	accepted = "accepted"
	removed  = "removed"

	joinTime = 24 * time.Hour     // of a line for one device
	waitTime = 7 * 24 * time.Hour // since a device that waits has asked last
	mostLost = 20                 // that wait for one installer. It is only their word, and with it they get past its end and its number
)

func (d *device) identity() link.Identity { return link.Identity{Role: link.Agent, ID: d.ID} }

func (d *device) read() (err error) {
	if d.keys, err = text.Read[text.KeyAgent](d.Keys); err != nil {
		return err
	}
	d.sum, err = text.Sum(d.keys)
	return err
}

func (c *Control) device(fits func(*device) bool) *device {
	if c.setup == nil {
		return nil
	}
	if i := slices.IndexFunc(c.setup.Agents, fits); i >= 0 {
		return c.setup.Agents[i]
	}
	return nil
}

func (c *Control) deviceOf(id text.ID) *device {
	return c.device(func(d *device) bool { return d.ID == id && d.State == accepted })
}

// publicKeyOf is for questions: also somebody who waits or was removed gets an answer.
func (c *Control) publicKeyOf(sum text.Hash) (text.Pair, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.device(func(d *device) bool { return d.sum == sum }); d != nil {
		return d.keys.Keys, true
	}
	return text.Pair{}, false
}

// forget drops devices that nobody has added and that haven't asked for a week, but none that waits for a second person's yes.
func (c *Control) forget() {
	c.setup.Agents = slices.DeleteFunc(c.setup.Agents, func(d *device) bool {
		return d.State == waiting && time.Since(time.Unix(d.LastSeen, 0)) > waitTime && !inWaiting(c.list, hasDevice(d.sum))
	})
}

// asksAgain keeps a device that waits in the list. Many ask every minute, so it is stored once an hour.
func (c *Control) asksAgain(d *device) {
	if now := time.Now(); d.State == waiting && now.Sub(time.Unix(d.LastSeen, 0)) > time.Hour {
		d.LastSeen = now.Unix()
		if err := c.save(); err != nil {
			log.Printf("ERROR: remote management: %v", err)
		}
	}
}

// newJoin makes a line for one device and one day. Only its ID is stored, so nobody reads the
// code here.
func (c *Control) newJoin(by string) (papers.Join, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return papers.Join{}, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	now, r := time.Now(), c.access
	r.Joins = slices.DeleteFunc(slices.Clone(r.Joins), func(j join) bool { return now.Unix() > j.Until })
	if len(r.Joins) >= maxJoins {
		return papers.Join{}, &refusal{http.StatusTooManyRequests, papers.CodeLimit, "there are too many unused lines already. Each one ends after a day"}
	}
	j := papers.Join{Code: papers.NewJoinCode(), Until: now.Add(joinTime).Unix()}
	r.Joins = append(r.Joins, join{ID: papers.JoinID(j.Code), Key: papers.CodeKey(j.Code), Until: j.Until, By: by})
	return j, c.saveRights(r)
}

// join notes a device that asks to become one. It has nothing before somebody has compared its
// code and added it in the app.
func (c *Control) join(k *keys, s text.Signed, address string) (text.Labeled, error) {
	q, agent, err := papers.OpenJoin(k.MainKey, s)
	if err != nil {
		return nil, err
	}
	words := []string{q.Computer, q.System, q.SystemVersion} // people will read them
	if q.User != nil {
		words = append(words, *q.User)
	}
	for _, w := range words {
		if err := text.CheckName(w); err != nil {
			return nil, err
		}
	}
	now := time.Now().Unix()
	d := &device{ID: papers.NewID(), State: waiting, Computer: q.Computer, System: q.System, Version: q.SystemVersion, Address: address, Asked: now, LastSeen: now, Question: &s}
	if d.Keys, err = text.Bytes(agent); err != nil {
		return nil, err
	}
	if err := d.read(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forget()
	if c.device(func(o *device) bool { return o.sum != d.sum && o.keys.WireGuard == d.keys.WireGuard }) != nil {
		return nil, errTunnelKey
	}
	answer := text.AnswerJoin{AnswerHead: k.answer(q.QuestionHead, waiting), AskAgain: c.askAgain()}
	many := slices.IndexFunc(c.installers.List, func(i groupInstaller) bool { return i.ID == q.Installer })
	line := slices.IndexFunc(c.access.Joins, func(j join) bool {
		return j.ID == q.Installer && q.CodeProof == papers.CodeProof(j.Key, q.Keys) && q.Group == nil && now < j.Until && (j.Used == nil || *j.Used == d.sum)
	})
	said := papers.ResultUnknownCode // or used by another device
	old := c.device(func(o *device) bool { return o.sum == d.sum })
	here := old != nil && old.State == waiting
	if here {
		d.Lost = old.Lost // whatever it says later
	}
	if many >= 0 {
		if said = c.installers.List[many].takes(q, now); q.LostKeys {
			d.Lost = q.Installer
			lost := 0
			for _, o := range c.setup.Agents {
				if o.State == waiting && o.Lost == q.Installer && o.sum != d.sum {
					lost++
				}
			}
			if said == papers.ResultWaiting && lost >= mostLost && !here {
				said = papers.ResultCodeFull
			}
		}
	} else if line >= 0 {
		said = papers.ResultWaiting
	}
	switch {
	case old != nil && old.State == accepted:
		return answer, nil // it asks how it stands and hears it
	case said != papers.ResultWaiting:
		answer.Result = said
		return answer, nil
	case old != nil && old.State == waiting:
		d.ID, d.Asked = old.ID, old.Asked
		*old = *d
	case c.waits() >= papers.MostWaiting:
		answer.Result = papers.ResultCodeFull
		return answer, nil
	default: // also a removed one. It waits like any other
		c.setup.Agents = append(slices.DeleteFunc(c.setup.Agents, func(o *device) bool { return o == old }), d)
	}
	if many >= 0 {
		if !q.LostKeys { // everybody with a copy could say that, again and again. It takes no place, and mostLost is enough
			if err := c.came(many, d.sum); err != nil {
				return nil, err
			}
		}
	} else if c.access.Joins[line].Used == nil {
		r := c.access
		r.Joins = slices.Clone(r.Joins)
		r.Joins[line].Used = &d.sum
		if err := c.saveRights(r); err != nil {
			return nil, err
		}
	}
	if q.Scanner && q.Installer == c.scanners.Here.Join {
		c.scanners.Here.Keys = &d.sum
		c.saveScanners()
	}
	c.runs(d, q.AgentVersion)
	return answer, c.save()
}

func (c *Control) waits() (n int) {
	for _, d := range c.setup.Agents {
		if d.State == waiting {
			n++
		}
	}
	return n
}

// askAgain is how many seconds a waiting device lets pass. One that somebody adds just now shall come at once, but many need not.
func (c *Control) askAgain() uint64 {
	if c.waits() > 20 {
		return 60
	}
	return 10
}

func (c *Control) deviceStatus(k *keys, q text.QuestionStatus) (text.Labeled, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == q.Keys })
	if d == nil {
		return nil, papers.ErrUnknownKeys
	}
	c.asksAgain(d)
	if _, changed := c.runs(d, q.AgentVersion); changed {
		c.saveUpdates()
	}
	answer := text.AnswerStatus{AnswerHead: k.answer(q.QuestionHead, d.State), AskAgain: c.askAgain(), Works: c.works()}
	if d.State == accepted {
		answer.Acceptance = &text.Acceptance{Name: d.Name, Group: c.groupName(d.entry.Group)} // the device believes only the list
	}
	return answer, nil
}

func (c *Control) deviceCertificate(k *keys, q text.QuestionCertificate) (text.Labeled, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == q.Keys })
	if d == nil {
		return nil, papers.ErrUnknownKeys
	}
	if d.State != accepted {
		return text.AnswerCertificate{AnswerHead: k.answer(q.QuestionHead, "not-accepted")}, nil
	}
	granted, err := k.certificates(d.identity(), "", d.keys.Keys, c.relayAddresses())
	return text.AnswerCertificate{AnswerHead: k.answer(q.QuestionHead, "ok"), Granted: granted}, err
}

func (k *keys) answer(q text.QuestionHead, result string) text.AnswerHead {
	return text.AnswerHead{MainKey: k.MainKey, Keys: q.Keys, Random: q.Random, Time: uint64(time.Now().Unix()), Result: result}
}

// hostKeys takes the SSH host keys of a device. The private half of each has signed this device's
// own key, so nobody can name somebody else's.
func (c *Control) hostKeys(w http.ResponseWriter, r *http.Request, d *device) {
	var list []papers.HostKey
	k := c.working()
	if k == nil || !body(w, r, &list) {
		return
	}
	if len(list) == 0 || len(list) > 16 {
		refuseWith(w, invalid("the device names %d SSH host keys", len(list)))
		return
	}
	var keys []papers.Bytes
	for _, x := range list {
		if err := terminal.CheckHostProof(x.Proof, x.Key, k.MainKey, d.sum); err != nil {
			refuseWith(w, invalid("an SSH host key isn't proven: %v", err))
			return
		}
		keys = append(keys, x.Key)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	same := slices.EqualFunc(keys, d.HostKeys, func(a, b papers.Bytes) bool { return bytes.Equal(a, b) })
	if !same {
		d.HostKeys = keys
		if err := c.save(); err != nil {
			refuseWith(w, err)
			return
		}
	}
	if o := c.twin(d); o != nil {
		if !same {
			log.Printf("remote management: %q has the same SSH host key as %q. Both are refused", d.Name, o.Name)
			c.note(store.Event{Kind: deviceCopied, Agent: d.ID.String(), Device: d.Name, Detail: fmt.Sprintf("it has the same SSH host key as %q, so no session begins on either of them", o.Name)})
		}
		refuse(w, http.StatusConflict, papers.CodeSameHostKey, errors.New("another device has the same SSH host key, so nobody can open a terminal here. "+newHostKeys(d)))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func newHostKeys(d *device) string {
	restart := "systemctl restart ssh proidentity-agent"
	if strings.HasPrefix(d.System, "darwin-") {
		restart = "launchctl kickstart -k system/com.proitservices.proidentity.agent"
	}
	return "Make new ones: rm /etc/ssh/ssh_host_*; ssh-keygen -A; " + restart
}

// twin is another device that has one of d's SSH host keys. One of them is a copy of the other,
// and a login for one would also work on the other. Nobody here can know which one is real.
func (c *Control) twin(d *device) *device {
	return c.device(func(o *device) bool {
		return o != d && o.State == accepted && slices.ContainsFunc(o.HostKeys, func(k papers.Bytes) bool {
			return slices.ContainsFunc(d.HostKeys, func(x papers.Bytes) bool { return bytes.Equal(x, k) })
		})
	})
}

// unusable says why no terminal may be opened on a device although it is accepted. shows: of which others this person may hear.
func (c *Control) unusable(d *device, shows func(*device, *access.Target) bool) error {
	if o := c.twin(d); o != nil && !shows(o, nil) {
		return &refusal{http.StatusConflict, papers.CodeSameHostKey, "the SSH host key of this device isn't only its own, so nobody can open a terminal there. Whoever manages access sees why"}
	} else if o != nil {
		return &refusal{http.StatusConflict, papers.CodeSameHostKey, fmt.Sprintf("%q and %q have the same SSH host key, so a login for one would also work on the other, and both are refused. "+
			"If they are two machines, on the copy: %s. If it is one that was added again, remove the old entry", d.Name, o.Name, newHostKeys(d))}
	}
	if len(d.HostKeys) == 0 && strings.HasPrefix(d.System, "windows-") {
		return &refusal{http.StatusConflict, papers.CodeInvalid, "there are no terminals on Windows computers yet. Open its screen"}
	}
	if d.events != nil && len(d.HostKeys) == 0 {
		return &refusal{http.StatusConflict, papers.CodeNotConnected, "the device hasn't proven its SSH host keys: its agent is too old"}
	}
	return nil
}

func (c *Control) groupName(id text.ID) string {
	for _, g := range c.list.MachineGroups() {
		if g.ID == id {
			return g.Name
		}
	}
	return ""
}

// waitingDevices are for the app of somebody who may add them. The app reads the question itself
// and calculates the short code from it.
func (c *Control) waitingDevices(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	list, vpns, private := []papers.WaitingDevice{}, c.vpnNetworks(), c.private()
	c.mu.Lock()
	noLocal := len(vpns) == 0 && len(private) == 0 && len(c.setup.Listen) == 0
	c.forget()
	for _, d := range c.setup.Agents {
		if d.State == waiting && d.Question != nil {
			at, _ := netip.ParseAddr(d.Address)
			inVPN := slices.ContainsFunc(vpns, func(p netip.Prefix) bool { return p.Contains(at.Unmap()) })
			outside := false
			if q, err := text.Read[text.QuestionJoin](d.Question.Text); err == nil {
				outside = slices.ContainsFunc(c.installers.List, func(i groupInstaller) bool { return i.ID == q.Installer && i.Outside })
			}
			list = append(list, papers.WaitingDevice{Question: *d.Question, Address: d.Address, VPN: inVPN, NoLocal: noLocal, Outside: outside, Asked: d.Asked})
		}
	}
	c.mu.Unlock()
	slices.SortStableFunc(list, func(a, b papers.WaitingDevice) int { return cmp.Compare(a.Asked, b.Asked) })
	list = list[:min(len(list), papers.MostWaiting)]
	reply(w, list)
}

// deviceAccess are the steps that a device doesn't know, and what somebody has confirmed about it and
// about those that it reaches.
func (c *Control) deviceAccess(w http.ResponseWriter, r *http.Request, d *device) {
	after, err := strconv.ParseUint(cmp.Or(r.FormValue("after"), "0"), 10, 64)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	own, err := ownAddresses()
	if err != nil { // without them the device could forget where it may not go
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if after != d.Knows {
		if after > c.list.Number { // so far this is only its word. The alert comes with the proof
			log.Printf("remote management: %q says that it knows list %d, and this server has only %d", d.Name, after, c.list.Number)
		}
		d.Knows = after
		if err := c.save(); err != nil {
			log.Printf("ERROR: remote management: %v", err)
		}
	}
	var targets []papers.Target
	for _, t := range c.access.targets {
		if t.Through == d.sum {
			targets = append(targets, papers.Target{Entry: c.access.Entries[name(t.Stands.Keys)], Found: c.access.found(t.Stands.Keys)})
		}
	}
	reply(w, papers.DeviceAccess{Steps: c.access.after(after), Entry: c.access.Entries[name(d.sum)], Targets: targets, Server: own, Prove: after > c.list.Number && after != d.Proven, Permit: c.permit.Signed})
}

// ownAddresses are all that this server has now, also those in its VPNs and of further network cards.
func ownAddresses() (list []netip.Addr, err error) {
	all, err := interfaceAddresses()
	if err != nil {
		return nil, fmt.Errorf("the addresses of this server: %w", err)
	}
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			list = append(list, p.Addr()) // the devices refuse the others by themselves
		}
	}
	return list, nil
}

// interfaceAddresses is replaced in tests.
var interfaceAddresses = net.InterfaceAddrs

const maxProof = 32 << 20 // as much as a device takes from us

// takeProof is for a device that knows a newer list than this server: it shows the steps to it, from
// a whole one on. Only their signatures count. Without them its number concerns nobody but itself. Nothing of it is taken over, but
// everybody hears which device it is and who has signed: somebody who has its keys could have shown the steps only there.
func (c *Control) takeProof(w http.ResponseWriter, r *http.Request, d *device) {
	k := c.working()
	if k == nil || !c.limits.ok("proof "+d.ID.String(), 10, time.Hour) {
		refuse(w, http.StatusTooManyRequests, papers.CodeLimit, errors.New("too many tries"))
		return
	}
	var p papers.Proof
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProof)).Decode(&p); err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	type signed struct {
		number uint64
		by     string
	}
	var l *access.List
	var steps []signed
	for _, s := range p.Steps {
		next, signer, err := access.Next(k.server.MainKey, l, s)
		if err != nil {
			refuseWith(w, invalid("%v", err))
			return
		}
		if signer != "" {
			who, _ := l.Person(signer)
			steps = append(steps, signed{next.Number, who.Username})
		}
		l = &next
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l == nil || c.list == nil || l.Server != c.list.Server || l.Number <= c.list.Number {
		refuseWith(w, invalid("these steps aren't newer than the list of this server"))
		return
	}
	if d.Proven < l.Number {
		d.Proven, d.ProvenBy = l.Number, nil
		for _, s := range steps {
			if s.number > c.list.Number && !slices.Contains(d.ProvenBy, s.by) {
				d.ProvenBy = append(d.ProvenBy, s.by)
			}
		}
		log.Printf("ERROR: remote management: %v", c.older(true))
		c.note(store.Event{Kind: papers.AlertOlder, Agent: d.ID.String(), Device: d.Name, Detail: fmt.Sprintf("the device knows list %d of who may do what, and this server only %d. It was put back to an older state, or somebody hides something. The newer steps are signed by %s", l.Number, c.list.Number, d.provenBy())})
		if err := c.save(); err != nil {
			log.Printf("ERROR: remote management: %v", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
