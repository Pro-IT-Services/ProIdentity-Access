//go:build linux

package remote

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Who may do what stands in steps that people have signed (package access). This server keeps
// them, passes them on and refuses everybody else, but it can make none: devices and apps check
// each step themselves. Everything lies in one file in the state folder, not in the database.

// rights is that file.
type rights struct {
	Steps      []papers.Step              `json:"steps"`
	Entries    map[string]papers.Bytes    `json:"entries"`    // text.AccessDevice or text.AccessTarget, by keys hash
	Found      map[string]text.Signed     `json:"found"`      // text.AccessFound, for some of the targets
	Locked     map[string][]papers.Locked `json:"locked"`     // by user ID: each person's own key, for each security key
	Recordings map[string]papers.Bytes    `json:"recordings"` // by user ID: the recordings key, locked for this person
	Waiting    []waitingKey               `json:"waiting"`    // security keys that nobody has confirmed yet
	Phones     []papers.WaitingPhone      `json:"phones"`     // the same for phones, one for each person
	Invited    map[string]int64           `json:"invited"`    // by user ID: until then the person may register a key
	Joins      []join                     `json:"joins"`
	// Beside is what lies beside the changes that wait to be confirmed, by their number. Nobody gets anything
	// of it before the change counts, but those who may confirm see which devices are in it.
	Beside map[uint64]papers.NewStep `json:"beside,omitempty"`
	// Older are the recordings keys before the present one, and Recovery is the present one for the recovery file.
	Older    []olderKey            `json:"older,omitempty"`
	Recovery papers.Bytes          `json:"recovery,omitempty"`
	Asks     []papers.AskedLimited `json:"asks,omitempty"` // who wants access for a limited time

	numbers  []uint64             // of the steps
	targets  []access.Target      // those among the entries
	critical map[text.Hash]uint64 // by keys hash: until when a device was critical, by all steps so far
}

// olderKey is an earlier recordings key: as it was locked for each person (by user ID) and for the recovery file until there was
// a new one, or, with Box, for one after it.
type olderKey struct {
	papers.OlderKey
	People map[string]papers.Bytes `json:"people,omitempty"`
}

// waitingKey is a security key that gives nobody anything until somebody has confirmed it.
type waitingKey struct {
	papers.WaitingKey
	Access text.AccessKey `json:"access"` // not for a computer (New)
	Locked papers.Locked  `json:"locked"`
	Which  string         `json:"which,omitempty"` // of a computer: the second factor of this person when it asked
}

func (w waitingKey) what() string {
	if w.New != nil {
		return "computer"
	}
	return "security key"
}

// codeOf is what the owner of a waiting key or computer reads out.
func (c *Control) codeOf(w waitingKey) (code string, err error) {
	if w.New != nil {
		_, code, err = access.NewComputer(c.list.Server, w.Person, w.Register, w.New, *w.Secret, w.HPKE)
	} else {
		_, code, err = access.NewKey(c.policy, c.list.Server, w.Person, w.Register, w.Object, w.HPKE)
	}
	return code, err
}

// join is a line for one device. Its code is only in the line itself.
type join struct {
	ID    text.ID    `json:"id"`
	Key   text.Hash  `json:"key"` // papers.CodeKey
	Until int64      `json:"until"`
	By    string     `json:"by"`
	Used  *text.Hash `json:"used,omitempty"` // keys hash of the device that came first with it
}

const (
	fileAccess = "access"
	waitKey    = 7 * 24 * time.Hour
	maxKeys    = 5 // of one person that wait
	maxJoins   = 50
	maxStep    = 4 << 20
	mostSteps  = 200       // of one person in an hour, and as many with the recovery file
	maxBeside  = 1 << 20   // with a change that waits: for papers.MostAtOnce devices
	maxLocked  = 8 << 10   // one key that is locked for somebody
	clocks     = time.Hour // so much the clock of whoever signs a step may differ from this server's
)

// readRights checks all steps again, from the main key on.
func readRights(folder string, k *keys) (r rights, newest *access.List, err error) {
	b, err := os.ReadFile(filepath.Join(folder, fileAccess))
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	for _, s := range r.Steps {
		if err == nil {
			var l access.List
			l, _, err = access.Next(k.server.MainKey, newest, s)
			newest = &l
			r.numbers = append(r.numbers, l.Number)
			r.critical = marked(r.critical, l)
		}
	}
	if err == nil && newest == nil {
		err = errors.New("there are none")
	}
	if err == nil {
		err = r.readTargets(*newest)
	}
	if err != nil {
		return rights{}, nil, fmt.Errorf("the list of who may do what: %w", err) // rather nothing than an older one
	}
	return r, newest, nil
}

// saveRights stores r in the place of what counts now. The caller holds c.mu.
func (c *Control) saveRights(r rights) error {
	b, err := json.Marshal(r)
	if err == nil {
		err = host.Write(filepath.Join(c.host.State, fileAccess), b, 0o600)
	}
	if err == nil {
		c.access = r
	}
	return err
}

// after are the steps behind this number, or from the newest whole list on.
func (r rights) after(number uint64) []papers.Step {
	first := len(r.Steps)
	for i, s := range slices.Backward(r.Steps) {
		if r.numbers[i] <= number {
			break
		}
		if first = i; s.Whole != nil {
			break
		}
	}
	return append([]papers.Step{}, r.Steps[first:]...)
}

func name(sum text.Hash) string { return fmt.Sprintf("%x", sum) }

// today is what the tables say now about some people, by user ID. Nil: blocked or gone.
type today map[string]*person

// now is the newest list, as far as today's tables agree: whoever isn't in a role any more has
// nothing from it. What the tables would give in addition doesn't count. others are those who may have to say yes to a connection of this person.
func (c *Control) now(id string, p person, others ...today) access.List {
	l, all := *c.list, today{id: &p}
	for _, t := range others {
		for o, p := range t {
			if o != id {
				all[o] = p
			}
		}
	}
	l.Roles = slices.Clone(l.Roles)
	for i, r := range l.Roles {
		l.Roles[i].People = slices.DeleteFunc(slices.Clone(r.People), func(o string) bool {
			p, known := all[o]
			return known && (p == nil || !slices.Contains(p.Roles, r.ID))
		})
	}
	l.People = slices.DeleteFunc(slices.Clone(l.People), func(p text.AccessPerson) bool { o, known := all[p.ID]; return known && o == nil })
	return l
}

// lookUp asks today's tables for these people. The caller doesn't hold c.mu.
func (c *Control) lookUp(ids []string) (today, error) {
	t := today{}
	for _, id := range ids {
		p, err := c.people.account(id)
		if errors.Is(err, errNotAllowed) {
			t[id] = nil
		} else if err != nil {
			return nil, err
		} else {
			t[id] = &p
		}
	}
	return t, nil
}

// place is a device as the signed list sees it, or t, which d only reaches.
func place(d *device, t *access.Target) access.Place {
	if t != nil {
		return t.Place()
	}
	return access.Place{Keys: d.sum, Group: d.entry.Group}
}

// can says whether somebody may do this on a device now, for good or for a limited time. The caller holds c.mu.
func (c *Control) can(id string, p person, d *device, t *access.Target, kind string) bool {
	_, ok := c.now(id, p).MayOn(id, place(d, t), kind)
	return d.State == accepted && ok
}

// standing is what somebody may do beside opening devices.
type standing struct {
	use        bool // the page in the app
	manages    bool // may confirm steps
	admin      bool // a full admin of the VPN server. In remote management this opens nothing
	watch      bool // on some devices
	recordings bool
}

func (c *Control) standing(id string, p person) (s standing) {
	me, listed := c.list.Person(id)
	l := c.now(id, p)
	s = standing{admin: p.Admin, manages: confirms(l, id), recordings: me.Recordings}
	s.use = p.Admin || time.Now().Unix() < c.access.Invited[id] || listed && uses(l, me)
	s.watch = l.Somewhere(id, text.SessionWatch)
	return s
}

// uses says whether somebody in this list has anything to do with remote management: a right, a yes that he may give for others, or a key that he still has to register. The page,
// its button and the port in the VPN (throughVPN) are only for them.
func uses(l access.List, me text.AccessPerson) bool {
	return !registered(l, me) || me.Manages || me.Recordings || l.Anywhere(me.ID) || l.Agrees(me.ID)
}

// registered says whether somebody has a security key, a computer or a phone that counts.
func registered(l access.List, me text.AccessPerson) bool {
	return len(me.Keys)+len(me.Computers) > 0 || l.Settings.Phones && len(me.Phones) > 0
}

// confirms says whether somebody may confirm changes by this list, and has something to do it with.
func confirms(l access.List, id string) bool {
	me, _ := l.Person(id)
	return me.Manages && registered(l, me)
}

// sees is the one rule for which devices somebody hears of, by this list: his own, or all for whoever may confirm changes.
func sees(l access.List, id string, at access.Place, system string, t *access.Target) bool {
	return confirms(l, id) || l.Sees(id, at, system, t)
}

// shows gives which devices the app of somebody hears of: those on which he has a right that counts now. Whoever may confirm changes needs
// all of them for that. For everybody else each call answers as if the device didn't exist. The caller holds c.mu.
func (c *Control) shows(id string, p person) func(*device, *access.Target) bool {
	l := c.now(id, p)
	return func(d *device, t *access.Target) bool {
		return d != nil && d.State == accepted && sees(l, id, place(d, t), d.System, t)
	}
}

// older says that a device has proven a newer list than this server's (takeProof): it was put back
// to an older state, or somebody hides steps from it. Then nobody sees anything until the newer ones
// are back. Otherwise whoever was taken out since would see it again. which: the log and root read the name of the device, too.
func (c *Control) older(which bool) error {
	if d := c.device(func(d *device) bool { return d.State == accepted && d.Proven > c.list.Number }); d != nil {
		name := "a device"
		if which {
			name = fmt.Sprintf("%q", d.Name)
		}
		return &refusal{http.StatusConflict, papers.CodeOldList, fmt.Sprintf("%s knows a newer list of who may do what (%d, signed by %s) than this server (%d), so the server was put back to an older state. Open Remote management with the recovery file", name, d.Proven, d.provenBy(), c.list.Number)}
	}
	return nil
}

// takeStep takes the next step, if somebody who may has signed it, and if its new keys and devices
// are those that wait here. A change that needs a second person waits in the list with what lies beside it. The step
// with that person's yes brings nothing of its own. code is the last check for whoever has signed it on a computer, nil if it needs none.
func (c *Control) takeStep(n papers.NewStep, by string, line store.Event, code func() error) error {
	c.changing.Lock()
	defer c.changing.Unlock()
	c.mu.Lock()
	k, old, r, on := c.keys, c.list, c.access, c.on()
	c.mu.Unlock()
	if !on {
		return &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	l, signer, err := access.Next(k.server.MainKey, old, n.Step)
	switch {
	case errors.Is(err, access.ErrNotNext):
		return &refusal{http.StatusConflict, papers.CodeOldList, "somebody else has changed this meanwhile. Look at it again"}
	case errors.Is(err, access.ErrGone):
		return errGone
	case errors.Is(err, access.ErrOnlyKey):
		return errOnlyKey
	case errors.Is(err, access.ErrTooFew):
		return &refusal{http.StatusConflict, papers.CodeTooFew, "too few people may confirm this. The recovery file does it"}
	case errors.Is(err, access.ErrNotAllowed) || err == nil && signer != "" && signer != by:
		return &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this person may not confirm this"}
	case err != nil:
		return invalid("%v", err)
	case time.Since(time.Unix(int64(l.Made), 0)).Abs() > clocks: // an access for a limited time hangs on it
		return &refusal{http.StatusConflict, papers.CodeClock, "the clocks of this computer and of the server differ by more than an hour. Put the wrong one right"}
	}
	next := rights{Steps: append(slices.Clip(r.Steps), n.Step), numbers: append(slices.Clip(r.numbers), l.Number), Entries: maps.Clone(r.Entries), Found: maps.Clone(r.Found), critical: marked(r.critical, l),
		Locked: maps.Clone(r.Locked), Recordings: maps.Clone(r.Recordings), Beside: maps.Clone(r.Beside), Older: slices.Clip(r.Older), Recovery: r.Recovery}
	lines, used, err := c.weigh(*old, l, r, n, &next, signer)
	if err != nil {
		return err
	}
	if n.By != nil && n.By.Computer != nil && !c.withoutCode(*old, n, line) {
		if err := code(); err != nil {
			return err
		}
	}
	// Each one is an alert, and nobody shall drown one in others. Only what counts is counted, or a stolen computer could use it up for its owner.
	if !c.limits.ok("step "+signer, mostSteps, time.Hour) {
		return &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many changes in one hour"}
	}
	if warn := onlyByCodes(*old, l, n); warn != "" {
		lines[len(lines)-1].Detail += warn
	}
	for i := range lines {
		lines[i].Person, lines[i].Username, lines[i].Computer = line.Person, line.Username, line.Computer
		if err := c.record(lines[i]); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	// What waits may have grown meanwhile.
	next.Invited = maps.Clone(c.access.Invited)
	maps.DeleteFunc(next.Invited, func(id string, _ int64) bool { // it was for this key or phone, and shows nobody the page any longer
		p, _ := l.Person(id)
		before, _ := old.Person(id)
		return !reflect.DeepEqual(p.Keys, before.Keys) || !reflect.DeepEqual(p.Computers, before.Computers) || !reflect.DeepEqual(p.Phones, before.Phones)
	})
	for _, p := range old.People { // whoever is taken out isn't invited any more either
		if _, stays := l.Person(p.ID); !stays {
			delete(next.Invited, p.ID)
		}
	}
	next.Joins = slices.DeleteFunc(slices.Clone(c.access.Joins), func(j join) bool { // a line is for one device
		return j.Used != nil && slices.ContainsFunc(l.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == *j.Used })
	})
	next.Waiting = slices.DeleteFunc(slices.Clone(c.access.Waiting), func(w waitingKey) bool {
		id, err := w.idOf()
		return err == nil && slices.Contains(used, id)
	})
	for _, p := range l.People { // whoever has none yet, or opens with the recovery file: the codes of today's phone count
		which, now := c.codes[p.ID].Which, ""
		before, _ := old.Person(p.ID)
		if i := slices.IndexFunc(c.access.Waiting, func(w waitingKey) bool {
			id, err := w.idOf()
			return err == nil && w.New != nil && w.Person == p.ID && slices.Contains(used, id)
		}); i >= 0 && len(before.Computers) == 0 {
			now = c.access.Waiting[i].Which
		}
		if signer == "" && p.ID == line.Person { // the computers from before are out, and so are the wrong codes that were typed there
			if len(p.Computers) > 0 {
				if now, err = c.second.Which(p.ID); err != nil {
					return errCantSay(err)
				}
			}
			if err := c.setCodes(p.ID, codesOf{Which: which}); err != nil {
				return err
			}
		}
		if now != "" && now != which {
			if err := c.remember(p.ID, now); err != nil {
				return err
			}
		}
	}
	next.Phones = slices.DeleteFunc(slices.Clone(c.access.Phones), func(w papers.WaitingPhone) bool {
		p, _ := l.Person(w.Person)
		return slices.ContainsFunc(p.Phones, func(k text.AccessPhone) bool { return bytes.Equal(k.Key[:], w.Key) })
	})
	next.Asks = slices.DeleteFunc(slices.Clone(c.access.Asks), func(q papers.AskedLimited) bool {
		return c.given(l, q) || c.couldSee(*old, c.access, q) && !c.couldSee(l, next, q) // this step has taken the device away from him
	})
	if err := c.saveRights(next); err != nil {
		return err
	}
	c.list = &l
	log.Printf("remote management: who may do what, step %d: %s: %s", l.Number, lines[len(lines)-1].Kind, lines[len(lines)-1].Detail)
	return c.apply()
}

var errGone = &refusal{http.StatusConflict, papers.CodeGone, "this doesn't wait any more"}

// weigh checks what lies beside a step, and brings next to it. The lines say what the step does, and used are the
// security keys that count from now on.
func (c *Control) weigh(old, l access.List, r rights, n papers.NewStep, next *rights, signer string) (lines []store.Event, used []text.Hash, err error) {
	var step text.ApprovalAccess // empty for the main key's
	if n.Whole == nil {
		if step, err = text.Read[text.ApprovalAccess](n.Text); err != nil {
			return nil, nil, err
		}
	}
	stays := func(number uint64) bool {
		return slices.ContainsFunc(l.Waiting, func(w access.Waiting) bool { return w.Change.Number == number })
	}
	words := func(change text.ApprovalAccess) (string, error) { // of one that waits
		w, err := between(old, old.With(change), r.Entries, entriesOf(next.Beside[change.Number]))
		return shown(w, signer, err)
	}
	add := func(kind, detail string) { lines = append(lines, store.Event{Kind: kind, Detail: detail}) }
	for _, w := range old.Waiting { // it isn't any more what people have seen
		if number := w.Change.Number; !stays(number) && (step.Answer == nil || step.Answer.Number != number) {
			first, _ := old.Person(w.By[0])
			said, _ := words(w.Change)
			add(papers.AlertRefused, fmt.Sprintf("the change of %q doesn't wait any more, because something in it is different now: %s", first.Username, said))
		}
	}
	counts, both := true, "" // who has proposed what counts now, and who has confirmed it
	switch a := step.Answer; {
	case step.Waits:
		// Whatever would be refused at the end is refused now, before anybody else has to look at it.
		would, scratch := old.With(step), *next
		scratch.Entries, scratch.Found, scratch.Locked, scratch.Recordings = maps.Clone(next.Entries), maps.Clone(next.Found), maps.Clone(next.Locked), maps.Clone(next.Recordings)
		if _, err := c.checkPeople(old, would, r, n, &scratch, signer); err != nil {
			return nil, nil, err
		}
		if err := c.checkDevices(old, would, n, &scratch); err != nil {
			return nil, nil, err
		}
		n.Step = papers.Step{}
		if b, err := json.Marshal(n); err != nil || len(b) > maxBeside {
			return nil, nil, invalid("too much at once: %v", err)
		}
		if next.Beside == nil {
			next.Beside = map[uint64]papers.NewStep{}
		}
		next.Beside[step.Number] = n
		w, err := words(step)
		if err != nil {
			return nil, nil, err
		}
		add(papers.AlertWaits, w)
		counts = false
	case a != nil:
		if n.Step = (papers.Step{}); !reflect.DeepEqual(n, papers.NewStep{}) {
			return nil, nil, invalid("an answer brings nothing of its own")
		}
		was := old.Waiting[slices.IndexFunc(old.Waiting, func(w access.Waiting) bool { return w.Change.Number == a.Number })]
		first, _ := old.Person(was.By[0])
		w, err := words(was.Change)
		if err != nil && a.Yes {
			return nil, nil, err
		}
		if n = next.Beside[a.Number]; !a.Yes {
			add(papers.AlertRefused, fmt.Sprintf("the change of %q: %s", first.Username, w))
			counts = false
		} else if stays(a.Number) {
			add(papers.AlertWaits, fmt.Sprintf("the change of %q has one yes more, needed %d, so far %d: %s", first.Username, old.Needs(was.Change), len(was.By)+1, w))
			counts = false
		} else {
			var yes []string
			for _, id := range append(slices.Clone(was.By[1:]), signer) {
				p, _ := old.Person(id)
				yes = append(yes, fmt.Sprintf("%q", p.Username))
			}
			both = fmt.Sprintf("proposed by %q, confirmed by %s: ", first.Username, strings.Join(yes, ", "))
			signer = was.By[0] // what lies beside it is of the one who has proposed it
		}
	}
	maps.DeleteFunc(next.Beside, func(number uint64, _ papers.NewStep) bool { return !stays(number) })
	if !counts {
		return lines, nil, next.readTargets(l)
	}
	if used, err = c.checkPeople(old, l, r, n, next, signer); err != nil {
		return nil, nil, err
	}
	if err := c.checkDevices(old, l, n, next); err != nil {
		return nil, nil, err
	}
	w, err := between(old, l, r.Entries, next.Entries)
	if w, err = shown(w, signer, err); err != nil {
		return nil, nil, err
	}
	if signer == "" {
		w = "with the recovery file: " + w
	}
	add(papers.AlertChanged, both+w)
	return lines, used, nil
}

// entriesOf are the devices beside a change, by their keys. Whoever uses one checks it (access.EntryOf).
func entriesOf(n papers.NewStep) map[string]papers.Bytes {
	m := map[string]papers.Bytes{}
	for _, b := range n.Devices {
		if d, err := text.Read[text.AccessDevice](b); err == nil {
			if h, err := access.HashOf(d); err == nil {
				m[name(h.Keys)] = b
			}
		}
	}
	for _, b := range n.Targets {
		if t, err := text.Read[text.AccessTarget](b); err == nil {
			if h, err := access.TargetHash(t); err == nil {
				m[name(h.Keys)] = b
			}
		}
	}
	return m
}

// inWaiting says whether a change that waits is about something that this finds: a key, phone or device that has asked
// here. It isn't forgotten before somebody has said yes or no.
func inWaiting(l *access.List, about func(text.ApprovalAccess) bool) bool {
	return l != nil && slices.ContainsFunc(l.Waiting, func(w access.Waiting) bool { return about(w.Change) })
}

func hasPhone(key []byte) func(text.ApprovalAccess) bool {
	return func(c text.ApprovalAccess) bool {
		return slices.ContainsFunc(c.People, func(p text.AccessPerson) bool {
			return slices.ContainsFunc(p.Phones, func(k text.AccessPhone) bool { return bytes.Equal(k.Key[:], key) })
		})
	}
}

func hasDevice(keys text.Hash) func(text.ApprovalAccess) bool {
	return func(c text.ApprovalAccess) bool {
		return slices.ContainsFunc(c.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == keys })
	}
}

// checkPeople: a person's names are those of today's tables, a new security key is one that has
// waited here, and what is locked for a person comes with it. used are the new keys.
func (c *Control) checkPeople(old, l access.List, r rights, n papers.NewStep, next *rights, signer string) (used []text.Hash, err error) {
	// The second person who may confirm changes, whom the first one adds alone. With one admin it is one like all others.
	second := signer != "" && !old.Two && l.Two && !old.Settings.OneAdmin
	newKey := old.Settings.Recordings != l.Settings.Recordings
	if newKey {
		// Nobody can see here what is really locked beside a new key. So the one before stays as it was locked until now, or
		// one person could close everything recorded so far.
		next.Older = append(next.Older, olderKey{papers.OlderKey{Key: old.Settings.Recordings[:], Recovery: r.Recovery}, r.Recordings})
		next.Recordings = map[string]papers.Bytes{}
	}
	for _, o := range n.Older {
		known := slices.ContainsFunc(next.Older, func(k olderKey) bool { return bytes.Equal(k.Key, o.Key) })
		if !known || !newKey && signer != "" || len(n.Older) > len(r.Older)+1 || len(o.Box) == 0 || len(o.Box) > maxLocked {
			return nil, invalid("an earlier recordings key that doesn't belong here")
		}
		next.Older = append(next.Older, olderKey{OlderKey: papers.OlderKey{Key: o.Key, Box: o.Box}})
	}
	if newKey || old.Settings.Recovery != l.Settings.Recovery {
		if len(n.Recovery) == 0 || len(n.Recovery) > maxLocked {
			return nil, invalid("the recordings key isn't locked for the recovery file")
		}
		next.Recovery = n.Recovery
	}
	for _, p := range l.People {
		before, _ := old.Person(p.ID)
		if b := n.Recordings[p.ID]; p.Recordings && (newKey || !before.Recordings || !reflect.DeepEqual(p.HPKE, before.HPKE)) {
			if len(b) == 0 || len(b) > maxLocked {
				return nil, invalid("the recordings key isn't locked for %q", p.Username)
			}
			next.Recordings[p.ID] = b
		} else if !p.Recordings {
			delete(next.Recordings, p.ID)
		}
		if reflect.DeepEqual(p, before) {
			continue
		}
		if who, err := c.people.account(p.ID); err != nil && !errors.Is(err, errNotAllowed) {
			return nil, err
		} else if p.Username != before.Username && (err != nil || p.Username != who.Username) || !reflect.DeepEqual(p.Name, before.Name) && p.Name != nil && (err != nil || *p.Name != who.Name) {
			return nil, invalid("this server knows no such person: %q", p.Username)
		}
		if err := r.checkPhones(old, p, before); err != nil {
			return nil, err
		}
		if len(p.Keys)+len(p.Computers) > 0 && p.HPKE == nil {
			return nil, invalid("the own key of %q is missing", p.Username)
		}
		// Each security key opens the person's own key. That one stays, or comes with a new one.
		same := before.HPKE != nil && p.HPKE != nil && *before.HPKE == *p.HPKE
		// Whoever gives up a computer makes a new one, which every remaining key opens.
		known := same || p.HPKE == nil || signer == p.ID && len(p.Computers) < len(before.Computers)
		var locked []papers.Locked
		opens := func(id text.Hash, there bool, waits func(waitingKey) bool) error {
			boxes := lockedFor(id, n.Locked)
			if there {
				if same {
					boxes = append(boxes, lockedFor(id, r.Locked[p.ID])...)
				}
			} else {
				i := slices.IndexFunc(r.Waiting, func(w waitingKey) bool { return w.Person == p.ID && waits(w) })
				if i < 0 {
					return invalid("a security key or computer for %q that hasn't asked here", p.Username)
				}
				if second && !r.Waiting[i].Root {
					return errNotTyped
				}
				if w := r.Waiting[i]; bytes.Equal(w.HPKE, p.HPKE[:]) {
					if known = true; len(w.Locked.Box) > 0 {
						boxes = append(boxes, w.Locked)
					}
				}
				used = append(used, id)
			}
			if len(boxes) == 0 {
				return invalid("a security key or computer of %q opens nothing", p.Username)
			}
			locked = append(locked, boxes[0])
			return nil
		}
		for i, k := range access.Keys(p) {
			id, err := k.ID()
			if err == nil {
				err = opens(id, slices.ContainsFunc(before.Keys, func(o text.AccessKey) bool { return reflect.DeepEqual(o, p.Keys[i]) }), func(w waitingKey) bool { return w.New == nil && reflect.DeepEqual(w.Access, p.Keys[i]) })
			}
			if err != nil {
				return nil, err
			}
		}
		for i, k := range access.Computers(p) {
			id, err := k.ID()
			if err == nil {
				err = opens(id, slices.Contains(before.Computers, p.Computers[i]), func(w waitingKey) bool {
					own, err := w.idOf()
					return err == nil && w.New != nil && own == id && w.New.Name == k.Name
				})
			}
			if err != nil {
				return nil, err
			}
		}
		if !known {
			return nil, invalid("%q has an own key that nobody has registered", p.Username)
		}
		next.Locked[p.ID] = locked
	}
	if second && len(used) == 0 { // a key that is in the list already was never typed there for this
		return nil, errNotTyped
	}
	for id := range next.Locked {
		if _, ok := l.Person(id); !ok {
			delete(next.Locked, id)
			delete(next.Recordings, id)
		}
	}
	return used, nil
}

var errOnlyKey = &refusal{http.StatusForbidden, papers.CodeOnlyKey, "this is about a critical device, and there only security keys count"}

// withoutCode: a computer that came with an installer of this very person needs no code to be let in. Nobody gets access to anything by it, and
// the first connection asks for one. From outside the network an installer proves nothing, so there it needs one.
func (c *Control) withoutCode(old access.List, n papers.NewStep, by store.Event) bool {
	step, err := text.Read[text.ApprovalAccess](n.Text)
	if err != nil || !old.WithoutCode(step, n) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	return !slices.ContainsFunc(n.Devices, func(b papers.Bytes) bool {
		d, err := text.Read[text.AccessDevice](b)
		h, e := access.HashOf(d)
		return errors.Join(err, e) != nil || !slices.ContainsFunc(c.installers.List, func(i groupInstaller) bool {
			return i.ID == *d.Installer && i.By == by.Username && !i.Outside && i.runs(now) && slices.Contains(i.Seen, h.Keys)
		})
	})
}

// onlyByCodes is what everybody has to know at once: something new counts now that could open computers, and nobody has touched a security key for it.
func onlyByCodes(old, l access.List, n papers.NewStep) string {
	if n.By == nil || n.By.Computer == nil {
		return ""
	}
	if step, err := text.Read[text.ApprovalAccess](n.Text); err != nil || step.Waits {
		return ""
	} else if a := step.Answer; a != nil {
		i := slices.IndexFunc(old.Waiting, func(w access.Waiting) bool { return w.Change.Number == a.Number })
		if !a.Yes || i < 0 || slices.Contains(old.Waiting[i].Code, false) || slices.ContainsFunc(l.Waiting, func(w access.Waiting) bool { return w.Change.Number == a.Number }) {
			return ""
		}
	}
	if !slices.ContainsFunc(l.People, func(p text.AccessPerson) bool {
		b, known := old.Person(p.ID)
		return !known || p.Manages && !b.Manages || !allOf(p.Computers, b.Computers) || !allOf(uncompared(p.Phones), uncompared(b.Phones)) || !allOf(p.Keys, b.Keys)
	}) {
		return ""
	}
	return ". Confirmed with the code from the phone only. If nobody of you has done that, switch remote management off at once: in the panel, or as root with: proidentity remote off"
}

// uncompared are phones without the mark whether somebody has compared their code: with it no new one comes.
func uncompared(list []text.AccessPhone) (out []text.AccessPhone) {
	for _, p := range list {
		p.Compared = false
		out = append(out, p)
	}
	return out
}

// allOf says whether each one in list was there before.
func allOf[T any](list, before []T) bool {
	return !slices.ContainsFunc(list, func(a T) bool { return !slices.ContainsFunc(before, func(b T) bool { return reflect.DeepEqual(a, b) }) })
}

var errNotTyped = &refusal{http.StatusForbidden, papers.CodeNotAllowed, "nobody has typed the code of this security key on the server yet"}

func lockedFor(id text.Hash, list []papers.Locked) []papers.Locked {
	return slices.DeleteFunc(slices.Clone(list), func(l papers.Locked) bool { return !bytes.Equal(l.Key, id[:]) })
}

// checkDevices: a new device is one that waits here, or one that such a device reaches. Each has a name
// of its own, and its group exists. One that lacks the mark of a critical one is refused, but not if it was so before: somebody
// may have found only later that both are the same, and that holds up nothing else, such as taking somebody out.
func (c *Control) checkDevices(old, l access.List, n papers.NewStep, next *rights) error {
	for _, b := range n.Devices {
		d, err := l.Device(b)
		if err != nil {
			return invalid("%v", err)
		}
		h, err := access.HashOf(d)
		if err != nil {
			return invalid("%v", err)
		}
		next.Entries[name(h.Keys)] = b
	}
	for _, b := range n.Targets {
		t, err := l.Target(b, nil)
		if err != nil {
			return invalid("%v", err)
		}
		if at := name(t.Stands.Keys); !bytes.Equal(next.Entries[at], b) {
			next.Entries[at] = b
			delete(next.Found, at) // that was for the entry before
		}
	}
	if err := next.readTargets(l); err != nil {
		return invalid("%v", err)
	}
	names := map[string]bool{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range l.Devices {
		d, err := l.Device(next.Entries[name(h.Keys)])
		t := next.target(func(t access.Target) bool { return t.Stands == h })
		if t != nil {
			d.Name, d.Group, err = t.Name, t.Group, c.checkTarget(l, t)
			if before := slices.Contains(old.Devices, h) && old.Unmarked(*t, c.access.targets) != nil; err == nil && !before {
				err = checkMark(l, t, next.targets)
			}
		} else if err != nil {
			err = invalid("the entry of a device is missing")
		}
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(l.MachineGroups(), func(g text.AccessGroup) bool { return g.ID == d.Group }) {
			return invalid("%q is in a group that isn't there any more. Move it first", d.Name)
		}
		if low := strings.ToLower(d.Name); names[low] {
			return invalid("there is a device %q already", d.Name)
		} else {
			names[low] = true
		}
		if t != nil || slices.Contains(old.Devices, h) {
			continue
		}
		if o := c.device(func(o *device) bool { return o.sum == h.Keys }); o == nil || o.State == removed {
			return invalid("no device with the keys of %q has asked here", d.Name)
		}
	}
	return nil
}

// apply brings everything that runs in line with the newest list. The caller holds c.mu.
func (c *Control) apply() error {
	for _, d := range c.setup.Agents {
		entry, err := c.list.Device(c.access.Entries[name(d.sum)])
		switch {
		case err == nil:
			if d.State == waiting {
				log.Printf("remote management: the device %q was added", entry.Name)
			}
			d.State, d.Name, d.entry, d.Question = accepted, entry.Name, entry, nil
		case d.State == accepted:
			c.remove(d)
		}
		if d.events != nil {
			d.events.send(papers.Event{Do: papers.DoAccess})
		}
	}
	for id, s := range c.sessions { // whoever may not any more is out at once. The rest at the next question
		if s.target != nil && !slices.Contains(c.list.Devices, s.target.Stands) {
			c.end(id, "this device was removed or changed")
		} else if err := s.still(c, s.person); err != nil {
			c.end(id, err.Error())
		}
	}
	c.update()
	return c.save()
}

// remove cuts off a device that somebody has taken out of the list.
func (c *Control) remove(d *device) {
	d.State = removed // from now on every call of it is refused, but the one for this very step
	for id, s := range c.sessions {
		if s.device == d {
			c.end(id, "the device was removed")
		}
	}
	c.work.Go("remove", func() {
		time.Sleep(goodbye) // it reads the step, and tells its people
		c.mu.Lock()
		defer c.mu.Unlock()
		if d.events != nil {
			d.events.stop()
		}
		c.cut(d.ID)
		d.vpn = ""
		c.update()
	})
}
