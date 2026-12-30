package access

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"proidentity/remote/text"
)

// Fact is one thing that a change does. App, log and alerts make their words of the same facts, so whoever
// signs has seen everything that the change does: what has no fact is an error.
type Fact struct {
	What string `json:"what"`
	More bool   `json:"more"`           // somebody gets it. Otherwise it goes
	Who  string `json:"who,omitempty"`  // username. With Role the name of a role of the server
	Role bool   `json:"role,omitempty"` //
	Name string `json:"name,omitempty"` // of a device or group, or of a person in full
	Was  string `json:"was,omitempty"`  // the name before
	// Group is the name of the group in which a right counts or a device lies, WasGroup the one before.
	Group    string `json:"group,omitempty"`
	WasGroup string `json:"was_group,omitempty"`
	// Address of a device without a program of ours, what is opened there ("web 443", "terminal 22"), and the
	// name of the one that reaches it.
	Address string   `json:"address,omitempty"`
	Opens   []string `json:"opens,omitempty"`
	Through string   `json:"through,omitempty"`
	Code    string   `json:"code,omitempty"`  // of a key, phone or device, as its owner sees it
	Kinds   []string `json:"kinds,omitempty"` // of a right: only those that come or go
	Until   uint64   `json:"until,omitempty"` // of an access for a limited time
	// Others is how many have to agree to a connection with a critical device from now on, WasOthers until now.
	Others    int `json:"others,omitempty"`
	WasOthers int `json:"was_others,omitempty"`
	// NotCompared: a new device or phone whose code nobody has compared (text.AccessDevice.Compared, text.AccessPhone.Compared).
	NotCompared bool `json:"not_compared,omitempty"`
	// Proven: nobody had to, because the app of whoever proposes it has checked that it came with an installer of that app
	// (text.AccessDevice.Installer).
	Proven bool `json:"proven,omitempty"`
	// Ask: of a rule. Each connection needs the yes of one of Yes.
	Ask bool    `json:"ask,omitempty"`
	Yes []Named `json:"yes,omitempty"`
}

// Named is a person by the username, or a role of the server.
type Named struct {
	Who  string `json:"who"`
	Role bool   `json:"role,omitempty"`
}

const (
	FactPerson        = "person"         // comes into the list, or goes
	FactName          = "name"           // has another name
	FactManages       = "manages"        // may confirm changes, and agree to connections with critical devices
	FactRecordings    = "recordings"     // sees recordings
	FactAlone         = "alone"          // opens critical devices without others
	FactKey           = "key"            // a security key
	FactComputer      = "computer"       // Name: on this computer the person confirms with the code from the phone
	FactPhone         = "phone"          //
	FactRole          = "role"           // a role of the server
	FactMember        = "member"         // Who is in the role Name
	FactGroup         = "group"          //
	FactUnscanned     = "unscanned"      // files that couldn't be checked, to and from the devices of the group Name, the critical ones too
	FactScanner       = "scanner"        // More: the device Name checks files for everybody, and does nothing else
	FactChecked       = "checked"        // More: files count only once a scanner has looked at them. Otherwise nobody looks at them any more
	FactRight         = "right"          // in the group Group
	FactLimited       = "limited"        // on the device Name
	FactRule          = "rule"           // the same, for good. A rule that changes goes and comes
	FactDevice        = "device"         // comes, goes, or (with Was) has another entry
	FactCompared      = "compared"       // More: somebody has compared the code of the device Name, or of a phone of Who, since. Otherwise that doesn't count any more
	FactCritical      = "critical"       // More: it becomes one, or needs more others
	FactPhones        = "phones"         // phones count
	FactCodes         = "codes"          // people may confirm with the code from the phone
	FactOwnKey        = "own-key"        // Who gets another own key, for which recordings are locked
	FactQuiet         = "quiet"          // More: nobody is told any more that somebody watches live
	FactOneAdmin      = "one-admin"      // More: one admin is enough for every change from now on. Otherwise two people
	FactAddress       = "address"        // Name is where the devices ask from now on, Was until now. Empty: as in their installer
	FactRecordingsKey = "recordings-key" // a new one
	FactRecoveryKey   = "recovery-key"   // the same, only with the main key
)

// ErrNotShown: the change does something that this program can't put into words, or it can't prove what it is about. Then
// nobody may sign it here.
var ErrNotShown = errors.New("access: this change can't be shown completely")

// Entry is what a program knows about a device behind an AccessDeviceHash.
type Entry struct {
	Name    string
	Group   text.ID
	Address string
	Opens   []string
	Through text.Hash
	// NotCompared is only possible with a program of ours. What is found elsewhere is made fast when it is added.
	NotCompared bool
	Installer   text.ID // whose proof was enough. Zero: none
}

// EntryOf reads the text of an AccessDevice or AccessTarget, which may come from the server: it counts
// only if it is exactly the one behind h.
func EntryOf(mainKey text.Fingerprint, h text.AccessDeviceHash, entry []byte) (e Entry, err error) {
	l := List{ApprovalAccess: text.ApprovalAccess{MainKey: mainKey, Devices: []text.AccessDeviceHash{h}}}
	if text.LabelOf(entry) == text.Label(text.AccessTarget{}) {
		t, err := l.Target(entry, nil)
		e = Entry{Name: t.Name, Group: t.Group, Address: t.Address, Through: t.Through}
		for _, port := range t.Web {
			e.Opens = append(e.Opens, fmt.Sprint(text.SessionWeb, " ", port))
		}
		for _, x := range []struct {
			kind string
			port uint64
		}{{text.SessionTerminal, t.SSH}, {text.SessionDesktop, t.RDP}, {text.SessionVNC, t.VNC}} {
			if x.port != 0 {
				e.Opens = append(e.Opens, fmt.Sprint(x.kind, " ", x.port))
			}
		}
		return e, err
	}
	d, err := l.Device(entry)
	e = Entry{Name: d.Name, Group: d.Group, NotCompared: !d.Compared}
	if d.Installer != nil {
		e.Installer = *d.Installer
	}
	return e, err
}

// Facts says what a change does, before anybody signs it. entry finds the device behind a hash, false if
// it isn't known.
func (l List) Facts(c text.ApprovalAccess, entry func(text.AccessDeviceHash) (Entry, bool)) ([]Fact, error) {
	return Between(l, l.With(c), entry)
}

// Between says what is different in two lists, also after a new whole one.
func Between(old, now List, entry func(text.AccessDeviceHash) (Entry, bool)) (facts []Fact, err error) {
	f := teller{old, now, entry, nil, nil}
	f.people()
	f.groups()
	f.devices()
	f.rules()
	before, after := *old.Settings, *now.Settings
	f.flag(FactPhones, before.Phones, after.Phones, Fact{})
	f.flag(FactCodes, before.Codes, after.Codes, Fact{})
	f.flag(FactQuiet, before.Quiet, after.Quiet, Fact{})
	f.flag(FactOneAdmin, before.OneAdmin, after.OneAdmin, Fact{})
	f.flag(FactChecked, before.Checked, after.Checked, Fact{})
	if a, b := address(before), address(after); a != b {
		f.tell(Fact{What: FactAddress, More: true, Name: b, Was: a})
	}
	code := func(k text.HPKEKey) string {
		sum, err := text.Sum(text.KeyRecordings{MainKey: now.MainKey, HPKE: k})
		f.err = errors.Join(f.err, err)
		return text.ShortCode(sum)
	}
	if before.Recordings != after.Recordings {
		f.tell(Fact{What: FactRecordingsKey, More: true, Code: code(after.Recordings)})
	}
	if before.Recovery != after.Recovery {
		f.tell(Fact{What: FactRecoveryKey, More: true, Code: code(after.Recovery)})
	}
	return f.facts, f.err
}

func address(s text.AccessSettings) string {
	if s.Address == nil {
		return ""
	}
	return *s.Address
}

type teller struct {
	old, now List
	entry    func(text.AccessDeviceHash) (Entry, bool)
	facts    []Fact
	err      error
}

func (f *teller) tell(x Fact) { f.facts = append(f.facts, x) }

func (f *teller) cant(what string) {
	f.err = errors.Join(f.err, fmt.Errorf("%w: %s", ErrNotShown, what))
}

// flag tells that something is on or off now.
func (f *teller) flag(what string, before, after bool, x Fact) {
	if before != after {
		x.What, x.More = what, after
		f.tell(x)
	}
}

func (f *teller) people() {
	for _, p := range f.now.People {
		b, known := f.old.Person(p.ID)
		if known && reflect.DeepEqual(b, p) {
			continue
		}
		told := len(f.facts)
		if !known {
			f.tell(Fact{What: FactPerson, More: true, Who: p.Username, Name: fullName(p)})
		} else if b.Username != p.Username || fullName(b) != fullName(p) {
			f.tell(Fact{What: FactName, More: true, Who: p.Username, Name: fullName(p), Was: b.Username})
		}
		f.keys(p, b)
		f.flag(FactManages, b.Manages, p.Manages, Fact{Who: p.Username})
		f.flag(FactRecordings, b.Recordings, p.Recordings, Fact{Who: p.Username})
		f.flag(FactAlone, b.Alone, p.Alone, Fact{Who: p.Username})
		// The code of a new security key or computer covers the own key of the person. Another one without that would be something that nobody
		// has compared. Only whoever gives up a computer makes it anew, and that is a line of its own.
		has := func(more bool, what ...string) bool {
			return slices.ContainsFunc(f.facts[told:], func(x Fact) bool { return x.More == more && slices.Contains(what, x.What) })
		}
		own := p.HPKE == nil || reflect.DeepEqual(b.HPKE, p.HPKE) || has(true, FactKey, FactComputer)
		if !own && has(false, FactComputer) {
			f.tell(Fact{What: FactOwnKey, More: true, Who: p.Username})
			own = true
		}
		if len(f.facts) == told || !own {
			f.cant(fmt.Sprintf("something about %q", p.Username))
		}
	}
	for _, p := range f.old.People {
		if _, still := f.now.Person(p.ID); !still {
			f.tell(Fact{What: FactPerson, Who: p.Username, Name: fullName(p)})
		}
	}
	for _, r := range f.now.Roles {
		b := role(f.old, r.ID)
		if b.Name != r.Name {
			f.tell(Fact{What: FactRole, More: true, Role: true, Who: r.Name, Was: b.Name})
		}
		f.members(r.Name, b.People, r.People)
	}
	for _, r := range f.old.Roles {
		if role(f.now, r.ID).ID == "" {
			f.tell(Fact{What: FactRole, Role: true, Who: r.Name})
		}
	}
}

func fullName(p text.AccessPerson) string {
	if p.Name == nil {
		return ""
	}
	return *p.Name
}

func role(l List, id string) text.AccessRole {
	if i := slices.IndexFunc(l.Roles, func(r text.AccessRole) bool { return r.ID == id }); i >= 0 {
		return l.Roles[i]
	}
	return text.AccessRole{}
}

func (f *teller) keys(p, b text.AccessPerson) {
	code := func(p text.AccessPerson, k interface{ ID() (text.Hash, error) }) string {
		id, err := k.ID()
		c := text.ShortCode(id)
		if err == nil && p.HPKE != nil {
			c, err = KeyCode(p.ID, id, *p.HPKE) // the one that its owner reads out
		}
		f.err = errors.Join(f.err, err)
		return c
	}
	for i, k := range p.Keys {
		if !within([]text.AccessKey{k}, b.Keys) {
			f.tell(Fact{What: FactKey, More: true, Who: p.Username, Code: code(p, Keys(p)[i])})
		}
	}
	for i, k := range b.Keys {
		if !within([]text.AccessKey{k}, p.Keys) {
			f.tell(Fact{What: FactKey, Who: p.Username, Code: code(b, Keys(b)[i])})
		}
	}
	for i, c := range p.Computers {
		if !slices.Contains(b.Computers, c) {
			f.tell(Fact{What: FactComputer, More: true, Who: p.Username, Name: c.Name, Code: code(p, Computers(p)[i])})
		}
	}
	for i, c := range b.Computers {
		if !slices.Contains(p.Computers, c) {
			f.tell(Fact{What: FactComputer, Who: p.Username, Name: c.Name, Code: code(b, Computers(b)[i])})
		}
	}
	for i, k := range p.Phones {
		code := text.ShortCode(Phones(p)[i].ID())
		if at := slices.IndexFunc(b.Phones, SamePhone(k)); at < 0 {
			f.tell(Fact{What: FactPhone, More: true, Who: p.Username, Code: code, NotCompared: !k.Compared})
		} else {
			f.flag(FactCompared, b.Phones[at].Compared, k.Compared, Fact{Who: p.Username, Code: code})
		}
	}
	for i, k := range b.Phones {
		if !slices.ContainsFunc(p.Phones, SamePhone(k)) {
			f.tell(Fact{What: FactPhone, Who: p.Username, Code: text.ShortCode(Phones(b)[i].ID())})
		}
	}
}

// members of a role. Somebody who has gone altogether was named already.
func (f *teller) members(role string, before, now []string) {
	for _, id := range now {
		if p, known := f.now.Person(id); !slices.Contains(before, id) {
			if !known {
				f.cant(fmt.Sprintf("the role %q gets somebody who isn't in the list", role))
			}
			f.tell(Fact{What: FactMember, More: true, Who: p.Username, Name: role})
		}
	}
	for _, id := range before {
		if p, known := f.now.Person(id); known && !slices.Contains(now, id) {
			f.tell(Fact{What: FactMember, Who: p.Username, Name: role})
		}
	}
}

// who names somebody of a grant, false if it isn't there any more.
func who(l List, name string) (x Fact, ok bool) {
	for _, p := range l.People {
		if PersonName(p.ID) == name {
			return Fact{Who: p.Username}, true
		}
	}
	for _, r := range l.Roles {
		if RoleName(r.ID) == name {
			return Fact{Who: r.Name, Role: true}, true
		}
	}
	return x, false
}

func group(l List, id text.ID) text.AccessGroup {
	if i := slices.IndexFunc(l.Groups, func(g text.AccessGroup) bool { return g.ID == id }); i >= 0 {
		return l.Groups[i]
	}
	return text.AccessGroup{}
}

// known are all kinds of rights. A new one can't be signed before it stands here, and has words in the app.
var known = append([]string{text.SessionWatch, text.RightDirect}, limitedKinds...)

func (f *teller) groups() {
	for _, g := range f.now.MachineGroups() {
		b := group(f.old, g.ID)
		if b.Name != g.Name {
			f.tell(Fact{What: FactGroup, More: true, Name: g.Name, Was: b.Name})
		}
		f.flag(FactUnscanned, b.Unscanned, g.Unscanned, Fact{Name: g.Name})
	}
	for _, g := range f.old.MachineGroups() {
		if group(f.now, g.ID).Name == "" {
			f.tell(Fact{What: FactGroup, Name: g.Name})
		}
	}
	kinds := func(l List, who string, group text.ID) (kinds []string) {
		for _, g := range l.Grants {
			if g.Who == who && g.Group == group {
				kinds = append(kinds, g.Kinds...)
			}
		}
		return kinds
	}
	for _, g := range f.now.Grants {
		f.right(g, kinds(f.old, g.Who, g.Group), g.Kinds, true)
	}
	for _, g := range f.old.Grants {
		f.right(g, kinds(f.now, g.Who, g.Group), g.Kinds, false)
	}
}

// right tells which of these kinds aren't among the others. Whoever or whatever is gone was named already.
func (f *teller) right(g text.AccessGrant, others, kinds []string, more bool) {
	x, there := who(f.now, g.Who)
	in := group(f.now, g.Group)
	kinds = slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return slices.Contains(others, k) })
	if !there || in.Name == "" || len(kinds) == 0 || HoldsRule(g.Group) {
		return
	}
	if more && !subset(kinds, known) {
		f.cant(fmt.Sprintf("the rights %q", kinds))
	}
	x.What, x.More, x.Group, x.Kinds = FactRight, more, in.Name, kinds
	f.tell(x)
}

// device begins a fact about a device. What comes has to be proven, what goes has at least its code.
func (f *teller) device(l List, keys text.Hash, more bool) (x Fact) {
	x = Fact{More: more, Code: text.ShortCode(keys)}
	h := l.entry(keys)
	e, ok := Entry{}, false
	if len(h) == 1 {
		e, ok = f.entry(h[0])
	}
	if !ok {
		if more {
			f.cant("a device that this program doesn't know")
		}
		return x
	}
	x.Name, x.Group, x.Address, x.Opens, x.NotCompared, x.Proven = e.Name, group(l, e.Group).Name, e.Address, e.Opens, e.NotCompared, e.Installer != (text.ID{})
	if e.Address != "" {
		if h := l.entry(e.Through); len(h) == 1 {
			if through, ok := f.entry(h[0]); ok {
				x.Through = through.Name
			}
		}
		if more && x.Through == "" {
			f.cant(fmt.Sprintf("through which device %q is reached", e.Name))
		}
	}
	if more && x.Group == "" {
		f.cant(fmt.Sprintf("the group of %q", e.Name))
	}
	return x
}

func (f *teller) devices() {
	for _, h := range f.now.Devices {
		if slices.Contains(f.old.Devices, h) {
			continue
		}
		x := f.device(f.now, h.Keys, true)
		if x.What = FactDevice; len(f.old.entry(h.Keys)) > 0 {
			b := f.device(f.old, h.Keys, false)
			if x.Was, x.WasGroup = b.Name, b.Group; x.Was == "" {
				x.Was = b.Code
			}
			f.flag(FactCompared, !b.NotCompared, !x.NotCompared, Fact{Name: x.Name, Group: x.Group, Code: x.Code})
			if f.onlyCompared(f.old.entry(h.Keys)[0], h) {
				continue
			}
		}
		f.tell(x)
	}
	for _, h := range f.old.Devices {
		if len(f.now.entry(h.Keys)) == 0 {
			x := f.device(f.old, h.Keys, false)
			x.What = FactDevice
			f.tell(x)
		}
	}
	for _, s := range f.now.Scanners { // one that goes was named as a device
		if slices.Contains(f.old.Scanners, s) {
			continue
		}
		x := f.device(f.now, scannerKeys(s), true)
		if x.What = FactScanner; x.NotCompared || x.Address != "" {
			f.cant(fmt.Sprintf("%q as a scanner, because nobody has compared its code", x.Name))
		}
		f.tell(x)
	}
	for _, d := range f.now.Critical {
		h := f.now.entry(d.Device)
		if len(h) != 1 || slices.Contains(f.old.Critical, d) && slices.Contains(f.old.Devices, h[0]) {
			continue
		}
		if e, ok := f.entry(h[0]); ok && d.Through != cmp.Or(e.Through, d.Device) { // the one in between would look for it in vain, or not at all
			f.cant(fmt.Sprintf("through which device %q is reached, in its mark", e.Name))
		} else if ok && e.NotCompared {
			f.cant(fmt.Sprintf("%q as a critical device, because nobody has compared its code", e.Name))
		}
	}
	for _, d := range slices.Concat(f.now.Critical, f.old.Critical) {
		now, before := f.now.Others(d.Device), f.old.Others(d.Device)
		if now == before || len(f.now.entry(d.Device)) == 0 {
			continue
		}
		x := f.device(f.now, d.Device, true)
		x.What, x.More, x.Others, x.WasOthers = FactCritical, now > before, now, before
		if !slices.ContainsFunc(f.facts, func(o Fact) bool { return o.What == FactCritical && o.Code == x.Code }) { // it may stand in both lists
			f.tell(x)
		}
	}
	for _, x := range f.now.Limited {
		if !slices.ContainsFunc(f.old.Limited, func(o text.AccessLimited) bool { return reflect.DeepEqual(o, x) }) {
			f.limited(x, true)
		}
	}
	for _, x := range f.old.Limited {
		same := func(o text.AccessLimited) bool { return o.Person == x.Person && o.Device == x.Device }
		if x.Until > f.now.Made && !slices.ContainsFunc(f.now.Limited, same) { // those whose time is over go without a word
			f.limited(x, false)
		}
	}
}

// onlyCompared says whether nothing else is different in the two entries of a device.
func (f *teller) onlyCompared(before, now text.AccessDeviceHash) bool {
	a, known := f.entry(before)
	b, ok := f.entry(now)
	if !known || !ok || a.NotCompared == b.NotCompared {
		return false
	}
	a.NotCompared = b.NotCompared
	return reflect.DeepEqual(a, b)
}

func (f *teller) limited(x text.AccessLimited, more bool) {
	p, there := f.now.Person(x.Person)
	if !there || len(f.now.entry(x.Device)) == 0 {
		return // named already
	}
	t := f.device(f.now, x.Device, more)
	t.What, t.Who, t.Kinds, t.Until = FactLimited, p.Username, x.Kinds, x.Until
	f.tell(t)
}

// rules tells those that come or go. Whoever or whatever is gone was named already. In their groups nothing else may come, and nothing that isn't
// told here.
func (f *teller) rules() {
	before, now := f.old.Rules(), f.now.Rules()
	has := func(list []Rule, r Rule) bool {
		return slices.ContainsFunc(list, func(o Rule) bool { return reflect.DeepEqual(o, r) })
	}
	for _, g := range f.now.Groups {
		holds := func(r Rule) bool { return r.ID == g.ID }
		if HoldsRule(g.ID) && !slices.Contains(f.old.Groups, g) && (g != (text.AccessGroup{ID: g.ID, Name: holderName(g.ID)}) || !slices.ContainsFunc(now, holds)) {
			f.cant(fmt.Sprintf("the group %q, which holds no rule", g.Name))
		}
	}
	for _, g := range f.now.Grants {
		same := func(o text.AccessGrant) bool { return reflect.DeepEqual(o, g) }
		if r, ok := ruleOf(g); HoldsRule(g.Group) && !slices.ContainsFunc(f.old.Grants, same) && (!ok || !has(now, r)) {
			f.cant("a rule that nobody can read, or for a device that isn't there")
		}
	}
	for _, r := range now { // also if somebody whom it names has come back into the list
		if !has(before, r) || slices.ContainsFunc(r.Yes, func(y string) bool { _, there := who(f.old, y); _, back := who(f.now, y); return back && !there }) {
			f.rule(f.now, r, true)
		}
	}
	for _, r := range before {
		if _, there := who(f.now, r.Who); there && len(f.now.entry(r.Device)) > 0 && !has(now, r) {
			f.rule(f.old, r, false)
		}
	}
}

func (f *teller) rule(l List, r Rule, more bool) {
	x := f.device(l, r.Device, more)
	by, _ := who(l, r.Who)
	x.What, x.Who, x.Role, x.Kinds, x.Ask = FactRule, by.Who, by.Role, r.Kinds, r.Ask
	for _, y := range r.Yes {
		by, there := who(l, y)
		if !there {
			if more {
				f.cant("whose yes a rule needs")
			}
			continue
		}
		x.Yes = append(x.Yes, Named{by.Who, by.Role})
	}
	f.tell(x)
}
