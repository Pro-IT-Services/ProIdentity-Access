// Package access says who may do what, for Control, app and device alike: people with their
// security keys, roles, groups of devices, rights, and the devices themselves.
//
// It is a list that is made of steps. The first one holds the whole list and is signed by the main
// key, which lies in the recovery file and never on a server. Each later one is signed with the
// security key of somebody who may confirm steps in the list before it. What takes something away
// counts at once. What gives something waits in the list until a second person has signed a step of his
// own that says yes to it (two.go). Whoever has the main key can therefore check every step without
// believing the server, and a device does. The server only passes steps on: it can hold back new ones,
// but it can make none.
package access

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"proidentity/remote/approval"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// List is what counts after a step, in the form of a whole one.
type List struct {
	text.ApprovalAccess
	Hash text.Hash // of the text of the newest step

	// The rest follows from the steps. Everybody who has checked them has the same.

	Waiting []Waiting
	// Two people could confirm steps once, and the company has chosen that two have to. From then on nobody adds a second one alone (List.second).
	Two bool
	// OldKey: somebody who doesn't see recordings any more knows the present key for them, also if he has made it himself
	// with the step that takes his right away. The next one who sees them makes a new one (appside.NewRecordingsKey).
	OldKey bool
}

// Waiting is a change that gives nobody anything yet.
type Waiting struct {
	Change text.ApprovalAccess // the step as it was signed. Its number is its name
	By     []string            // user IDs of everybody who has agreed. The first one has proposed it
	Code   []bool              // beside each of them: signed on a computer, with the code from the phone, and not with a security key
}

// ErrNotNext means that the step belongs to another place. It may be genuine.
var (
	ErrNotNext    = errors.New("access: this isn't the next step")
	ErrNotAllowed = errors.New("access: whoever has signed this step may not confirm it")
	// ErrTooFew: even together all who may confirm steps aren't enough for this one. The main key is.
	ErrTooFew = errors.New("access: too few people may confirm this")
	// ErrOnlyKey: it is about a critical device, and there only security keys count.
	ErrOnlyKey = errors.New("access: this needs a security key")
	// ErrGone: somebody has said no, or something that the change names has changed meanwhile.
	ErrGone = errors.New("access: this change doesn't wait any more")
)

// ErrOneAdmin: with one admin nobody could agree to a connection with a critical device.
var ErrOneAdmin = errors.New("access: critical devices need two people who confirm changes, and this company has chosen one admin")

// ErrNoViewer: after this change no recording could ever be opened again.
var ErrNoViewer = errors.New("access: nobody could see recordings any more")

// Next checks a step and gives the list after it. old is nil if none is known. by is the user ID
// of whoever has confirmed it, and empty for the main key.
//
// Whether a new security key is genuine isn't checked here, but when it is used (Allows). So a
// model that is withdrawn later doesn't make old steps invalid. Control and the app of whoever
// confirms a new key check it before (attest.Policy.Check).
func Next(mainKey text.Pair, old *List, s papers.Step) (l List, by string, err error) {
	known, err := text.FingerprintOf(mainKey)
	if err != nil {
		return List{}, "", err
	}
	if s.Whole != nil {
		c, err := sign.Open[text.ApprovalAccess](mainKey, *s.Whole)
		switch {
		case err != nil:
			return List{}, "", fmt.Errorf("access: %w", err)
		case c.MainKey != known || c.Previous != nil || c.Settings == nil || len(c.Gone) > 0 || c.Waits || c.Answer != nil:
			return List{}, "", errors.New("access: this isn't a whole list of this main key")
		case old != nil && (c.Number <= old.Number || c.Server != old.Server):
			return List{}, "", ErrNotNext
		}
		l = List{ApprovalAccess: c, Hash: sha256.Sum256(s.Whole.Text)}
		l.Two = l.two(false)
		return l, "", l.usable()
	}
	c, err := text.Read[text.ApprovalAccess](s.Text)
	switch {
	case err != nil:
		return List{}, "", err
	case old == nil || c.Previous == nil || *c.Previous != old.Hash || c.Number != old.Number+1 || c.MainKey != known || c.Server != old.Server:
		return List{}, "", ErrNotNext
	case s.By == nil:
		return List{}, "", ErrNotAllowed
	}
	switch {
	case s.By.Phone != nil:
		by, err = old.byPhone(c, s.By.Phone.Answer())
	case s.By.Computer != nil:
		by, err = old.byComputer(c, *s.By)
	default:
		by, err = old.byKey(c, *s.By)
	}
	if err != nil {
		return List{}, "", err
	}
	if l, err = old.step(by, s.By.Computer != nil, c); err != nil {
		return List{}, "", err
	}
	l.Hash = sha256.Sum256(s.Text)
	return l, by, nil
}

// byKey says whose security key has signed the next step c.
func (l List) byKey(c text.ApprovalAccess, a papers.Approval) (person string, err error) {
	signature, err := a.Key()
	if err != nil {
		return "", err
	}
	var keys []approval.Key
	for _, p := range l.People {
		keys = append(keys, Keys(p)...)
	}
	key, _, err := approval.Check(keys, c, signature)
	return key.Person, err
}

// byComputer says whose computer has signed the next step c.
func (l List) byComputer(c text.ApprovalAccess, a papers.Approval) (person string, err error) {
	signature, err := a.OnComputer()
	if err != nil {
		return "", err
	}
	var all []approval.Computer
	for _, p := range l.People {
		all = append(all, Computers(p)...)
	}
	by, err := approval.CheckComputer(all, c, signature)
	return by.Person, err
}

func within[T any](list, before []T) bool {
	return !slices.ContainsFunc(list, func(a T) bool {
		return !slices.ContainsFunc(before, func(b T) bool { return reflect.DeepEqual(a, b) })
	})
}

// Names of what stands in the list, for Gone and AccessGrant.Who.
func PersonName(id string) string          { return "person:" + id }
func RoleName(id string) string            { return "role:" + id }
func GroupName(id text.ID) string          { return "group:" + id.String() }
func DeviceName(keysHash text.Hash) string { return fmt.Sprintf("device:%x", keysHash) }

// with is the list after a change. What hangs on something that is gone goes too, and so does every access
// whose time is over, or whose end is further away than anybody may sign.
func (l List) with(c text.ApprovalAccess) text.ApprovalAccess {
	n := l.ApprovalAccess
	n.Number, n.Made = c.Number, c.Made
	if c.Settings != nil {
		n.Settings = c.Settings
	}
	n.People = put(n.People, c.People, func(a, b text.AccessPerson) bool { return a.ID == b.ID })
	n.Roles = put(n.Roles, c.Roles, func(a, b text.AccessRole) bool { return a.ID == b.ID })
	n.Groups = put(n.Groups, c.Groups, func(a, b text.AccessGroup) bool { return a.ID == b.ID })
	n.Grants = put(n.Grants, c.Grants, func(a, b text.AccessGrant) bool { return a.Who == b.Who && a.Group == b.Group })
	n.Limited = put(n.Limited, c.Limited, func(a, b text.AccessLimited) bool { return a.Person == b.Person && a.Device == b.Device })
	n.Devices = put(n.Devices, c.Devices, func(a, b text.AccessDeviceHash) bool { return a.Keys == b.Keys })
	n.Critical = put(n.Critical, c.Critical, func(a, b text.AccessCritical) bool { return a.Device == b.Device })
	n.Scanners = put(n.Scanners, c.Scanners, func(a, b text.AccessScanner) bool { return a == b })
	gone := func(name string) bool { return slices.Contains(c.Gone, name) }
	n.People = slices.DeleteFunc(n.People, func(p text.AccessPerson) bool { return gone(PersonName(p.ID)) })
	if l.Settings.Codes && !n.Settings.Codes { // so none of them comes back by itself
		for i := range n.People {
			n.People[i].Computers = nil
		}
	}
	n.Roles = slices.DeleteFunc(n.Roles, func(r text.AccessRole) bool { return gone(RoleName(r.ID)) })
	n.Groups = slices.DeleteFunc(n.Groups, func(g text.AccessGroup) bool { return gone(GroupName(g.ID)) })
	n.Grants = slices.DeleteFunc(n.Grants, func(g text.AccessGrant) bool { return gone(g.Who) || gone(GroupName(g.Group)) || len(g.Kinds) == 0 })
	n.Limited = slices.DeleteFunc(n.Limited, func(x text.AccessLimited) bool {
		return gone(PersonName(x.Person)) || gone(DeviceName(x.Device)) || len(x.Kinds) == 0 || x.Until <= c.Made || tooFar(x.Until, c.Made)
	})
	n.Devices = slices.DeleteFunc(n.Devices, func(d text.AccessDeviceHash) bool { return gone(DeviceName(d.Keys)) })
	n.Critical = slices.DeleteFunc(n.Critical, func(d text.AccessCritical) bool { return gone(DeviceName(d.Device)) || d.Others == 0 })
	n.Scanners = slices.DeleteFunc(n.Scanners, func(s text.AccessScanner) bool { return gone(DeviceName(scannerKeys(s))) })
	for i, r := range n.Roles {
		n.Roles[i].People = slices.DeleteFunc(slices.Clone(r.People), func(id string) bool { return gone(PersonName(id)) })
	}
	return n
}

func put[T any](list, changed []T, same func(a, b T) bool) []T {
	list = slices.Clone(list)
	for _, c := range changed {
		if i := slices.IndexFunc(list, func(o T) bool { return same(o, c) }); i >= 0 {
			list[i] = c
		} else {
			list = append(list, c)
		}
	}
	return list
}

// usable refuses a list that nobody could go on with, or that people could misread.
func (l List) usable() error {
	names, keys := map[string]bool{}, map[text.Hash]bool{}
	twice := func(name string) error {
		if names[name] {
			return fmt.Errorf("access: %s stands twice in the list", name)
		}
		names[name] = true
		return nil
	}
	seen := false
	for _, p := range l.People {
		errs := []error{twice(PersonName(p.ID)), twice("username:" + p.Username), text.CheckName(p.Username)}
		if p.Name != nil {
			errs = append(errs, text.CheckName(*p.Name))
		}
		for _, k := range Keys(p) {
			id, e1 := k.ID()
			_, e2 := sign.ParseP256(k.Public)
			if errs = append(errs, e1, e2); keys[id] {
				errs = append(errs, errors.New("access: a security key belongs to two people"))
			}
			keys[id] = true
		}
		for _, c := range Computers(p) {
			id, e1 := c.ID()
			_, e2 := sign.ParseP256(c.Key)
			_, e3 := lock.ParsePublic(c.HPKE)
			if errs = append(errs, e1, e2, e3, text.CheckName(c.Name)); keys[id] {
				errs = append(errs, errors.New("access: a computer belongs to two people"))
			}
			keys[id] = true
		}
		if len(p.Computers) > maxComputers || len(p.Computers) > 0 && (p.HPKE == nil || l.Settings == nil || !l.Settings.Codes) {
			errs = append(errs, fmt.Errorf("access: the computers of %q can't confirm anything", p.Username))
		}
		errs = append(errs, usablePhones(p, keys, twice))
		if p.HPKE != nil {
			_, err := lock.ParsePublic(*p.HPKE)
			errs = append(errs, err)
		} else if p.Recordings {
			errs = append(errs, fmt.Errorf("access: %q can't see recordings without a key for them", p.Username))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
		seen = seen || p.Recordings && signs(p)
	}
	if l.managers() == 0 {
		return errors.New("access: nobody could confirm anything any more")
	}
	if !seen {
		return ErrNoViewer
	}
	// The second person signs a line with the name in it, so there is only one of each, in capital or small letters.
	for i, r := range l.Roles {
		if err := errors.Join(twice(RoleName(r.ID)), text.CheckName(r.Name)); err != nil {
			return err
		}
		if slices.ContainsFunc(l.Roles[:i], func(o text.AccessRole) bool { return strings.EqualFold(o.Name, r.Name) }) {
			return fmt.Errorf("access: two roles with the name %q", r.Name)
		}
	}
	for i, g := range l.Groups {
		if err := errors.Join(twice(GroupName(g.ID)), text.CheckName(g.Name)); err != nil {
			return err
		}
		if slices.ContainsFunc(l.Groups[:i], func(o text.AccessGroup) bool { return strings.EqualFold(o.Name, g.Name) }) {
			return fmt.Errorf("access: two groups with the name %q", g.Name)
		}
	}
	for _, g := range l.Grants {
		if !names[g.Who] || !names[GroupName(g.Group)] {
			return errors.New("access: a right for somebody or something that isn't in the list")
		}
	}
	for _, d := range l.Devices {
		if err := twice(DeviceName(d.Keys)); err != nil {
			return err
		}
	}
	for _, x := range l.Limited {
		if !names[PersonName(x.Person)] || !names[DeviceName(x.Device)] || len(x.Kinds) == 0 || !subset(x.Kinds, limitedKinds) {
			return errors.New("access: an access for a limited time that nobody could use")
		}
	}
	for _, d := range l.Critical {
		if err := twice("critical " + DeviceName(d.Device)); err != nil {
			return err
		}
		if !names[DeviceName(d.Device)] || d.Others == 0 || d.Others > maxOthers {
			return fmt.Errorf("access: a critical device that isn't in the list, or for which %d others have to agree", d.Others)
		}
	}
	if l.Settings == nil {
		return errors.New("access: the settings are missing")
	}
	if l.Settings.OneAdmin && (len(l.Critical) > 0 || slices.ContainsFunc(l.People, func(p text.AccessPerson) bool { return p.Alone })) {
		return ErrOneAdmin
	}
	for _, s := range l.Scanners {
		name := DeviceName(scannerKeys(s))
		if err := twice("scanner " + name); err != nil {
			return err
		}
		if !names[name] || s.MainKey != l.MainKey || !l.Settings.Checked || l.Others(scannerKeys(s)) > 0 {
			return errors.New("access: a scanner that isn't in the list, or is a critical device, or for which nothing has to be checked")
		}
	}
	if l.Settings.Address != nil {
		if err := papers.CheckAddress(*l.Settings.Address); err != nil {
			return err
		}
	}
	_, e1 := lock.ParsePublic(l.Settings.Recordings)
	_, e2 := lock.ParsePublic(l.Settings.Recovery)
	return errors.Join(e1, e2)
}

// Change begins the next step. The caller fills in what changes, has ToSign look at it, signs that with
// a security key and makes a papers.Step of both.
func (l List) Change(made uint64) text.ApprovalAccess {
	hash := l.Hash
	return text.ApprovalAccess{MainKey: l.MainKey, Server: l.Server, Number: l.Number + 1, Previous: &hash, Made: made}
}

// After says whether anybody could go on with the list after a change. The app asks before the touch.
func (l List) After(c text.ApprovalAccess) error {
	n := List{ApprovalAccess: l.with(c)}
	if l.Settings.OneAdmin && !n.Settings.OneAdmin && n.managers() < 2 { // alone nobody could give anything any more, and whoever came next would need no second look
		return ErrTooFew
	}
	return n.usable()
}

// With is the list as it will be once a change counts, for whoever prepares or shows it.
func (l List) With(c text.ApprovalAccess) List {
	l.ApprovalAccess = l.with(c)
	return l
}

// StepOf is a change with the signature of a security key.
func StepOf(c text.ApprovalAccess, s approval.Signature) (papers.Step, error) {
	return StepBy(c, papers.ByKey(s))
}

// StepBy is a change with any signature.
func StepBy(c text.ApprovalAccess, by papers.Approval) (papers.Step, error) {
	b, err := text.Bytes(c)
	return papers.Step{Text: b, By: &by}, err
}

// Code is the short code of the first step, which somebody types on the server. It covers the main
// key, the server, and the first admin with the security key.
func Code(s papers.Step) (string, error) {
	if s.Whole == nil {
		return "", errors.New("access: this isn't a whole list")
	}
	return text.ShortCode(sha256.Sum256(s.Whole.Text)), nil
}

func (l List) Person(id string) (text.AccessPerson, bool) {
	if i := slices.IndexFunc(l.People, func(p text.AccessPerson) bool { return p.ID == id }); i >= 0 {
		return l.People[i], true
	}
	return text.AccessPerson{}, false
}

// Keys are the security keys of a person, as package approval wants them.
func Keys(p text.AccessPerson) (list []approval.Key) {
	for _, k := range p.Keys {
		list = append(list, approval.Key{Person: p.ID, Credential: k.Credential, Public: k.Key})
	}
	return list
}

const maxComputers = 10 // of one person

// Computers are those on which a person confirms with the code from the phone, as package approval wants them.
func Computers(p text.AccessPerson) (list []approval.Computer) {
	for _, c := range p.Computers {
		list = append(list, approval.Computer{Person: p.ID, AccessComputer: c})
	}
	return list
}

func hasComputer(p text.AccessPerson, id text.Hash) bool {
	return slices.ContainsFunc(Computers(p), func(c approval.Computer) bool { own, err := c.ID(); return err == nil && own == id })
}

// signs says whether a person has anything that can sign a step of every kind.
func signs(p text.AccessPerson) bool { return len(p.Keys)+len(p.Computers) > 0 }

// Counts says whether a security key, computer or phone still counts for a person. key is the ID from
// By: a session ends with the key that has approved it.
func (l List) Counts(person string, key text.Hash) bool {
	p, _ := l.Person(person)
	return slices.ContainsFunc(Keys(p), func(k approval.Key) bool { id, err := k.ID(); return err == nil && id == key }) || hasComputer(p, key) ||
		l.Settings.Phones && slices.ContainsFunc(Phones(p), func(k approval.PhoneKey) bool { return k.ID() == key })
}

// May says whether a person has this right on all devices of a group, alone or through a role. A rule or an access
// for a limited time doesn't count here: whoever decides about one device asks MayOn. It doesn't open
// anything: for a connection see Allows. kinds are also text.RightDirect and an ability. Several: one right has to give all of them.
func (l List) May(person string, group text.ID, kinds ...string) bool {
	if _, ok := l.Person(person); !ok {
		return false
	}
	return slices.ContainsFunc(l.Grants, func(g text.AccessGrant) bool {
		return g.Group == group && !HoldsRule(group) && gives(g.Kinds, kinds...) && l.is(person, g.Who)
	})
}

// gives says whether these rights are enough for each of these kinds.
func gives(rights []string, kinds ...string) bool {
	return !slices.ContainsFunc(kinds, func(kind string) bool {
		return !(slices.Contains(rights, kind) || kind == text.SessionScreenView && slices.Contains(rights, text.SessionScreen) ||
			kind == text.SessionVNC && slices.Contains(rights, text.SessionDesktop))
	})
}

// Device reads what somebody has confirmed about a device: its keys, name and group. The bytes may
// come from the server, only the list counts.
func (l List) Device(entry []byte) (text.AccessDevice, error) {
	d, err := text.Read[text.AccessDevice](entry)
	if err != nil {
		return d, err
	}
	h, err := HashOf(d)
	if err != nil {
		return d, err
	}
	if d.MainKey != l.MainKey || !slices.Contains(l.Devices, h) {
		return d, errors.New("access: nobody has confirmed this device, or only with another name or group")
	}
	return d, nil
}

// HashOf is what the list holds of a device.
func HashOf(d text.AccessDevice) (h text.AccessDeviceHash, err error) {
	var e1, e2 error
	h.Keys, e1 = text.Sum(d.KeyAgent)
	h.Entry, e2 = text.Sum(d)
	return h, errors.Join(e1, e2, text.CheckName(d.Name))
}

// ForRecording is what package recording needs to lock a new recording.
func (l List) ForRecording() text.RecordingViewers {
	return text.RecordingViewers{MainKey: l.MainKey, Server: l.Server, Key: l.Settings.Recordings}
}

// In a file the list is the text of a whole one, and beside it what waits. Device and app keep the newest
// and never go back.
type file struct {
	Hash    papers.Bytes `json:"hash"`
	List    papers.Bytes `json:"list"`
	Waiting []waits      `json:"waiting,omitempty"`
	Two     bool         `json:"two,omitempty"`
	OldKey  bool         `json:"old_key,omitempty"`
}

type waits struct {
	Change papers.Bytes `json:"change"`
	By     []string     `json:"by"`
	Code   []bool       `json:"code"`
}

func (l List) MarshalJSON() ([]byte, error) {
	b, err := text.Bytes(l.ApprovalAccess)
	if err != nil {
		return nil, err
	}
	f := file{Hash: l.Hash[:], List: b, Two: l.Two, OldKey: l.OldKey}
	for _, w := range l.Waiting {
		if b, err = text.Bytes(w.Change); err != nil {
			return nil, err
		}
		f.Waiting = append(f.Waiting, waits{b, w.By, w.Code})
	}
	return json.Marshal(f)
}

func (l *List) UnmarshalJSON(b []byte) error {
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	c, err := text.Read[text.ApprovalAccess](f.List)
	if err != nil {
		return err
	}
	if len(f.Hash) != len(l.Hash) {
		return errors.New("access: the file is damaged")
	}
	*l = List{ApprovalAccess: c, Hash: text.Hash(f.Hash), Two: f.Two, OldKey: f.OldKey}
	for _, w := range f.Waiting {
		if c, err = text.Read[text.ApprovalAccess](w.Change); err != nil {
			return err
		}
		if len(w.Code) != len(w.By) {
			return errors.New("access: the file is damaged")
		}
		l.Waiting = append(l.Waiting, Waiting{c, w.By, w.Code})
	}
	return nil
}
