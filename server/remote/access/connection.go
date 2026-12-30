package access

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/clock"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Longest is how long a session may last at most.
const Longest = 8 * time.Hour

var (
	ErrNoRight = errors.New("access: this person has no such right on this device")
	ErrPerson  = errors.New("access: this person doesn't stand in the list, or with another username")
	ErrDevice  = errors.New("access: this is for another device")
	ErrOldList = errors.New("access: the newest list isn't known here yet")
	ErrTime    = errors.New("access: a session can't last that long")
	ErrLate    = errors.New("access: the ticket wasn't made in the time that was approved")
	ErrPhones  = errors.New("access: phones don't count here")
	// ErrNoSecret: then nothing can be locked with this key, so it isn't registered.
	ErrNoSecret = errors.New("access: the security key gave no recording secret")
	ErrValue    = errors.New("access: nobody has asked for this session here, or too long ago, or it was opened already")
)

// Connection is what the person of a ticket must have approved, built from the ticket.
func Connection(t text.TicketSession) text.ApprovalConnection {
	return text.ApprovalConnection{MainKey: t.MainKey, Session: t.Session, Agent: t.AgentKeys, Device: t.Device, Person: t.Person, Username: t.Username,
		App: t.AppKeys, Computer: t.Computer, Kind: t.Kind, Watched: t.Watched, Target: t.Target, Abilities: t.Abilities, Access: t.Access, Asked: t.Asked, Until: t.Until,
		Why: t.Why, OneTimeValue: text.OneTimeValue{Random: t.AgentValue}}
}

// Fits is the app's check before it asks for a touch. want has what the person wants and the app
// knows itself: device, person, computer, own keys, kind, abilities, why, and the number of its newest list. The
// server adds only session, one-time value and times.
func Fits(asked, want text.ApprovalConnection) error {
	if asked.Access < want.Access {
		return ErrOldList
	}
	want.Session, want.OneTimeValue, want.Access, want.Asked, want.Until = asked.Session, asked.OneTimeValue, asked.Access, asked.Asked, asked.Until
	a, e1 := text.Bytes(asked)
	b, e2 := text.Bytes(want)
	if err := errors.Join(e1, e2); err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return errors.New("access: the server asks for something else than this person wants")
	}
	return times(asked.Asked, asked.Until)
}

func times(asked, until uint64) error {
	if until <= asked || until-asked > uint64(Longest/time.Second) {
		return ErrTime
	}
	return nil
}

// Allows is the last word about a session: the device asks it, whatever the server has decided, and
// the server asks it before it signs a ticket. device is what the device itself has stored and
// checked (List.Device). The caller has already checked the ticket itself (papers.OpenTicket,
// ForAgent) and taken the one-time value (Values). others are the answers of those who have to agree to
// a connection with a critical device or by a rule. ErrOthers: only those are still missing.
func (l List) Allows(policy attest.Policy, device text.AccessDevice, t text.TicketSession, a papers.Approval, others ...papers.Approval) (p By, err error) {
	return l.AllowsThrough(policy, device, nil, t, a, others...)
}

// AllowsThrough is Allows for a session with a device that has no program of ours: target is that one
// (List.Target), and device the one that reaches it. Group and mark of the target decide who may what
// there. Whoever may use only the device in between gets nowhere from it.
func (l List) AllowsThrough(policy attest.Policy, device text.AccessDevice, target *Target, t text.TicketSession, a papers.Approval, others ...papers.Approval) (p By, err error) {
	v := Connection(t)
	p, at, err := l.connects(policy, device, target, v, a)
	if err != nil {
		return p, err
	}
	if t.Made < t.Asked || t.Made >= t.Until {
		return p, ErrLate
	}
	asks := l.Asks(p.ID, at, v.Kind, v.Abilities...)
	if asks.None() {
		return p, nil
	}
	l.agreed(policy, &p, at, v, others)
	switch {
	case asks.Nobody():
		return p, ErrNobody
	case l.Lacks(asks, p.Agreed) > 0:
		return p, ErrOthers
	}
	return p, nil
}

// Approved checks that this person has approved exactly v: with a security key whose maker's proof
// counts today, with a phone if phones count, or on a computer, where the server has seen a code from the phone. It returns the ID of that key.
func (l List) Approved(policy attest.Policy, p text.AccessPerson, v text.Approval, a papers.Approval) (id text.Hash, err error) {
	if a.Phone != nil {
		if !l.Settings.Phones {
			return id, ErrPhones
		}
		by, err := approval.CheckPhone(Phones(p), v, l.beside(p, v), a.Phone.Answer())
		return by.Key.ID(), err
	}
	if a.Computer != nil {
		s, err := a.OnComputer()
		if err != nil {
			return id, err
		}
		_, err = approval.CheckComputer(Computers(p), v, s)
		return s.Computer, err
	}
	s, err := a.Key()
	if err != nil {
		return id, err
	}
	key, _, err := approval.Check(Keys(p), v, s)
	if err != nil {
		return id, err
	}
	for _, k := range p.Keys {
		if bytes.Equal(k.Credential, key.Credential) && k.Key == key.Public { // the proof is only for this very key
			return s.Key, l.genuine(policy, p.ID, k)
		}
	}
	return id, approval.ErrUnknownKey
}

// genuine checks the registration of a key once more, on the checker's own word.
func (l List) genuine(policy attest.Policy, person string, k text.AccessKey) error {
	r, err := text.Read[text.ApprovalRegisterKey](k.Registration)
	if err != nil {
		return err
	}
	if r.Server != l.Server || r.Person != person {
		return errors.New("access: the security key was registered for somebody else")
	}
	found, err := policy.Check(r, k.Object, nil)
	if errors.Is(err, attest.ErrWithdrawn) {
		err = policy.Counts(found.Model.ID, 0)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(found.Credential, k.Credential) || found.Public != k.Key {
		return errors.New("access: the registration belongs to another security key")
	}
	return nil
}

// NewKey reads a new security key for the list, and the person's own key that belongs to it. The
// app of whoever confirms it calls this, and Control before it lets the key wait. The code is what
// both people compare. It covers both keys.
func NewKey(policy attest.Policy, server text.ID, person string, register, object, hpke []byte) (k text.AccessKey, code string, err error) {
	r, err := text.Read[text.ApprovalRegisterKey](register)
	if err != nil {
		return k, "", err
	}
	if r.Server != server || r.Person != person {
		return k, "", errors.New("access: registered for another person or server")
	}
	found, err := policy.Check(r, object, nil) // a withdrawn model can't be registered any more
	if err != nil {
		return k, "", err
	}
	if len(hpke) != len(text.HPKEKey{}) {
		return k, "", errors.New("access: the person's own key has the wrong length")
	}
	if _, err := lock.ParsePublic(text.HPKEKey(hpke)); err != nil {
		return k, "", err
	}
	id, err := found.Key.ID()
	if err != nil {
		return k, "", err
	}
	code, err = KeyCode(person, id, text.HPKEKey(hpke))
	return text.AccessKey{Credential: found.Credential, Key: found.Public, Registration: register, Object: object}, code, err
}

// NewComputer is NewKey for somebody who confirms with the code from the phone, on the computer c. It has signed register, so it has its key.
// The proof is another matter (papers.ComputerProof), and so is the code: without a proof two people compare that.
func NewComputer(server text.ID, person string, register []byte, n *papers.NewComputer, signature papers.Approval, hpke []byte) (c text.AccessComputer, code string, err error) {
	r, err := text.Read[text.ApprovalRegisterKey](register)
	if err != nil {
		return c, "", err
	}
	if n == nil || r.Server != server || r.Person != person || len(hpke) != len(text.HPKEKey{}) {
		return c, "", errors.New("access: registered for another person or server, or not completely")
	}
	if c, err = n.Access(); err != nil {
		return c, "", err
	}
	_, e1 := lock.ParsePublic(c.HPKE)
	_, e2 := lock.ParsePublic(text.HPKEKey(hpke))
	s, e3 := signature.OnComputer()
	if err := errors.Join(e1, e2, e3); err != nil {
		return c, "", err
	}
	if _, err := approval.CheckComputer([]approval.Computer{{Person: person, AccessComputer: c}}, r, s); err != nil {
		return c, "", err
	}
	code, err = KeyCode(person, s.Computer, text.HPKEKey(hpke))
	return c, code, err
}

// WithoutCode says whether a step only lets in new computers that came with an installer of the app that signs it. n is what comes with it: each
// device that the step names has to stand there as such a computer. Then the server wants no code from the phone for it, and the app asks for
// none: nobody gets access to anything by it. Whose installer it was the server looks up itself.
func (l List) WithoutCode(c text.ApprovalAccess, n papers.NewStep) bool {
	rest := body(c)
	if rest.Devices = nil; !empty(rest) || len(c.Devices) == 0 || len(n.Targets) > 0 {
		return false
	}
	var own []text.AccessDeviceHash
	for _, b := range n.Devices {
		d, err := text.Read[text.AccessDevice](b)
		h, e := HashOf(d)
		if errors.Join(err, e) != nil || d.Installer == nil {
			return false
		}
		own = append(own, h)
	}
	return !slices.ContainsFunc(c.Devices, func(h text.AccessDeviceHash) bool { return !slices.Contains(own, h) || len(l.entry(h.Keys)) > 0 })
}

// KeyCode is that code. key is the ID of the security key, or of a computer.
func KeyCode(person string, key text.Hash, hpke text.HPKEKey) (string, error) {
	sum, err := text.Sum(text.KeyNew{Person: person, Key: key, HPKE: hpke})
	return text.ShortCode(sum), err
}

// Proven is NewKey for Control and for the owner's app: they also have the second signature, which
// proves that the key can lock something.
func Proven(policy attest.Policy, server text.ID, person string, n papers.NewKey) (k text.AccessKey, code string, err error) {
	if k, code, err = NewKey(policy, server, person, n.Register, n.Object, n.HPKE); err != nil {
		return k, "", err
	}
	v, err := text.Read[text.ApprovalRegisterKey](n.Register)
	if err != nil {
		return k, "", err
	}
	s, err := n.Secret.Key()
	if err != nil {
		return k, "", err
	}
	if _, secret, err := approval.Check([]approval.Key{{Person: person, Credential: k.Credential, Public: k.Key}}, v, s); err != nil || !secret {
		return k, "", errors.Join(err, ErrNoSecret)
	}
	return k, code, nil
}

// Values are the one-time values that a device has given for sessions. They lie only in its memory,
// so a new start voids them. Their clock also runs while the computer sleeps.
type Values struct {
	mu   sync.Mutex
	open map[text.ID]given
}

type given struct {
	value text.Random
	at    time.Duration
}

const (
	// valueLife is enough for a security key and for a phone.
	valueLife = 15 * time.Minute
	maxValues = 32
)

// now is replaced in tests, which can't sleep.
var now = clock.Now

// Give makes a new value for a session.
func (v *Values) Give(session text.ID) (value text.Random) {
	rand.Read(value[:])
	v.Keep(session, value)
	return value
}

// Keep is for a value that another part of the device has made.
func (v *Values) Keep(session text.ID, value text.Random) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.open == nil {
		v.open = map[text.ID]given{}
	}
	var oldest text.ID
	for id, g := range v.open {
		if now()-g.at >= valueLife {
			delete(v.open, id)
		} else if o, ok := v.open[oldest]; !ok || g.at < o.at {
			oldest = id
		}
	}
	if len(v.open) >= maxValues { // the server asks too much. Whoever came last goes on
		delete(v.open, oldest)
	}
	v.open[session] = given{value, now()}
}

// Take gives the value back once, and how old it is. The first ticket for a session uses it up,
// valid or not.
func (v *Values) Take(session text.ID) (value text.Random, age time.Duration, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	g, ok := v.open[session]
	delete(v.open, session)
	if age = now() - g.at; !ok || age >= valueLife {
		return value, 0, ErrValue
	}
	return g.value, age, nil
}

// Door is what a device knows of its server and of itself. Everything in it is checked.
type Door struct {
	Policy  attest.Policy // securitykey.Policy()
	Working papers.Working
	Self    text.ID // as in its certificate
	List    List
	Device  text.AccessDevice // from List.Device
	Targets []Target          // from List.Target: those that are reached through this device
}

// Opened is a session that may begin.
type Opened struct {
	Ticket papers.Ticket // for way.ToApp, which lets in only the app that the person has approved
	By     By
	Target *Target // the session is with this one. Nil: with the device itself
	// Left is how long it may last, by the device's own clock: the approved time runs from the
	// moment when the device gave its value, whatever the server says. An access for a limited time ends it, too.
	Left time.Duration
}

// Open decides about a ticket that the server has sent for a session, together with the person's
// approval, and those of the others whose yes it needs. Nothing else opens a device.
func (d Door) Open(values *Values, session text.ID, signed text.Signed, a papers.Approval, others ...papers.Approval) (o Opened, err error) {
	value, age, err := values.Take(session)
	if err != nil {
		return o, err
	}
	keys, err := text.Sum(d.Device.KeyAgent)
	if err != nil {
		return o, err
	}
	t, err := papers.OpenTicket(d.Working, signed)
	if err != nil {
		return o, err
	}
	if err = t.ForAgent(d.Self, keys, d.Device.Name, value); err != nil {
		return o, err
	}
	if t.Session != session {
		return o, fmt.Errorf("%w: the ticket names another session", ErrValue)
	}
	var target *Target
	if t.Target != nil {
		i := slices.IndexFunc(d.Targets, func(x Target) bool { return x.Stands.Entry == t.Target.Entry })
		if i < 0 {
			return o, ErrTarget
		}
		target = &d.Targets[i]
	}
	by, err := d.List.AllowsThrough(d.Policy, d.Device, target, t.TicketSession, a, others...)
	if err != nil {
		return o, err
	}
	left := time.Duration(t.Until-t.Asked)*time.Second - age
	if by.Until > 0 {
		left = min(left, time.Duration(int64(by.Until-d.List.clock()))*time.Second)
	}
	if o = (Opened{t, by, target, left}); o.Left <= 0 {
		return Opened{}, ErrLate
	}
	return o, nil
}
