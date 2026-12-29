package papers

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"proidentity/remote/link"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// TicketAge is how long a ticket opens something, and how long an agent remembers the
// one-time value for it.
const TicketAge = 60 * time.Second

var kinds = []string{text.SessionTerminal, text.SessionWatch, text.SessionScreen, text.SessionScreenView, text.SessionWeb, text.SessionDesktop, text.SessionVNC, text.SessionScan}

// through are the kinds that a device without a program of ours can have. A web page and VNC has only such a one.
var through = []string{text.SessionWeb, text.SessionTerminal, text.SessionWatch, text.SessionDesktop, text.SessionVNC}

// Ticket allows one app one session with one device.
type Ticket struct {
	text.TicketSession
	Signed text.Signed
}

// OpenTicket checks what relay, app and agent check alike. Each of them has further checks
// of its own: Fresh, ForApp and ForAgent.
func OpenTicket(w Working, s text.Signed) (t Ticket, err error) {
	t.Signed = s
	if t.TicketSession, err = sign.Open[text.TicketSession](w.List.Tickets, s); err != nil {
		return t, err
	}
	switch {
	case t.MainKey != w.MainKey:
		return t, errors.New("ticket: of another main key")
	case t.List < w.List.Number:
		return t, errors.New("ticket: made with older working keys than the known ones")
	case !slices.Contains(kinds, t.Kind) || (t.Kind == text.SessionWatch) != (t.Watched != nil) || (t.Kind == text.SessionScan) != (t.For != nil):
		return t, fmt.Errorf("ticket: unknown kind of session %q", t.Kind)
	case t.Target == nil && (t.Kind == text.SessionWeb || t.Kind == text.SessionVNC), t.Target != nil && !slices.Contains(through, t.Kind):
		return t, fmt.Errorf("ticket: the device can't have a session of the kind %q", t.Kind)
	}
	return t, CheckAbilities(t.Kind, t.Target != nil, t.Abilities)
}

// TicketThen opens a ticket of an earlier time: a recording has it in it. Only the working keys that it names count,
// and the main key has signed them.
func (s Server) TicketThen(signed text.Signed) (text.TicketSession, error) {
	known := Known{MainKey: s.MainKey}
	for _, paper := range s.Papers {
		p, after, err := known.Accept(paper)
		if err != nil {
			return text.TicketSession{}, err
		}
		known = after
		if list, ok := p.(text.PaperWorkingKeys); ok {
			if t, err := OpenTicket(Working{MainKey: list.MainKey, List: list}, signed); err == nil && t.List == list.Number {
				return t.TicketSession, nil
			}
		}
	}
	return text.TicketSession{}, errors.New("ticket: this server's working keys haven't signed it")
}

// CheckAbilities refuses what doesn't belong to this kind of session, what nobody knows, and
// another order: whoever approves and whoever checks must write the same text. through: the session is with a device
// without a program of ours.
func CheckAbilities(kind string, through bool, list []string) error {
	known := []string{text.AbilityCopyTo, text.AbilityCopyFrom}
	if kind != text.SessionDesktop && (through || kind != text.SessionTerminal && kind != text.SessionScreen) {
		known = nil
	}
	for _, a := range list {
		i := slices.Index(known, a)
		if i < 0 {
			return fmt.Errorf("a session of the kind %q can't have the ability %q", kind, a)
		}
		known = known[i+1:]
	}
	return nil
}

// InApp says whether the app has made the recording of such a session. Then it is always marked "recorded in
// the admin's app". through: with a device without a program of ours.
func InApp(kind string, through bool) bool {
	return through && (kind == text.SessionWeb || kind == text.SessionDesktop || kind == text.SessionVNC)
}

// Fresh is for the relay, which has the same clock as Control. App and agent may have
// another time, so the agent relies on its one-time value.
func (t Ticket) Fresh(now time.Time) error {
	if age := now.Sub(time.Unix(int64(t.Made), 0)); age < -time.Second || age > TicketAge {
		return errors.New("ticket: too old")
	}
	return nil
}

// Names reports whether somebody is one of the two sides.
func (t Ticket) Names(who link.Identity) bool {
	return who == link.Identity{Role: link.App, ID: t.App} || who == link.Identity{Role: link.Agent, ID: t.Agent}
}

// ForApp checks the ticket that an app got for its question. keys are the device's as this
// app has remembered them. So a hacked server can't put another device in its place.
func (t Ticket) ForApp(app text.ID, agent text.ID, keys text.KeyAgent) error {
	sum, err := text.Sum(keys)
	if err != nil {
		return err
	}
	if t.App != app || t.Agent != agent || t.AgentKeys != sum || keys.MainKey != t.MainKey {
		return errors.New("ticket: for another app or another device")
	}
	return nil
}

// ForAgent checks the ticket against what the agent has stored itself: its ID, its keys hash
// and its confirmed name. value is the one-time value it has given for this session; the
// caller forgets it with the first ticket, valid or not.
func (t Ticket) ForAgent(agent text.ID, keys text.Hash, name string, value text.Random) error {
	if t.Agent != agent || t.AgentKeys != keys || t.Device != name || t.AgentValue != value {
		return errors.New("ticket: for another device, or used before")
	}
	return nil
}
