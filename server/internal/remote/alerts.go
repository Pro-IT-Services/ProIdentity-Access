//go:build linux

package remote

import (
	"cmp"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Alerts are what everybody who may confirm changes has to know. Each one is a line of the log of one of these
// kinds, so there is one place for all of them, and nobody can switch them off. The app also reads what people and
// devices have signed, so that it doesn't hang on this server's word.

// titles are those of the messages. Without the last two these are the alerts.
var titles = map[string]string{
	papers.AlertChanged:   "Rights, keys or devices have changed",
	papers.AlertWaits:     "A change waits to be confirmed",
	papers.AlertRefused:   "A change was refused",
	papers.AlertAlone:     "A critical device was opened without others",
	papers.AlertRecording: "Something of a connection wasn't recorded",
	papers.AlertOlder:     "A device knows newer rights than the server",
	papers.AlertPhone:     "Requests to a phone are paused",
	papers.AlertReset:     "A new phone after a reset of the account",
	papers.AlertCleared:   "Recordings were deleted, because space was short",
	papers.AlertFull:      "The server has no space for recordings",
	papers.AlertBack:      "A new version of the agent didn't work on a computer",
	papers.AlertStopped:   "The new version of the agent isn't given out any further",
	papers.AlertAgents:    "This server has no agent that it could give out",
	papers.AlertSwitched:  "Remote management was switched on",
	papers.AlertOff:       "Remote management was switched off",
	papers.AlertOutside:   "Computers outside can connect now",
	papers.AlertPermit:    "The permit of this server ends",
	papers.AlertCodes:     "Somebody has typed several wrong codes",
	papers.AlertNewCodes:  "The codes of somebody come from a new phone",
	papers.AlertThreat:    "A threat was found in a copied file",
	papers.AlertScanner:   "The check of copied files doesn't work as it should",
	papers.AlertNobody:    "Nobody is left who could agree to a connection",
	criticalAsked:         "Somebody asks you to agree to a connection",
	limitedAsked:          "Somebody asks for access for a limited time",
}

var alertKinds = slices.DeleteFunc(slices.Sorted(maps.Keys(titles)), func(kind string) bool { return kind == criticalAsked || kind == limitedAsked })

const (
	keepAlerts = 90 * 24 * time.Hour
	mostAlerts = 500 // in one answer
)

// write puts a line into the log, and tells everybody who has to know of it. The caller doesn't hold c.mu.
func (c *Control) write(e store.Event) error {
	if err := c.people.add(e); err != nil {
		return err
	}
	title := titles[e.Kind]
	if title == "" || c.tell == nil {
		return nil
	}
	c.mu.Lock()
	var people []string
	if c.list != nil {
		id, _ := text.ParseID(e.Session)
		for _, p := range c.list.People {
			tells := p.Manages && !(p.ID == e.Person && !slices.Contains(alertKinds, e.Kind)) // nobody is asked for a yes to himself
			if s := c.sessions[id]; e.Kind == criticalAsked {
				tells = s != nil && c.mayAgree(*c.list, p.ID, s)
			}
			if tells {
				people = append(people, p.ID)
			}
		}
	}
	c.mu.Unlock()
	if e.Kind == criticalAsked || e.Kind == limitedAsked {
		title += fmt.Sprintf(": %s, %s", e.Username, e.Device)
	}
	var lines []string
	for _, l := range [][2]string{{"What", e.Detail}, {"Who", e.Username}, {"From computer", e.Computer}, {"Device", e.Device}, {"Time", time.Unix(e.At, 0).UTC().Format("2006-01-02 15:04 UTC")}} {
		if l[1] != "" {
			lines = append(lines, l[0]+": "+l[1])
		}
	}
	if err := c.tell(title, append(lines, "See the Access app, page Remote management."), people); err != nil {
		log.Printf("ERROR: remote management: a message to those who manage access: %v", err)
	}
	return nil
}

func (c *Control) getAlerts(w http.ResponseWriter, r *http.Request, _ app, _ person) {
	after, err := strconv.ParseInt(cmp.Or(r.FormValue("after"), "0"), 10, 64)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	list, err := c.people.alerts(after)
	if err != nil {
		refusePerson(w, err)
		return
	}
	reply(w, papers.Alerts{Alerts: list, Sessions: c.signedSessions()})
}

// panelAlerts are those that this full admin hasn't seen yet.
func (c *Control) panelAlerts(w http.ResponseWriter, _ *http.Request, who remotehook.Caller) {
	seen, err := c.people.seen(who.Person)
	var list []papers.Alert
	if err == nil {
		list, err = c.people.alerts(seen)
	}
	if err != nil {
		refusePerson(w, err)
		return
	}
	reply(w, list)
}

func (c *Control) panelSeen(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	var line int64
	if !body(w, r, &line) {
		return
	}
	if err := c.people.see(who.Person, line); err != nil {
		refusePerson(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// notRecorded finds connections in a device's new signed list of which something couldn't be recorded, and that weren't in
// the one before. It is one alert however many there are: a hacked device could name thousands.
func (c *Control) notRecorded(d *device, before, now text.RecordingSessions) {
	n := 0
	var e store.Event
	for _, s := range now.Sessions {
		if !s.Failed || slices.ContainsFunc(before.Sessions, func(o text.RecordedSession) bool { return o.Session == s.Session && o.Failed }) {
			continue
		}
		n++
		if x, ok := c.recordings.about(s.Session); ok && x.Agent == d.ID { // a hacked device could name that of another one
			e = store.Event{Person: x.Person, Username: x.Username, Computer: x.Computer, Device: x.Device, Through: x.Through, Session: x.Session.String()}
		}
	}
	if n == 0 || !c.limits.ok("failed "+d.ID.String(), 10, time.Hour) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e.Kind, e.Agent, e.Device, e.Detail = papers.AlertRecording, d.ID.String(), cmp.Or(e.Device, d.Name), "something of this connection couldn't be recorded"
	if n > 1 {
		e.Detail = fmt.Sprintf("something of %d connections couldn't be recorded", n)
	}
	c.note(e)
}
