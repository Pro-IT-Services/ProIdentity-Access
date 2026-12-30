//go:build linux

package remote

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// The log, and the calls of the panel.

// The kinds of its lines (docs/internal/first-terminal.md).
const (
	sessionBegin        = "session.begin"
	sessionEnd          = "session.end"
	sessionEndedBy      = "session.ended-by"
	sessionHidden       = "session.hidden"
	watchBegin          = "watch.begin"
	watchEnd            = "watch.end"
	filesCopied         = "files.copied"
	recordingOpened     = "recording.opened"
	recordingIncomplete = "recording.incomplete"
	recordingFull       = papers.AlertFull
	recordingDeleted    = "recording.deleted"
	sessionApproved     = "session.approved"
	accessChanged       = papers.AlertChanged
	criticalAsked       = "critical.asked" // others have to agree to a connection
	criticalAgreed      = "critical.agreed"
	criticalRefused     = "critical.refused"
	limitedAsked        = "limited.asked" // for access for a limited time
	limitedRefused      = "limited.refused"
	keyWaits            = "key.waits"
	phoneWaiting        = "phone.waits"
	rootTyped           = "access.root" // the code of the second person's key, by root on the server
	phoneDenied         = "phone.denied"
	phoneNoAnswer       = "phone.no-answer"
	personInvited       = "person.invited"
	setupDone           = "setup.done"
	deviceCopied        = "device.copied"
	deviceGone          = "device.gone" // somebody has taken the agent away at the computer
	installerMade       = "installer.made"
	installerStopped    = "installer.stopped"
	updatesNow          = "update.now" // somebody has given the new version to all
	outsideOff          = "outside.off"
	scannerMade         = "scanner.made" // one on this machine
	permitNew           = "permit.new" // somebody has put the free permit of this server here
	serverStart         = "server.start"
)

// record writes a line before something happens. If it can't be written, it mustn't happen. The caller doesn't hold c.mu.
func (c *Control) record(e store.Event) error {
	e.At = time.Now().Unix()
	if err := c.write(e); err != nil {
		log.Printf("ERROR: remote management: the log can't be written: %v", err)
		return &refusal{http.StatusServiceUnavailable, papers.CodeOff, "this can't be logged now, so it doesn't happen"}
	}
	return nil
}

// note writes a line about something that has happened. It never waits for the database, so it
// may be called with c.mu held.
func (c *Control) note(e store.Event) {
	e.At = time.Now().Unix()
	select {
	case c.notes <- e:
	default:
		log.Printf("ERROR: remote management: too many lines for the log, this one is only here: %+v", e)
	}
}

func (c *Control) writeNotes() {
	for e := range c.notes {
		for err := c.write(e); err != nil; err = c.write(e) {
			log.Printf("ERROR: remote management: the log can't be written: %v", err)
			time.Sleep(10 * time.Second)
		}
	}
}

// line begins one about a session.
func (s *session) line(kind string, id text.ID) store.Event {
	return store.Event{Kind: kind, Person: s.app.Person, Username: s.person.Username, Computer: s.person.Computer,
		Agent: s.where().String(), Device: s.name, Through: s.through, Session: id.String()}
}

func (c *Control) panelRoutes(signedIn chi.Router, who func(*http.Request) remotehook.Caller) {
	admin := func(f func(http.ResponseWriter, *http.Request, remotehook.Caller)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch p := who(r); {
			case c.working() == nil:
				refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
			case !p.Admin:
				refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("only full admins may see this"))
			default:
				f(w, r, p)
			}
		}
	}
	// These are there while it is off, too: here somebody switches it on.
	always := func(f func(http.ResponseWriter, *http.Request, remotehook.Caller)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if p := who(r); !p.Admin {
				refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("only full admins may do this"))
			} else {
				f(w, r, p)
			}
		}
	}
	signedIn.Get("/remote/switch", always(c.getSwitch))
	signedIn.Post("/remote/switch/on", always(c.postOn))
	signedIn.Post("/remote/switch/off", always(c.postOff))
	signedIn.Post("/remote/switch/outside", admin(c.postOutside))
	signedIn.Get("/remote/installers", admin(c.panelInstallers))
	signedIn.Post("/remote/installers", admin(c.panelNewInstaller))
	signedIn.Post("/remote/installers/{id}/stop", admin(c.panelStopInstaller))
	signedIn.Get("/remote/installers/{id}/windows", admin(c.panelWindows))
	signedIn.Get("/remote/scanner", admin(c.getScannerHere))
	signedIn.Post("/remote/scanner", admin(c.postScannerHere))
	signedIn.Get("/remote/updates", admin(c.panelUpdates))
	signedIn.Post("/remote/updates", admin(c.panelSetUpdates))
	signedIn.Get("/remote/sessions", admin(func(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) { reply(w, c.running()) }))
	signedIn.Post("/remote/sessions/{id}/end", admin(func(w http.ResponseWriter, r *http.Request, p remotehook.Caller) {
		c.endSession(w, chi.URLParam(r, "id"), store.Event{Person: p.Person, Username: p.Username}, true)
	}))
	signedIn.Get("/remote/devices", admin(func(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) { reply(w, c.panelDevices()) }))
	signedIn.Post("/remote/joins", admin(c.panelJoin))
	signedIn.Get("/remote/rights", admin(func(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) { reply(w, c.panelRights()) }))
	signedIn.Get("/remote/phones", admin(func(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) {
		state, err := c.tryKey(true)
		if err != nil {
			refuseWith(w, err)
			return
		}
		reply(w, papers.PanelPhones{State: state})
	}))
	signedIn.Get("/remote/recordings", admin(func(w http.ResponseWriter, _ *http.Request, _ remotehook.Caller) {
		list := c.panelRecordings()
		for i := range list {
			list[i].Keys, list[i].Shows = nil, nil // the panel never shows a key
		}
		reply(w, list)
	}))
	signedIn.Get("/remote/alerts", admin(c.panelAlerts))
	signedIn.Post("/remote/alerts/seen", admin(c.panelSeen))
	signedIn.Get("/remote/events", admin(func(w http.ResponseWriter, r *http.Request, _ remotehook.Caller) {
		before, _ := strconv.ParseInt(r.FormValue("before"), 10, 64)
		list, err := c.people.events(max(before, 0), 100)
		if err != nil {
			log.Printf("ERROR: remote management: %v", err)
			refuse(w, http.StatusServiceUnavailable, papers.CodeOff, errors.New("the server's database doesn't answer"))
			return
		}
		reply(w, list)
	}))
}
