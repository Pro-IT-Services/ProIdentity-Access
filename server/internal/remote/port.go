//go:build linux

package remote

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/link"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

// The calls behind the private port. The relay brings them, but it can't read them: here is
// the other end of a second link, in which app or device has proven itself once more.

func (c *Control) acceptLinks(l *net.UnixListener) {
	for {
		conn, err := l.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		user, err := local.User(conn)
		c.mu.Lock()
		ours := err == nil && c.relay.user >= 0 && user == c.relay.user
		c.mu.Unlock()
		if !ours {
			conn.Close()
			continue
		}
		c.work.Go("link", func() { c.serveLink(conn) })
	}
}

func (c *Control) serveLink(raw *net.UnixConn) {
	defer raw.Close()
	k := c.working()
	if k == nil {
		return
	}
	conn, err := link.Server(context.Background(), raw, k.control, func(who link.Identity) error {
		if _, ok := c.keysOf(who); !ok {
			return errors.New("nobody known")
		}
		return nil
	})
	if err != nil {
		return
	}
	defer conn.Close()
	// Its certificates are ours, but only these keys were compared or belong to a sign-in.
	if keys, ok := c.keysOf(conn.Peer); !ok || keys != conn.Keys {
		return
	}
	c.mu.Lock()
	if !c.on() {
		c.mu.Unlock()
		return
	}
	c.links[raw] = conn.Peer.ID
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.links, raw)
	}()
	way.Serve(conn, byItself(afterwards(c.calls(conn.Peer))))
}

func (c *Control) keysOf(who link.Identity) (text.Pair, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return text.Pair{}, false
	}
	if who.Role == link.Agent {
		if d := c.deviceOf(who.ID); d != nil {
			return d.keys.Keys, true
		}
	}
	if who.Role == link.App {
		if i := slices.IndexFunc(c.setup.Apps, func(a app) bool { return a.ID == who.ID }); i >= 0 {
			return c.setup.Apps[i].Keys, true
		}
	}
	return text.Pair{}, false
}

// calls has only those of this role. That somebody was let in isn't a permission: every call
// asks again.
func (c *Control) calls(who link.Identity) http.Handler {
	m := http.NewServeMux()
	if who.Role == link.App {
		type call func(http.ResponseWriter, *http.Request, app, person)
		for need, calls := range map[string]map[string]call{
			mayUse: {
				"GET /v1/app/devices":                 c.devices,
				"GET /v1/app/access":                  c.getAccess,
				"POST /v1/app/access":                 c.postStep,
				"POST /v1/app/keys/ask":               c.askKey,
				"POST /v1/app/keys":                   c.postKey,
				"POST /v1/app/computers":              c.inviteComputer,
				"POST /v1/app/codes/ask":              c.askCodes,
				"POST /v1/app/codes":                  c.takeCodes,
				"POST /v1/app/phones":                 c.addPhone,
				"GET /v1/app/phones":                  c.phoneAnswer(newPhone),
				"POST /v1/app/access/phone":           c.askStep, // the signed list says whose phone may confirm it
				"GET /v1/app/access/phone":            c.phoneAnswer(aStep),
				"POST /v1/app/sessions":               c.newSession, // these three ask for the right on the device
				"POST /v1/app/sessions/{id}/approval": c.approve,
				"POST /v1/app/sessions/{id}/phone":    c.askSession,
				"GET /v1/app/sessions/{id}/approval":  c.howItStands,
				"GET /v1/app/sessions":                c.appRunning,
				"POST /v1/app/sessions/{id}/end":      c.appEnd,
				"POST /v1/app/sessions/{id}/scan":     c.scan,    // for a session with the right to copy
				"GET /v1/app/asks":                    c.getAsks, // everybody has only the own ones, without the right to confirm
				"POST /v1/app/asks":                   c.askLimited,
				"POST /v1/app/asks/{id}/refuse":       c.refuseAsk,
				// These ask whether the connection needs this person's yes. Without that nobody hears that it waits.
				"POST /v1/app/sessions/{id}/agree":       c.agree,
				"POST /v1/app/sessions/{id}/agree/phone": c.agreeOnPhone,
				"GET /v1/app/sessions/{id}/agree":        c.agreed,
				"POST /v1/app/sessions/{id}/refuse":      c.disagree,

				// What the app asks on 443 before there is a link. Then it needs the web address no more.
				"GET /v1/app/status":       signedIn(c.webStatus),
				"POST /v1/app/certificate": signedIn(c.appCertificate),
				"GET /v1/app/own":          signedIn(c.own),
				"GET /v1/app/release":      func(w http.ResponseWriter, r *http.Request, _ app, _ person) { c.agentRelease(w, r) },
				"GET /v1/app/program":      func(w http.ResponseWriter, r *http.Request, _ app, _ person) { c.giveOut(w, r, r.FormValue("system")) },
			},
			mayConfirm: {
				"GET /v1/app/alerts": c.getAlerts,

				"GET /v1/app/people":                c.getPeople,
				"POST /v1/app/people/{id}/invite":   c.invite,
				"POST /v1/app/joins":                c.appJoin,
				"GET /v1/app/waiting":               c.waitingDevices,
				"GET /v1/app/installers":            c.appInstallers,
				"POST /v1/app/installers":           c.appNewInstaller,
				"POST /v1/app/installers/{id}/stop": c.appStopInstaller,
				"GET /v1/app/scanners":              c.appScanners,
				"GET /v1/app/updates":               c.appUpdates,
				"POST /v1/app/updates":              c.appSetUpdates,
				"POST /v1/app/permit":               c.takePermit,
				"GET /v1/app/outside":               c.appOutside,
				"POST /v1/app/outside":              c.letOutside,
				"POST /v1/app/targets/{id}/look":    c.askLook,
				"POST /v1/app/targets/{id}/found":   c.takeFound,
			},
			maySeeRecordings: {
				"GET /v1/app/recordings":                 c.appRecordings,
				"POST /v1/app/recordings/ask":            c.askRecording,
				"POST /v1/app/recordings/open":           c.openRecording,
				"GET /v1/app/recordings/{session}":       c.recordingPieces,
				"GET /v1/app/recordings/{session}/index": c.recordingIndex,
			},
		} {
			for pattern, f := range calls {
				m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
					if a, p, err := c.may(who.ID); err != nil {
						refusePerson(w, err)
					} else if err := c.fits(need, a, p); err != nil {
						refuseWith(w, err)
					} else {
						f(w, r, a, p)
					}
				})
			}
		}
		return m
	}
	for call, f := range map[string]func(http.ResponseWriter, *http.Request, *device){
		"GET /v1/agent/events":                         c.events,
		"POST /v1/agent/hostkeys":                      c.hostKeys,
		"POST /v1/agent/value":                         c.value,
		"POST /v1/agent/session":                       c.goOn,
		"POST /v1/agent/files":                         c.copying,
		"POST /v1/agent/look":                          c.looked,
		"POST /v1/agent/scan/report":                   c.scanReport, // these three only from a scanner
		"GET /v1/agent/signatures":                     c.agentSignatures,
		"GET /v1/agent/signatures/{name}":              c.agentSignature,
		"POST /v1/agent/can":                           c.says,
		"GET /v1/agent/access":                         c.deviceAccess,
		"POST /v1/agent/access":                        c.takeProof,
		"POST /v1/agent/sessions":                      c.deviceSessions,
		"POST /v1/agent/seen":                          c.deviceSeen,
		"POST /v1/agent/recordings":                    c.beginRecording,
		"POST /v1/agent/recordings/{session}/{number}": c.addPiece,
		// What it asks on 443 without a link, signed in the same way (door.go).
		"POST /v1/agent/ask":    c.ask,
		"GET /v1/agent/program": func(w http.ResponseWriter, r *http.Request, _ *device) { c.giveOut(w, r, r.FormValue("system")) },
	} {
		m.HandleFunc(call, func(w http.ResponseWriter, r *http.Request) {
			c.mu.Lock()
			var d *device
			if c.on() {
				d = c.deviceOf(who.ID)
				if d == nil && call == "GET /v1/agent/access" { // a removed one reads the step that says so
					d = c.device(func(d *device) bool { return d.ID == who.ID && d.State == removed })
				}
			}
			c.mu.Unlock()
			if d == nil {
				refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this device isn't accepted"))
				return
			}
			f(w, r, d)
		})
	}
	return m
}

// signedIn is for calls that an app makes on 443, too. Over its link it is somebody by its certificate, and the sign-in behind that one was looked at
// just now (may).
func signedIn(f func(http.ResponseWriter, *http.Request, remotehook.Caller)) func(http.ResponseWriter, *http.Request, app, person) {
	return func(w http.ResponseWriter, r *http.Request, a app, p person) {
		r.RemoteAddr = a.Address
		f(w, r, remotehook.Caller{Person: a.Person, Username: p.Username, Admin: p.Admin, TokenVersion: a.TokenVersion, Session: a.Session, Until: a.Until, SignedInOn: a.Installation, Installation: a.Installation})
	}
}

// What a call needs. Everything else about a session or a step is decided where it happens.
const (
	mayUse           = "use remote management"
	mayConfirm       = "confirm changes"
	maySeeRecordings = "see recordings"
)

// fits asks the newest signed list. Being an administrator is enough only for the page itself.
func (c *Control) fits(need string, a app, p person) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	s := c.standing(a.Person, p)
	if ok := map[string]bool{mayUse: s.use, mayConfirm: s.use && s.manages, maySeeRecordings: s.use && s.recordings}[need]; !ok {
		return &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this person may not " + need}
	}
	if need == maySeeRecordings {
		return c.older(false)
	}
	return nil
}

func (c *Control) appEnd(w http.ResponseWriter, r *http.Request, a app, p person) {
	c.mu.Lock()
	s := c.standing(a.Person, p)
	c.mu.Unlock()
	c.endSession(w, r.PathValue("id"), store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer}, s.manages || s.admin)
}

// appRunning are all connections for those who manage access. Everybody else sees the own ones,
// and those that this person may watch. A full admin has all of them in the panel.
func (c *Control) appRunning(w http.ResponseWriter, _ *http.Request, a app, p person) {
	list := c.running()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.standing(a.Person, p).manages {
		list = slices.DeleteFunc(list, func(r papers.Running) bool {
			d, t := c.at(r.Agent)
			return r.Person != a.Person && (d == nil || !c.can(a.Person, p, d, t, text.SessionWatch))
		})
		if c.list != nil && c.list.Settings.Quiet { // two people have decided that nobody is told
			for i := range list {
				list[i].Watchers = []string{}
			}
		}
	}
	reply(w, list)
}

// may looks up an app and its person, now.
func (c *Control) may(id text.ID) (app, person, error) {
	c.mu.Lock()
	i := -1
	var a app
	if c.on() {
		if i = slices.IndexFunc(c.setup.Apps, func(a app) bool { return a.ID == id }); i >= 0 {
			a = c.setup.Apps[i]
		}
	}
	c.mu.Unlock()
	if i < 0 {
		return a, person{}, errNotAllowed
	}
	p, err := c.people.person(a.signIn)
	return a, p, err
}

// devices are those that this person's app may hear of (shows), and with nothing but what the app checks those that it needs for another
// reason (papers.Device). The app reads the rights from the list.
func (c *Control) devices(w http.ResponseWriter, _ *http.Request, a app, p person) {
	list := []papers.Device{}
	c.mu.Lock()
	if c.on() {
		shows, recordings, reaches := c.shows(a.Person, p), c.standing(a.Person, p).recordings, map[*device]bool{}
		outside := c.outsideNow()
		for _, x := range c.access.targets {
			d, t := c.at(x.ID)
			if d == nil || !shows(d, t) && !recordings {
				continue
			}
			v := papers.Device{ID: t.ID, Name: t.Name, Connected: d.events != nil, Entry: c.access.Entries[name(t.Stands.Keys)], Through: d.ID}
			if reaches[d] = true; shows(d, t) {
				v.LastSeen, v.Found, v.Rules = d.LastSeen, c.access.found(t.Stands.Keys), d.Rules
			}
			list = append(list, v)
		}
		for _, d := range c.setup.Agents {
			if d.State == accepted && !shows(d, nil) && (recordings || reaches[d]) {
				list = append(list, papers.Device{ID: d.ID, Name: d.Name, System: d.System, Connected: d.events != nil, Entry: c.access.Entries[name(d.sum)]})
			}
			if shows(d, nil) {
				agent := c.agents.Devices[name(d.sum)]
				if agent == nil {
					agent = &runsNow{}
				}
				shut := uint16(0)
				if d.events == nil && !c.outside.On && time.Since(d.shutAt) < 5*time.Minute { // it says so again and again
					shut = c.setup.Port
				}
				list = append(list, papers.Device{ID: d.ID, Name: d.Name, Computer: d.Computer, System: d.System, Version: d.Version, Agent: agent.Version, Gone: agent.Gone,
					Connected: d.events != nil, LastSeen: d.LastSeen, Keys: d.Keys, Entry: c.access.Entries[name(d.sum)], Desktop: d.can.Desktop,
					Outside: d.events != nil && outside[d.ID], Way: d.way(outside), Blocked: d.isBlocked(), Shut: shut, Rules: d.Rules})
			}
		}
	}
	c.mu.Unlock()
	slices.SortFunc(list, func(a, b papers.Device) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	reply(w, list)
}

// stream is the open line to a device. While it is open, the device counts as connected.
type stream struct {
	list  chan papers.Event
	ended chan struct{}
	once  sync.Once
}

func (s *stream) stop() { s.once.Do(func() { close(s.ended) }) }

func (s *stream) send(e papers.Event) {
	select {
	case s.list <- e:
	default:
		s.stop() // it doesn't read
	}
}

func (c *Control) events(w http.ResponseWriter, r *http.Request, d *device) {
	s := &stream{list: make(chan papers.Event, 32), ended: make(chan struct{})}
	c.connected(d, s)
	defer c.disconnected(d, s)
	w = atOnce(w)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flush := http.NewResponseController(w)
	lines := json.NewEncoder(w)
	for {
		if flush.Flush() != nil {
			return
		}
		select {
		case e := <-s.list:
			// Also a device that was removed just now tells its people why their sessions end, and
			// reads the step that has removed it.
			if (e.Do == papers.DoEnd || e.Do == papers.DoAccess || c.is(d, accepted)) && lines.Encode(e) == nil {
				continue
			}
		case <-s.ended:
		case <-r.Context().Done():
		}
		return
	}
}

func (c *Control) is(d *device, state string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.on() && d.State == state
}

// connected puts a stream in the place of the one before.
func (c *Control) connected(d *device, s *stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d.events != nil {
		d.events.stop()
	}
	d.events, d.can, d.Rules, d.blockedAt = s, papers.Can{}, false, 0 // it says it anew over each link
	c.seen(d)
}

// says is what a device can do now. It is only for the button in the app and a clear answer: the device decides
// itself.
func (c *Control) says(w http.ResponseWriter, r *http.Request, d *device) {
	var can papers.Can
	if !body(w, r, &can) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d.can = can; d.Rules != can.Rules { // it stays while it is away, so that the app needn't guess then
		d.Rules = can.Rules
		c.seen(d)
	}
	w.WriteHeader(http.StatusNoContent)
}

// way is how a device is connected now, for a word on the page. Whether it is outside, the tunnel says, and the rest only the device itself.
func (d *device) way(outside map[text.ID]bool) string {
	switch {
	case d.events == nil:
		return ""
	case outside[d.ID]:
		return papers.WayOutside
	case d.can.Way == papers.WayLocal, d.can.Way == papers.WayVPN:
		return d.can.Way
	}
	return ""
}

func (c *Control) disconnected(d *device, s *stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d.events == s {
		d.events, d.can = nil, papers.Can{}
		c.seen(d)
	}
}

func (c *Control) seen(d *device) {
	d.LastSeen = time.Now().Unix()
	if err := c.save(); err != nil {
		log.Printf("ERROR: remote management: %v", err) // nothing hangs on this time
	}
}
