//go:build linux

package remote

import (
	"bytes"
	"cmp"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/papers"
	"proidentity/remote/serverid"
	"proidentity/remote/text"
)

// With a free permit nobody is warned of this server, and its installers may use a domain. Without one they carry only its local addresses (door.go). Every device and every app judges it itself (package
// serverid). This server only keeps it, brings it along, and says in time that it ends.

const filePermit = "permit"

type permit struct {
	Signed *text.Signed `json:"signed,omitempty"` // text.PermitServer
	Told   uint64       `json:"told,omitempty"`   // when everybody has heard last that it ends
	Until  uint64       `json:"until,omitempty"`  // as it says itself
}

// permitKey is replaced in tests.
var permitKey = serverid.PermitKey

// agentServer says who this server is to whoever has the code of its main key. Everybody else hears that it is off.
func (c *Control) agentServer(w http.ResponseWriter, r *http.Request) {
	k := c.working()
	if k == nil || !papers.AsksFor(r.FormValue("key"), k.server.MainKey) {
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reply(w, papers.AgentServer{Server: k.server, Permit: c.permit.Signed})
}

// takePermit keeps a permit that fits to this server. The app has checked the same before, with the main key that it knows itself.
func (c *Control) takePermit(w http.ResponseWriter, r *http.Request, a app, p person) {
	k := c.working()
	var s text.Signed
	if k == nil || !body(w, r, &s) {
		return
	}
	x, err := serverid.Fits(permitKey(), s, k.MainKey, k.List.Number, time.Now())
	c.mu.Lock()
	if have := c.permit.Signed; err == nil && have != nil && serverid.Newer(permitKey(), []text.Fingerprint{k.MainKey}, have, &s) == have && !bytes.Equal(have.Text, s.Text) {
		err = serverid.Older // no device would take it
	}
	c.mu.Unlock()
	if err != nil {
		refuse(w, http.StatusConflict, papers.CodePermit, err)
		return
	}
	if err := c.record(store.Event{Kind: permitNew, Person: a.Person, Username: p.Username, Computer: p.Computer,
		Detail: fmt.Sprintf("this server has a permit for %s, %s, until %s", x.Organisation, cmp.Or(deref(x.Domain), "without a domain"), date(x.Until))}); err != nil {
		refuseWith(w, err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := permit{Signed: &s, Until: x.Until}
	if err := c.store(filePermit, next); err != nil {
		log.Printf("ERROR: remote management: %v", err)
		refuse(w, http.StatusServiceUnavailable, papers.CodeStorage, err)
		return
	}
	c.permit = next
	for _, d := range c.setup.Agents {
		if d.State == accepted && d.events != nil {
			d.events.send(papers.Event{Do: papers.DoAccess})
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// mayGo is the rule for each address that this server puts into an installer or a line, or gives to computers outside. It is the one of the
// agents (serverid.MayGo), which refuse everything else themselves. The caller holds c.mu.
func (c *Control) mayGo(host string) error {
	var p *text.PermitServer
	if k := c.keys; k != nil {
		p, _ = serverid.Judge(permitKey(), serverid.Server{MainKeys: []text.Fingerprint{k.MainKey}, List: k.List.Number, Permit: c.permit.Signed}, time.Now())
	}
	switch err := serverid.MayGo(host, p); err {
	case nil:
		return nil
	case serverid.BadAddress:
		return invalid("%q isn't a usual name or IP address", host)
	default:
		return &refusal{http.StatusConflict, papers.CodeNeedsPermit, "For a domain you need a free permit. Ask for it in the Access app, page Remote management, or use the IP address of the server"}
	}
}

func (c *Control) mayGoTo(address string) error {
	u, err := url.Parse(address)
	if err != nil {
		return invalid("%q isn't an address", address)
	}
	return c.mayGo(u.Hostname())
}

func date(unix uint64) string { return time.Unix(int64(unix), 0).UTC().Format("2 January 2006") }

// permitEnds is asked every hour.
func (c *Control) permitEnds(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next, at := c.permit, uint64(now.Unix())
	if !c.on() || next.Signed == nil || !serverid.AlertDue(next.Until, next.Told, at) {
		return
	}
	next.Told = at
	if err := c.store(filePermit, next); err != nil {
		log.Printf("ERROR: remote management: %v", err) // the next hour tries again
		return
	}
	c.permit = next
	what := "the permit of this server ends on " + date(next.Until)
	if at >= next.Until {
		what = "the permit of this server has ended on " + date(next.Until)
	}
	c.note(store.Event{Kind: papers.AlertPermit, Detail: what + ". From 30 days after that on people at your computers see a warning at every connection over a VPN or from outside. Ask for a new permit in the Access app, page Remote management. It is free"})
}

func (p *permit) load(folder string) { load(folder, filePermit, p) }
