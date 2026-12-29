//go:build linux

package remote

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/tunnel"
)

// Computers and apps outside the company's network. One that doesn't reach the private port comes through the tunnel (package tunnel).
// Its port is the only one of remote management that the internet reaches, and it is open only while somebody wants it: since the first
// installer for computers outside, or since a full admin has switched it on. On a server that has only a public IP address everybody comes
// through it, or over the VPN.

const (
	fileOutside = "outside"
	mostOutside = 1000 // places. Then a new one takes that of the computer or app that nobody has seen for the longest time
)

// outside is that file.
type outside struct {
	On      bool            `json:"on"`
	Address string          `json:"address,omitempty"` // where the computers find the port: what the router forwards
	Places  []tunnel.Device `json:"places,omitempty"`
	Last    int64           `json:"last,omitempty"` // papers.Outside.Last
}

func (o *outside) load(folder string) { load(folder, fileOutside, o) }

// places are those of the computers that may come now, and of the apps as long as somebody is signed in there. A computer that was removed
// still reads the step that says so. Then the tunnel cuts it. Never nil, which would mean that the tunnel hasn't heard of any list yet. The
// caller holds c.mu.
func (c *Control) places() []tunnel.Device {
	may, list := map[text.ID]bool{}, []tunnel.Device{}
	for _, d := range c.setup.Agents {
		may[d.ID] = d.State == accepted || d.State == removed && d.events != nil
	}
	for _, a := range c.setup.Apps {
		may[a.ID] = time.Now().Unix() < a.Until
	}
	for _, p := range c.outside.Places {
		if may[p.ID] {
			list = append(list, p)
		}
	}
	return list
}

// place is that of a computer or an app with these keys. The first time it makes one. The caller holds c.mu.
func (c *Control) place(id text.ID, keys text.KeyAgent) (tunnel.Device, error) {
	p, next := tunnel.NewDevice(id, keys), c.outside
	next.Places = c.places()
	for _, o := range next.Places {
		if o.Public != p.Public {
			continue
		} else if o.ID == id {
			return o, nil
		} else if c.device(func(d *device) bool { return d.ID == o.ID }) != nil { // only an app goes for it
			return p, errTunnelKey
		}
	}
	next.Places = slices.DeleteFunc(next.Places, func(o tunnel.Device) bool { return o.ID == id || o.Public == p.Public }) // an app makes new keys each time
	if len(next.Places) >= mostOutside {
		seen := map[text.ID]int64{}
		for _, a := range c.setup.Apps {
			seen[a.ID] = a.Since
		}
		for _, o := range c.setup.Agents {
			if seen[o.ID] = o.LastSeen; o.events != nil {
				seen[o.ID] = time.Now().Unix()
			}
		}
		longest := slices.MinFunc(next.Places, func(a, b tunnel.Device) int { return cmp.Compare(seen[a.ID], seen[b.ID]) })
		next.Places = slices.DeleteFunc(next.Places, func(p tunnel.Device) bool { return p == longest })
	}
	next.Places = append(next.Places, p)
	if err := c.store(fileOutside, next); err != nil {
		return p, err
	}
	c.outside = next
	c.update() // the tunnel hears of it before the computer
	return p, nil
}

// deviceTunnel gives an accepted computer what it needs for the tunnel. While the relay isn't there, a computer inside doesn't reach it
// either, so nobody gets a place then.
func (c *Control) deviceTunnel(k *keys, q text.QuestionTunnel) (text.Labeled, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == q.Keys })
	answer := text.AnswerTunnel{AnswerHead: k.answer(q.QuestionHead, "not-outside")}
	switch {
	case d == nil:
		return nil, papers.ErrUnknownKeys
	case !tunnel.Proven(c.setup.Key.Private, d.keys.WireGuard, d.sum, q.Random, q.Proof):
		return nil, errTunnelKey
	case d.State != accepted:
		answer.Result = "not-accepted"
		return answer, nil
	case !c.tunnelRuns():
		if c.relayStands() { // and only this computer doesn't reach it
			d.shutAt = time.Now()
		}
		return answer, nil
	}
	if q.Blocked {
		if d.isBlocked() == 0 {
			d.blocked = time.Now().Unix()
		}
		d.blockedAt = time.Now().Unix()
		// A new place, because WireGuard lets nobody in who comes with an earlier time than the last one. So a computer whose clock was wrong and is right
		// again gets through at its next try.
		c.outside.Places = slices.DeleteFunc(slices.Clone(c.outside.Places), func(p tunnel.Device) bool { return p.ID == d.ID })
	}
	var err error
	answer.Result = "ok"
	answer.Tunnel, err = c.lead(k, d.ID, d.keys)
	return answer, err
}

// lead gives what somebody with these keys needs for the own place in the tunnel. The caller holds c.mu.
func (c *Control) lead(k *keys, id text.ID, keys text.KeyAgent) (*text.Tunnel, error) {
	p, err := c.place(id, keys)
	if err != nil {
		return nil, err
	}
	inner, err := netip.ParseAddrPort(c.setup.Key.Addr)
	if err != nil {
		return nil, err
	}
	return tunnel.Give(k.List.Control, keys, p, c.outside.Address, inner.Port())
}

// tunnelRuns: whoever doesn't reach the private port may come through the tunnel. While the relay isn't there, somebody inside doesn't
// reach it either, so nobody gets a place then. The caller holds c.mu.
func (c *Control) tunnelRuns() bool { return c.outside.On && c.closed() == "" && c.relayStands() }

// relayStands: it has the ports that it should have, which can be none on a server with only a public address. The caller holds c.mu.
func (c *Control) relayStands() bool {
	return c.relay.conn != nil && c.relay.hasKey && (len(c.relay.has) > 0 || len(c.wanted(&c.relay)) == 0)
}

// appTunnel is on port 443 as the question for a certificate, which comes before it: an app that doesn't reach the private port gets a
// place in the tunnel, while it is open for computers outside.
func (c *Control) appTunnel(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	k, in, _, s := c.appAsks(w, r, who, "tunnel")
	if k == nil {
		return
	}
	q, sum, err := papers.OpenAppTunnel(k.MainKey, s)
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
		return
	}
	c.renewed(who)
	a := text.AnswerTunnel{AnswerHead: text.AnswerHead{MainKey: k.MainKey, Keys: sum, Random: q.Random, Time: uint64(time.Now().Unix()), Result: "not-outside"}}
	c.mu.Lock()
	i := slices.IndexFunc(c.setup.Apps, func(o app) bool {
		return o.Person == in.Person && o.Installation == in.Installation && o.Keys == q.Public
	})
	taken := func(d *device) bool { return d.keys.WireGuard == q.WireGuard }
	if i < 0 || q.Person != in.Person || q.Installation != in.Installation || !tunnel.Proven(c.setup.Key.Private, q.WireGuard, sum, q.Random, q.Proof) || slices.ContainsFunc(c.setup.Agents, taken) {
		a.Result = "not-accepted" // also with a key for the tunnel that it doesn't have itself: that would take the place of a computer
	} else if c.tunnelRuns() {
		a.Result = "ok"
		a.Tunnel, err = c.lead(k, c.setup.Apps[i].ID, text.KeyAgent{MainKey: k.MainKey, Keys: q.Public, HPKE: q.HPKE, WireGuard: q.WireGuard})
	}
	c.mu.Unlock()
	if err != nil {
		refuse(w, http.StatusBadRequest, papers.CodeInvalid, err)
		return
	}
	c.sign(w, k, a)
}

// closed says why the port of the tunnel can't be open, for a person. The caller holds c.mu.
func (c *Control) closed() string {
	if c.host.Containers && c.wall.tunnel == 0 {
		return "Run on the server: sudo proidentity remote outside"
	}
	return c.wall.outside
}

// throughTunnel notes when somebody came through the tunnel, as it says itself. It is only for the page. The caller holds c.mu.
func (c *Control) throughTunnel(states []tunnel.DeviceState) {
	last := c.outside.Last
	for _, s := range states {
		last = max(last, min(s.Handshake.Unix(), time.Now().Unix()))
	}
	before := c.outside.Last
	if c.outside.Last = last; last-before > 3600 {
		if err := c.store(fileOutside, c.outside); err != nil {
			log.Printf("ERROR: remote management: %v", err)
		}
	}
}

// outsideNow are the computers that are connected through the tunnel. The caller holds c.mu.
func (c *Control) outsideNow() map[text.ID]bool {
	list := map[text.ID]bool{}
	for _, s := range c.tunnel.state.States {
		list[s.ID] = s.Conns > 0
	}
	return list
}

// aboutOutside is how it stands with them, for panel and app.
// panel is where the page was opened, or "" for the last time that somebody has changed something there.
func (c *Control) aboutOutside(panel string) papers.Outside {
	proposed := c.proposed(panel)
	c.mu.Lock()
	x := papers.Outside{On: c.outside.On && !c.off, Address: cmp.Or(c.outside.Address, proposed), Port: papers.TunnelPort, Last: c.outside.Last, Lacks: c.closed()}
	s := local.Socket{Net: "udp"}
	if c.setup != nil {
		x.Port = c.setup.TunnelPort
		if len(c.setup.Listen) > 0 {
			x.To = c.setup.Listen[0].String()
		}
		s.Addr = netip.AddrPortFrom(anyAddress(), x.Port)
	}
	docker, held := c.host.Containers, slices.Contains(c.tunnel.has, s)
	if docker {
		x.Port = cmp.Or(c.wall.tunnel, x.Port)
	}
	c.mu.Unlock()
	if x.Lacks == "" && !docker && !held && s.Valid() {
		fd, err := local.Open(s)
		if err != nil {
			x.Lacks = fmt.Sprintf("Another program on this machine uses the port %d, UDP. Stop that program", x.Port)
		} else {
			local.CloseAll([]int{fd})
		}
	}
	x.Ready = x.Lacks == ""
	return x
}

// proposed is the address of the VPN, which computers outside reach already, or that of the panel. If it is a domain and there is no
// permit for it, the public address behind it does as well.
func (c *Control) proposed(panel string) string {
	host := ""
	for _, s := range c.vpn.All() {
		host = cmp.Or(host, s.Server.Endpoint)
	}
	c.mu.Lock()
	if u, err := url.Parse(cmp.Or(panel, c.installers.Address)); host == "" && err == nil {
		host = u.Hostname()
	}
	port, may := cmp.Or(c.wall.tunnel, papers.TunnelPort), c.mayGo(host) == nil
	c.mu.Unlock()
	if host == "" {
		return ""
	}
	if !may {
		ctx, end := context.WithTimeout(context.Background(), 2*time.Second)
		defer end()
		list, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if i := slices.IndexFunc(list, fromInternet); i >= 0 {
			host = list[i].Unmap().String()
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// setOutside opens the port, changes the address, or closes the port. Off cuts everybody and forgets their secrets, so it is also the way
// out after an incident with the tunnel program.
func (c *Control) setOutside(s papers.SetOutside, by store.Event) error {
	if s.On {
		if err := s.Check(); err != nil {
			return invalid("%v", err)
		}
		if x := c.aboutOutside(""); !x.Ready {
			return notReady(x.Lacks)
		}
	}
	err := func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.setup == nil || s.On && (c.off || c.paused() != "") { // off works whatever else is wrong
			return &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
		}
		next := outside{Address: c.outside.Address}
		if s.On {
			host, _, _ := net.SplitHostPort(s.Address) // Check has read it
			if err := c.mayGo(host); err != nil {
				return err
			}
			next = c.outside
			next.On, next.Address = true, s.Address
		}
		if next.On == c.outside.On && next.Address == c.outside.Address {
			return nil
		}
		if err := c.store(fileOutside, next); err != nil {
			return err
		}
		switch {
		case !next.On:
			by.Kind, by.Detail = outsideOff, "computers outside can't connect any more, and the port is closed"
			if by.Username == "" {
				by.Detail += ", by root on the server"
			}
			c.note(by)
		case !c.outside.On:
			c.noteOpen(by, next.Address)
		}
		c.outside, c.wall.looked = next, time.Time{}
		c.update()
		return nil
	}()
	if err == nil {
		c.guardRelay(0) // no port without the rules
	}
	return err
}

func (c *Control) noteOpen(by store.Event, address string) {
	by.Kind, by.Detail = papers.AlertOutside, "the port for computers outside is open to the internet now. They find it at "+address
	c.note(by)
}

// --- the calls --------------------------------------------------------------------------------

func (c *Control) postOutside(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	var s papers.SetOutside
	if !body(w, r, &s) {
		return
	}
	if err := c.setOutside(s, store.Event{Person: who.Person, Username: who.Username}); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// letOutside opens the port from the app, for a computer that is there already, but reaches us only on 443. Whoever may make an installer
// for computers outside may do that, too.
func (c *Control) letOutside(w http.ResponseWriter, _ *http.Request, a app, p person) {
	if err := c.opens(c.panelAddress(), store.Event{Person: a.Person, Username: p.Username, Computer: p.Computer}); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// panelAddress is where the panel was opened, or what two people have signed instead. How an app comes says nothing about where computers
// find us.
func (c *Control) panelAddress() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.list != nil && c.list.Settings.Address != nil {
		return *c.list.Settings.Address
	}
	return c.installers.Address
}

func (c *Control) appOutside(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	reply(w, c.aboutOutside(""))
}

// opens is for an installer for computers outside: it needs the port. The caller doesn't hold c.mu.
// installer is the address in it.
func (c *Control) opens(installer string, by store.Event) error {
	if x := c.aboutOutside(""); x.On && x.Ready {
		return nil
	}
	address, err := c.whereOutside(installer)
	if err != nil {
		return err
	}
	return c.setOutside(papers.SetOutside{On: true, Address: address}, by)
}

// whereOutside is where computers outside find the port: as it is stored, or as proposed, or at the address of their installer. Otherwise why
// the port can't be opened.
func (c *Control) whereOutside(installer string) (string, error) {
	x := c.aboutOutside(installer)
	if !x.Ready {
		return "", notReady(x.Lacks)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	host, _, err := net.SplitHostPort(x.Address)
	if !x.On && (err != nil || c.mayGo(host) != nil) && papers.CheckAddress(installer) == nil && c.mayGoTo(installer) == nil {
		u, _ := url.Parse(installer)
		host, x.Address = u.Hostname(), net.JoinHostPort(u.Hostname(), strconv.Itoa(int(x.Port)))
	}
	if x.Address == "" {
		return "", notReady("Say first in the panel, page Remote management, where computers outside find this server")
	}
	return x.Address, c.mayGo(host)
}

var (
	errTooMany   = errors.New("too many questions at once")
	errTunnelKey = errors.New("this key for the tunnel belongs to another computer")
)
