//go:build linux

package remote

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"proidentity/internal/remote/fence"
	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/internal/requestip"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/tunnel"
)

// Switching on and off, for full admins in the panel. It gives nobody a right, so one person is enough: afterwards somebody
// still has to set it up in the app, and root has to type the code.

// wall is what holds back relay and tunnel (package fence). As long as nobody has looked at it, they get no port, and keep those that they
// have: Control may just have started again.
type wall struct {
	set  func(user int, port uint16, private bool) (missed int, err error) // these two are replaced in tests
	find func() ([]netip.Addr, error)

	known   bool
	why     string // it doesn't stand, so everything is paused
	looked  time.Time
	routers []netip.Addr // the relay takes no connection from them

	stands  bool   // somebody has looked at the tunnel's, too
	outside string // why its rules can't be set. Then only computers outside can't come

	// In Docker the guard says how it stands on the host.
	heard   time.Time
	at      netip.AddrPort // where Docker has opened the relay's port, as root has named it in .env
	tunnel  uint16         // the port that leads to the tunnel. 0: Docker opens none for it
	trouble string
	beyond  []netip.Addr // the routers of the host
	asked   string       // the build that was asked to start again
}

// guardLate is how long the guard may say nothing (fence.SayEvery).
const guardLate = 90 * time.Second

func setRules(user int, port uint16, private bool) (missed int, err error) {
	if private {
		if missed, err = fence.Private(netip.Addr{}, port).Set(); err != nil {
			return missed, err
		}
	}
	more, err := fence.Program(user, port).Set()
	return missed + more, err
}

// guardRelay sets the relay's rules before it gets a port, and then again and again: firewall programs delete them. While computers outside
// are switched on, the same goes for the tunnel. In Docker that one is in a network of its own, and only the guard can hold it back.
func (c *Control) guardRelay(every time.Duration) {
	c.mu.Lock()
	w := &c.wall
	if c.setup == nil || c.off || c.relay.user < 0 || time.Since(w.looked) < every {
		c.mu.Unlock()
		return
	}
	w.looked = time.Now()
	user, port, tunnel, tunnelPort := c.relay.user, c.setup.Port, c.tunnel.user, c.setup.TunnelPort
	outside := c.outside.On && !c.host.Containers
	c.mu.Unlock()

	missed, err := w.set(user, port, true)
	routers, e := w.find()
	err = errors.Join(err, e)
	var second error
	if outside {
		var more int
		more, second = w.set(tunnel, tunnelPort, false)
		missed += more
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	docker := c.host.Containers
	if w.stands, w.outside = w.stands || docker || outside, ""; second != nil {
		w.outside = "the firewall rules that hold back the tunnel can't be set: " + second.Error()
	}
	switch {
	case err != nil:
		w.why = "the firewall rules that hold back the relay can't be set: " + err.Error()
	case docker && w.heard.IsZero() && time.Since(c.began) < guardLate:
		return // it hasn't had the time to say something
	case docker && time.Since(w.heard) > guardLate:
		w.why = "the container guard doesn't answer. Run on the server: sudo proidentity remote on"
	case docker && w.trouble != "":
		w.why = w.trouble
	default:
		if missed > 0 && w.known && w.why == "" {
			log.Printf("remote management: %d firewall rules of relay and tunnel were missing, and are set again", missed)
		}
		w.why, w.routers = "", append(routers, w.beyond...)
	}
	w.known = true
	c.update()
}

// guardSays is a message of the guard, the container that sees the firewall of the Docker host.
func (c *Control) guardSays(conn *local.Conn, m local.Message) {
	c.mu.Lock()
	w := &c.wall
	m.Args = append(m.Args, "", "") // an older one names no port for the tunnel, and has to hear that it should start again
	at, err := netip.ParseAddrPort(m.Args[0])
	tunnel, _ := strconv.ParseUint(m.Args[1], 10, 16)
	if !c.host.Containers || err != nil {
		c.mu.Unlock()
		return
	}
	answer := "answer"
	w.heard, w.at, w.tunnel, w.beyond, w.trouble, w.looked = time.Now(), at, uint16(tunnel), m.Routers, "", time.Time{}
	switch {
	case m.Build != c.build:
		w.trouble = "the container guard runs another version of the program. " + c.remedy()
		if w.asked != m.Build {
			w.asked, answer = m.Build, "restart"
		}
	case m.Text != "":
		w.trouble = "the firewall rules that hold back the relay can't be set on the Docker host: " + m.Text
	}
	if s, listen := c.setup, w.addresses(); s != nil && (!slices.Equal(s.Listen, listen) || s.Port != at.Port()) { // root has named another one since
		s.listen(listen, at.Port())
		if err := c.save(); err != nil {
			log.Printf("ERROR: remote management: %v", err)
		}
	}
	c.mu.Unlock()
	_ = conn.Send(local.Message{Do: answer})
	c.guardRelay(0)
}

// addresses are those of the Docker host at which others reach the relay. On one with only a public address docker/remote.sh names 127.0.0.1.
func (w *wall) addresses() []netip.Addr {
	if !w.at.IsValid() || !papers.MayListen(w.at.Addr()) {
		return nil
	}
	return []netip.Addr{w.at.Addr()}
}

// listen says where the relay is reached.
func (s *setup) listen(at []netip.Addr, port uint16) {
	s.Listen, s.Port = at, port
	s.Key.Addr = netip.AddrPortFrom(tunnel.Inner, port).String() // inside the tunnel
}

// --- what has to be true ---------------------------------------------------------------------

func need(what string, ok, must bool, is, do string) papers.Need {
	n := papers.Need{What: what, OK: ok, Must: must, Is: is}
	if !ok {
		n.Do = do
	}
	return n
}

// private are the addresses at which a local network could reach this server, whether the relay listens there or not.
func (c *Control) private() []netip.Addr {
	c.mu.Lock()
	docker, w := c.host.Containers, c.wall
	c.mu.Unlock()
	if docker {
		return w.addresses()
	}
	return c.cards()
}

// needs looks at this machine, for this port on these addresses. None: on the first one that could be chosen.
func (c *Control) needs(at []netip.Addr, port uint16) (list []papers.Need, found []netip.Addr) {
	c.mu.Lock()
	h, w, held := c.host, c.wall, map[local.Socket]bool{}
	for _, s := range c.relay.has {
		held[s] = true
	}
	parts := c.relay.conn != nil && c.tunnel.conn != nil && time.Since(w.heard) < guardLate
	version, trouble := c.agents.version(), c.agents.trouble
	c.mu.Unlock()

	found = c.private()
	if h.Containers {
		list = append(list, need(papers.NeedParts, parts, true, map[bool]string{true: "relay, tunnel and guard run", false: "relay, tunnel and guard don't run, or not all of them"}[parts], "Run on the server: sudo proidentity remote on"))
	}
	if len(at) == 0 && len(found) > 0 {
		at = found[:1]
	}
	gone := slices.ContainsFunc(at, func(a netip.Addr) bool { return !slices.Contains(found, a) })
	is, do := words(at), "Switch it off here, choose the new address, and switch it on again. Nothing is lost"
	if gone {
		is += " isn't an address of this machine any more"
	} else if len(at) == 0 {
		is = "over the internet"
	}
	list = append(list, need(papers.NeedAddress, !gone, true, is, do))
	if !h.Containers && len(at) > 0 && !gone { // in Docker it has opened it, or the container wouldn't run
		is, free := fmt.Sprintf("%d, TCP", port), true
		for _, a := range at {
			s := local.Socket{Net: "tcp", Addr: netip.AddrPortFrom(a, port)}
			if held[s] {
				continue
			}
			fd, err := local.Open(s)
			if err != nil && free {
				is, free = fmt.Sprintf("%d can't be opened: %v", port, err), false
			} else if err == nil {
				local.CloseAll([]int{fd})
			}
		}
		list = append(list, need(papers.NeedPort, free, true, is, "Another program uses it. Choose another port, or stop that program"))
	}
	space, err := freeSpace(h.State)
	list = append(list, need(papers.NeedDisk, err == nil && space >= papers.FreeDisk, true, fmt.Sprintf("%d GB free", space>>30), fmt.Sprintf("Recordings need %d GB. Make room, or give this machine a larger disk", papers.FreeDisk>>30)))
	if os.Getenv("PROIDENTITY_WG_INPUT_FILTER") == "off" {
		list = append(list, need(papers.NeedFilter, false, false, "PROIDENTITY_WG_INPUT_FILTER=off: everybody in the VPN reaches every port of this server, also those of remote management",
			"Take this line out of "+settingsFile(h.Containers)+", and run: sudo proidentity restart"))
	}
	if is = "version " + version; version == "" {
		is = "this server has no program for the computers: " + trouble
	}
	do = "Run on the server: sudo PROIDENTITY_FORCE_UPDATE=1 proidentity update"
	return append(list, need(papers.NeedAgents, version != "", false, is, do)), found
}

// fromInternet: whoever comes from there comes over the internet, or over a network of this machine that isn't a private one.
func fromInternet(a netip.Addr) bool { return a.IsGlobalUnicast() && !papers.Near(a) }

func words(list []netip.Addr) string {
	var all []string
	for _, a := range list {
		all = append(all, a.String())
	}
	return strings.Join(all, ", ")
}

// freeSpace is replaced in tests.
var freeSpace = func(folder string) (int64, error) {
	for {
		var s unix.Statfs_t
		err := unix.Statfs(folder, &s)
		if errors.Is(err, unix.ENOENT) && folder != "/" { // it comes when somebody switches it on
			folder = filepath.Dir(folder)
			continue
		}
		return int64(s.Bavail) * s.Bsize, err
	}
}

// ownAddresses are those in the local network, first the one that this machine uses itself. In the VPNs the relay is open anyway.
func (c *Control) ownAddresses() (list []netip.Addr) {
	var vpn []string
	for _, s := range c.vpn.All() {
		vpn = append(vpn, s.Server.InterfaceName)
	}
	cards, err := net.Interfaces()
	if err != nil {
		log.Printf("ERROR: remote management: %v", err)
	}
	for _, i := range cards {
		inner := slices.ContainsFunc([]string{"docker", "br-", "veth", "virbr", "lxc", "podman", "cni"}, func(p string) bool { return strings.HasPrefix(i.Name, p) })
		if i.Flags&net.FlagUp == 0 || inner || slices.Contains(vpn, i.Name) {
			continue
		}
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if p, err := netip.ParsePrefix(a.String()); err == nil && papers.MayListen(p.Addr()) {
				list = append(list, p.Addr())
			}
		}
	}
	var first netip.Addr
	if u, err := net.Dial("udp", "192.0.2.1:9"); err == nil { // sends nothing
		first = u.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		u.Close()
	}
	slices.SortStableFunc(list, func(a, b netip.Addr) int {
		rank := func(x netip.Addr) int {
			switch {
			case x == first:
				return 0
			case x.Is4():
				return 1
			}
			return 2
		}
		return rank(a) - rank(b)
	})
	return list
}

// settingsFile is where root changes the settings of this server.
func settingsFile(docker bool) string {
	if docker {
		return "/etc/proidentity/docker.env"
	}
	return "/etc/proidentity/proidentity.env"
}

// secure says whether whoever asks has opened the panel with https. Only a proxy that this server trusts can say so.
func secure(r *http.Request, docker bool) papers.Need {
	peer, proto := requestip.PeerHost(r.RemoteAddr), r.Header.Get("X-Forwarded-Proto")
	// The server has written the browser's address there already, if it believes the proxy that names it. Otherwise it is the proxy's.
	named := strings.FieldsFunc(strings.Join(append(r.Header.Values("X-Forwarded-For"), r.Header.Get("X-Real-IP")), ","), func(c rune) bool { return c == ',' || c == ' ' })
	ok := r.TLS != nil || proto == "https" && (requestip.TrustedForwarder(peer) || slices.Contains(named, peer))
	is, do := "yes", "Open this page under the https:// address of this server. The computers need that address, too"
	if !ok {
		is = "this page was opened without https"
		do += ". Without a domain and a web proxy: write PROIDENTITY_HTTPS_PORT=443 into " + settingsFile(docker) + ", run: sudo proidentity restart, and open https:// with the address of this machine"
	}
	if !ok && proto == "https" {
		is, do = "this server doesn't know your web proxy "+peer, "Set PROIDENTITY_TRUSTED_PROXIES="+peer+" in "+settingsFile(docker)+", and run: sudo proidentity restart"
	}
	return need(papers.NeedHTTPS, ok, true, is, do)
}

// look is the whole page, for whoever asks.
func (c *Control) look(r *http.Request, who remotehook.Caller, at []netip.Addr, port uint16) (papers.Switch, error) {
	second, err := c.people.secondFactor(who.Person)
	if err != nil {
		return papers.Switch{}, err
	}
	c.openAgents()
	c.mu.Lock()
	x := papers.Switch{State: c.stage(), Addresses: []netip.Addr{}, Port: papers.DefaultPort}
	if x.State != papers.StateOff {
		x.Paused = c.paused()
	} else if c.setup == nil && c.problem != "" {
		x.Paused = c.problem // it can't be switched on at all
	}
	if c.setup != nil {
		x.Addresses, x.Port = slices.Clone(c.setup.Listen), c.setup.Port
	}
	docker := c.host.Containers
	c.mu.Unlock()
	if len(at) == 0 && x.State != papers.StateOff {
		at = x.Addresses
	}
	if port == 0 {
		port = x.Port
	}
	x.Needs = []papers.Need{secure(r, docker), need(papers.NeedAdmin, second, true, map[bool]string{true: "yes", false: "your account has no two-factor sign-in"}[second], "Switch it on in your profile")}
	needs, found := c.needs(at, port)
	x.Needs, x.Found, x.Outside = append(x.Needs, needs...), append([]netip.Addr{}, found...), c.aboutOutside("")
	c.mu.Lock()
	before := c.outside.On
	c.mu.Unlock()
	from, _ := netip.ParseAddr(requestip.ClientIP(r))
	here, _ := netip.ParseAddr((&url.URL{Host: r.Host}).Hostname())
	x.Internet = len(found) == 0 || before || fromInternet(from) || fromInternet(here)
	return x, nil
}

// lookAgain is for a server on which it runs: what is missing now stands in the log and in "remote status".
func (c *Control) lookAgain() {
	c.mu.Lock()
	on := c.setup != nil && !c.off
	var at []netip.Addr
	var port uint16
	if on {
		at, port = c.setup.Listen, c.setup.Port
	}
	c.mu.Unlock()
	if !on {
		return
	}
	needs, _ := c.needs(at, port)
	var lacks []string
	for _, n := range needs {
		if !n.OK {
			lacks = append(lacks, n.Is+". "+n.Do)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(c.lacks, lacks) {
		for _, l := range lacks {
			log.Printf("remote management: %s", l)
		}
	}
	c.lacks = lacks
}

// --- the calls --------------------------------------------------------------------------------

func (c *Control) getSwitch(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	port, _ := strconv.ParseUint(r.FormValue("port"), 10, 16)
	x, err := c.look(r, who, nil, uint16(port))
	if err != nil {
		refusePerson(w, err)
		return
	}
	reply(w, x)
}

func notReady(why string) error { return &refusal{http.StatusConflict, papers.CodeNotReady, why} }

func (c *Control) postOn(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	var s papers.SwitchOn
	if !body(w, r, &s) {
		return
	}
	x, err := c.look(r, who, s.Addresses, s.Port)
	if err != nil {
		refusePerson(w, err)
		return
	}
	if err := s.Check(x.Found); err != nil {
		refuseWith(w, notReady(strings.TrimPrefix(err.Error(), "papers: ")))
		return
	}
	for _, n := range x.Needs {
		if n.Must && !n.OK {
			refuseWith(w, notReady(n.Is+". "+n.Do))
			return
		}
	}
	address := ""
	if s.Outside {
		if address, err = c.whereOutside(r.Header.Get("Origin")); err != nil {
			refuseWith(w, err)
			return
		}
	}
	if err := c.switchOn(s, address, store.Event{Person: who.Person, Username: who.Username}); err != nil {
		refuseWith(w, notReady(err.Error()))
		return
	}
	c.installers.remember(c, r)
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) postOff(w http.ResponseWriter, _ *http.Request, who remotehook.Caller) {
	if err := c.switchOff(store.Event{Person: who.Person, Username: who.Username}); err != nil {
		refuseWith(w, &refusal{http.StatusConflict, papers.CodeOff, err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// switchOn stores where the relay is reached, and starts. After "off" the same keys, devices and people are back. While it is on
// it changes only the address. outside is where the port for computers outside is found. Empty: it stays closed, whatever was before.
func (c *Control) switchOn(s papers.SwitchOn, outside string, by store.Event) error {
	c.mu.Lock()
	h, why := c.host, c.problem
	c.mu.Unlock()
	if h.State == "" { // it doesn't know this machine
		return errors.New(why)
	}
	if err := h.PrepareState(); err != nil {
		return err
	}
	if err := c.startWith(func(n *setup) { n.listen(s.Addresses, s.Port) }, outside, by); err != nil {
		return err
	}
	if err := c.raise(); err != nil { // it is tried again every minute, but then without a port that nobody waits for
		c.pause(err)
		return errors.Join(err, c.setOutside(papers.SetOutside{}, by))
	}
	return nil
}

// startWith stores the setup with this change, and takes away what says that it is off. First of all it stores whether the port on the
// internet may open, so that one from before never does. by is who wants it, for the log and the alerts: whatever comes of it, everybody in
// charge hears that this was chosen.
func (c *Control) startWith(change func(*setup), address string, by store.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	port := outside{Address: c.outside.Address}
	if address != "" {
		port = c.outside
		port.On, port.Address = true, address
	}
	if err := c.store(fileOutside, port); err != nil {
		return err
	}
	c.outside = port
	before, next := c.setup, setup{TunnelPort: papers.TunnelPort}
	if before != nil {
		next = *before
	} else {
		next.Key.Private = tunnel.NewPrivateKey() // the main key signs its public half
	}
	change(&next)
	c.setup = &next
	err := c.save()
	if err == nil {
		if err = os.Remove(filepath.Join(c.host.State, "off")); os.IsNotExist(err) {
			err = nil
		}
	}
	if err != nil {
		c.setup = before
		return err
	}
	c.off, c.lacks, c.wall.looked = false, nil, time.Time{}
	c.tunnel.hasKey = false // the relay's port stands beside it
	at := "only over the VPN and the port for computers outside"
	if len(next.Listen) > 0 {
		at = fmt.Sprintf("at %s, port %d", words(next.Listen), next.Port)
	}
	by.Kind, by.Detail = papers.AlertSwitched, "remote management was switched on, "+at
	c.note(by)
	if port.On {
		c.noteOpen(by, address)
	}
	return nil
}
