//go:build linux

// Package remote is Control's side of remote management: the part inside the VPN server that
// gives relay and tunnel their ports and keys. An error in it never stops the VPN: it is
// logged and shown by "proidentity remote status", and this part pauses.
package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/jmoiron/sqlx"

	"proidentity/internal/pushauth"
	"proidentity/internal/remote/background"
	"proidentity/internal/remote/fence"
	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/internal/remotehook"
	"proidentity/internal/storagekey"
	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/attest"
	"proidentity/remote/local"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

// setup is what remote management is switched on with, and who may connect. It lies in one file that only root can read, and
// not in the database. Who may do what stands in another one (access.go), and what came later in others again, so that an
// older version of the server can't lose it: installers, updates, outside.
type setup struct {
	Listen     []netip.Addr `json:"listen"` // chosen addresses in the local network
	Port       uint16       `json:"port"`
	TunnelPort uint16       `json:"tunnel_port"`
	Key        local.Key    `json:"key"`

	Keys    *serverKeys `json:"keys"` // nil until somebody has set it up
	Pending []*pending  `json:"pending,omitempty"`
	Agents  []*device   `json:"agents"`
	Apps    []app       `json:"apps"`
}

const fileSetup = "setup"

type Control struct {
	Certificate string // file of this server's own one for HTTPS (package owncert). "": nobody without a certificate gets an answer at the private port

	settings string
	work     background.Group
	vpn      remotehook.VPN
	build    string
	db       *sqlx.DB
	cards    func() []netip.Addr // private addresses of this machine. Replaced in tests
	people   interface {
		person(signIn) (person, error)
		account(id string) (person, error)
		everybody() (papers.People, error)
		sessionsAt(address netip.Addr) ([]vpnSession, error)
		secondFactor(id string) (bool, error)
		serverName() string
		proIdentity() (pushauth.Account, error)
		add(store.Event) error
		events(before int64, n int) ([]papers.LogEntry, error)
		alerts(after int64) ([]papers.Alert, error)
		seen(person string) (int64, error)
		see(person string, line int64) error
	}
	tell    remotehook.Tell // nil only in tests
	second  remotehook.Codes
	typing  sync.Mutex   // while a code is checked, before all others but changing
	raise   func() error // bringUp. Tests have no systemd
	raising sync.Mutex
	policy  attest.Policy // which security keys count
	oneTime approval.OneTime
	limits  limits
	notes   chan store.Event // for the log, about what has happened already
	logging sync.Once
	opening sync.Mutex // while the folder agents is read
	began   time.Time

	mu      sync.Mutex
	host    host.Host
	setup   *setup   // nil = never switched on
	off     bool     // switched off by somebody, and everything stays stored
	problem string   // why this part can't run at all
	failed  string   // a part ended with a panic. Only a new start of the server helps
	lacks   []string // what is missing since it was switched on, as the last look has found it
	relay   part
	tunnel  part
	door    bool      // whoever comes to the private port without a certificate gets an answer (door.go)
	wall    wall      // in front of the relay
	refused time.Time // when somebody who isn't ours was logged the last time

	opened    remotehook.Opening // what the VPN lets through, as it was told last
	behind    bool               // but not every session has that yet
	telling   bool               // it is told just now
	strangers chan struct{}      // those whose question on 443 is looked at now

	keys     *keys // of setup, nil without it
	sessions map[text.ID]*session
	leaving  map[text.ID]bool          // have ended here, and the relay cuts them in a moment
	links    map[*net.UnixConn]text.ID // that end here, and whose they are
	looks    map[text.ID]*look         // by the device that looks

	recordings *recordings
	asked      map[string]*asked // set-ups, by installation
	changing   sync.Mutex        // held while a step is checked, before mu
	access     rights            // maps and lists in it are never changed, only replaced
	list       *access.List      // the newest. The same counts here. nil without keys

	codes       codes                 // never changed, only replaced
	invitations map[string]invitation // by user ID

	installers installers
	scanners   scanners
	signatures signatures
	installing installing // the scanner on this machine
	agents     agents
	permit     permit
	outside    outside

	phones proIdentity
	bells  map[string]*bell     // by user ID
	noes   map[string]time.Time // by person and device: until then nobody is asked again (notAgain)
}

// New is called before the VPN server has read its settings.
func New(settings string, db *sqlx.DB, key *storagekey.Key) *Control {
	c := &Control{settings: settings, db: db, people: tables{db, key}, policy: securitykey.Policy(), began: time.Now(), notes: make(chan store.Event, 1000), strangers: make(chan struct{}, mostStrangers),
		sessions: map[text.ID]*session{}, leaving: map[text.ID]bool{}, links: map[*net.UnixConn]text.ID{}, looks: map[text.ID]*look{}, asked: map[string]*asked{}, bells: map[string]*bell{}, noes: map[string]time.Time{}, invitations: map[string]invitation{}}
	c.relay = newPart("relay")
	c.tunnel = newPart("tunnel")
	c.wall.set, c.wall.find, c.raise, c.cards = setRules, fence.Routers, c.bringUp, c.ownAddresses
	c.work.Failed = func(name, reason string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.failed = fmt.Sprintf("an error in the program (%s: %s). Restart the service %s", name, reason, c.host.Service)
		c.update()
	}
	return c
}

// Start is the last step of the server's start.
func (c *Control) Start(vpn remotehook.VPN, tell remotehook.Tell, second remotehook.Codes) {
	c.vpn, c.tell, c.second = vpn, tell, second
	c.work.Go("start", func() {
		c.until(c.find)
		c.until(c.takeUp)
		c.staysUp()
	})
}

var startAgain = time.Minute // tests don't wait

// until does a step until it works. So long this part is paused.
func (c *Control) until(step func() error) {
	for err := step(); err != nil; err = step() {
		c.pause(err)
		time.Sleep(startAgain)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.problem = ""
	c.update()
}

// staysUp prepares this machine, and once more whenever that was the problem, also after somebody has switched it on.
func (c *Control) staysUp() {
	for {
		c.until(c.raise)
		for up := true; up; {
			time.Sleep(startAgain)
			c.mu.Lock()
			up = c.problem == ""
			c.mu.Unlock()
		}
	}
}

func (c *Control) pause(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.problem != err.Error() { // it is tried again every minute
		log.Printf("ERROR: remote management is paused: %v", err)
	}
	c.problem = err.Error()
	c.update()
}

// find finds out where it runs, and listens for relay, tunnel and root.
func (c *Control) find() (err error) {
	if c.build, err = local.Build(); err != nil {
		return err
	}
	h, err := host.Find(c.settings)
	if err != nil {
		return err
	}
	if err := h.PrepareRun(); err != nil {
		return err
	}
	if h.Containers { // relay and tunnel run before it is switched on, and the relay can't start without its folder
		if err := h.PrepareRelay(host.ContainerUsers[host.RelayUser]); err != nil {
			return err
		}
	}
	l, err := local.Listen(local.Path(h.Run))
	if err != nil {
		return err
	}
	links, err := local.ListenAny("unix", local.LinkPath(h.Run))
	if err != nil {
		l.Close()
		return err
	}
	c.know(h)
	c.work.Go("connections", func() { c.accept(l) })
	c.work.Go("links", func() { c.acceptLinks(links) })
	if c.Certificate != "" {
		if _, err := c.openDoor(h.Run, c.Certificate); err != nil {
			log.Printf("ERROR: remote management: computers find this server only at its web address, not in the local network: %v", err)
		}
	}
	c.work.Go("ports", func() {
		for {
			time.Sleep(10 * time.Second) // addresses come and go, also those of VPN servers
			c.guardRelay(time.Minute)
			c.check()
			c.scannerBeside()
			c.scannerAgain()
		}
	})
	return nil
}

// takeUp reads what was stored, and goes on with it.
func (c *Control) takeUp() error {
	if err := c.load(c.host); err != nil {
		return err
	}
	c.mu.Lock()
	c.problem = ""
	if c.on() {
		c.note(store.Event{Kind: serverStart, Detail: "whatever was open before has ended"})
	}
	c.mu.Unlock()
	c.work.Go("recordings", func() {
		for {
			c.tidy()
			time.Sleep(time.Hour)
		}
	})
	c.work.Go("phones", c.keepTrying)
	c.work.Go("agents", c.lookAtAgents)
	c.work.Go("needs", func() {
		for {
			time.Sleep(time.Hour)
			c.lookAgain()
			c.permitEnds(time.Now())
			c.scannersSilent(time.Now())
		}
	})
	return nil
}

// know keeps where everything is. In Docker the two accounts are known at once: relay and
// tunnel may run there while remote management is off, and mustn't pass for strangers.
func (c *Control) know(h host.Host) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.host = h
	if h.Containers {
		c.users(host.ContainerUsers)
	}
}

func (c *Control) users(a host.Accounts) {
	c.relay.user, c.tunnel.user = a[host.RelayUser], a[host.TunnelUser]
}

func (c *Control) check() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && time.Since(c.keys.issued) > renewAfter {
		if k, err := c.keys.renewed(); err != nil {
			log.Printf("ERROR: remote management: new certificates: %v", err)
		} else {
			c.keys, c.relay.hasKey = k, false
		}
	}
	c.sweep()
	c.update()
	c.tellVPN(true)
}

// load reads what was stored before the start.
func (c *Control) load(h host.Host) error {
	s, k, r, list, err := readSetup(h.State)
	if err != nil {
		return err
	}
	_, err = os.Stat(filepath.Join(h.State, "off"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // rather no remote management than one that somebody has switched off
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setup, c.keys, c.off = s, k, c.off || err == nil // only startWith takes it away: this may be tried again after somebody has switched it off
	c.access, c.list, c.recordings = r, list, openRecordings(h.State)
	c.codes = nil
	load(h.State, fileCodes, &c.codes) // if it is damaged, no code counts before somebody has confirmed each phone
	c.installers.load(h.State)
	c.scanners.load(h.State)
	c.agents.load(h.State)
	c.permit.load(h.State)
	c.outside.load(h.State)
	return nil
}

// load reads one of the files that came after setup and access. If it is damaged, that part begins anew, because nobody gets a right
// by it: a computer with an old installer isn't known any more, and updates are offered again.
func load(folder, file string, v any) {
	b, err := os.ReadFile(filepath.Join(folder, file))
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("ERROR: remote management: %s begins anew: %v", file, err)
	}
}

func (c *Control) store(file string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return host.Write(filepath.Join(c.host.State, file), b, 0o600)
}

func readSetup(folder string) (s *setup, k *keys, r rights, list *access.List, err error) {
	b, err := os.ReadFile(filepath.Join(folder, fileSetup))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, r, nil, nil // never switched on
	}
	if err == nil {
		s = &setup{}
		err = json.Unmarshal(b, s)
	}
	if err == nil {
		k, err = s.open()
	}
	if err != nil || k == nil {
		return s, nil, r, nil, err
	}
	if r, list, err = readRights(folder, k); err != nil {
		return s, nil, r, nil, err
	}
	for _, d := range s.Agents { // the list counts, if a crash came between the two files
		if entry, err := list.Device(r.Entries[name(d.sum)]); err == nil {
			d.State, d.Name, d.entry = accepted, entry.Name, entry
		} else if d.State == accepted {
			d.State = removed
		}
	}
	return s, k, r, list, nil
}

// open makes what was read ready for use.
func (s *setup) open() (*keys, error) {
	for _, d := range s.Agents {
		if err := d.read(); err != nil {
			return nil, err
		}
	}
	if s.Keys == nil {
		return nil, nil // nobody has set it up yet
	}
	return s.Keys.open()
}

func (c *Control) save() error { return c.store(fileSetup, c.setup) }

// on is asked at every call.
func (c *Control) on() bool { return c.setup != nil && !c.off && c.keys != nil && c.paused() == "" }

// bringUp prepares the machine for the present state: tables, accounts, folders, firewall and units while it
// is on, no units while it is off. It may be repeated. Where nobody has ever switched it on, it touches nothing.
func (c *Control) bringUp() error {
	c.raising.Lock() // the start may try again just when somebody switches it on
	defer c.raising.Unlock()
	c.mu.Lock()
	h, on, ever := c.host, c.setup != nil && !c.off, c.setup != nil
	c.mu.Unlock()
	if ever || labBuild {
		if err := h.WriteServer(); err != nil {
			return err
		}
		if err := store.Migrate(c.db); err != nil {
			return err
		}
		c.logging.Do(func() { c.work.Go("log", c.writeNotes) })
	}
	if !on {
		return h.RemoveUnits()
	}
	accounts, err := h.Prepare()
	if err != nil {
		return err
	}
	if err := h.PrepareRelay(accounts[host.RelayUser]); err != nil {
		return err
	}
	c.prepared(accounts)
	c.guardRelay(0)
	return h.StartUnits()
}

func (c *Control) prepared(a host.Accounts) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users(a)
	c.problem = ""
	c.update()
}

var errNeverOn = errors.New("remote management isn't switched on")

// switchOff works whatever else is wrong. The units stay until the next start, so switching
// on again needs no more than this server has.
func (c *Control) switchOff(by store.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	broken := ""
	if c.setup == nil {
		if _, err := os.Stat(filepath.Join(c.host.State, fileSetup)); errors.Is(err, os.ErrNotExist) || c.host.State == "" {
			return errNeverOn
		}
		broken = c.problem // the file is there, but can't be used now. With the next start it may be right again
	}
	by.Kind, by.Detail = papers.AlertOff, "remote management was switched off"
	if by.Username == "" {
		by.Detail += ", by root on the server"
	}
	c.off = true
	c.update()
	log.Printf("%s %s", by.Detail, by.Username)
	c.note(by)
	if err := c.store("off", map[string]string{"why": by.Detail + " " + by.Username, "when": time.Now().UTC().Format(time.RFC3339)}); err != nil {
		return fmt.Errorf("it is off now, but this couldn't be stored. After a restart of the server it would be on again: %w", err)
	}
	if broken != "" {
		log.Printf("ERROR: remote management: it is off, but its settings can't be read: %s", broken)
	}
	return nil
}

// accept takes connections from relay, tunnel and root, from nobody else.
func (c *Control) accept(l *local.Listener) {
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("ERROR: remote management: %v", err)
			time.Sleep(time.Second)
			continue
		}
		user, err := conn.User()
		if err != nil {
			conn.Close()
			continue
		}
		p, ours := c.who(user)
		switch {
		case !ours:
			conn.Close()
		case p == nil:
			c.work.Go("command", func() { c.command(conn) })
		default:
			c.work.Go(p.name, func() { c.serve(p, conn) })
		}
	}
}

// who tells relay, tunnel and root (nil) from everybody else.
func (c *Control) who(user int) (p *part, ours bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch user {
	case 0:
		return nil, true
	case c.relay.user:
		return &c.relay, true
	case c.tunnel.user:
		return &c.tunnel, true
	}
	if time.Since(c.refused) > time.Minute {
		log.Printf("remote management: user %d was refused at %s", user, local.Path(c.host.Run))
		c.refused = time.Now()
	}
	return nil, false
}

// paused says why relay and tunnel must do nothing although remote management is on.
func (c *Control) paused() string {
	for _, why := range []string{c.problem, c.failed, c.relay.old, c.tunnel.old, c.wall.why} {
		if why != "" {
			return why
		}
	}
	return ""
}

// update brings relay and tunnel to the state they should be in. It is called after every
// change and every ten seconds, and does nothing if all is well.
func (c *Control) update() {
	on := c.setup != nil && !c.off && c.paused() == ""
	if !on {
		c.endAll()
	}
	for _, p := range []*part{&c.relay, &c.tunnel} {
		switch {
		case !on:
			p.idle()
		case p.conn != nil && !p.leaving:
			c.provide(p)
		}
	}
	c.tellVPN(false)
}

// provide gives a program all that it needs and doesn't have yet.
func (c *Control) provide(p *part) {
	if p == &c.tunnel {
		if !c.outside.On || c.closed() != "" {
			p.idle()
			return
		}
		if !c.wall.stands { // as with the relay
			return
		}
	}
	if p == &c.relay {
		if !c.wall.known { // nothing new, and nothing is closed
			return
		}
		if !slices.Equal(p.routers, c.wall.routers) {
			p.routers = slices.Clone(c.wall.routers)
			p.send(local.Message{Do: "routers", Routers: p.routers})
		}
	}
	if !p.hasKey {
		if p == &c.tunnel {
			p.send(local.Message{Do: "key", Key: &c.setup.Key})
		} else if c.keys != nil {
			p.send(local.Message{Do: "key", Relay: &c.keys.relay})
		}
		p.hasKey, p.busy = true, true
	}
	p.ports(c.wanted(p))
	if p == &c.tunnel && len(p.has) > 0 {
		if list := c.places(); p.devices == nil || !slices.Equal(p.devices, list) {
			p.send(local.Message{Do: "devices", Devices: list})
			p.devices = list
		}
	}
}

// wanted are the ports that a program should have now. In Docker relay and tunnel have
// networks of their own and open their ports there themselves. Only the side of the VPN
// comes from here.
func (c *Control) wanted(p *part) (list []local.Socket) {
	if p == &c.tunnel {
		if !c.outside.On {
			return nil
		}
		if c.host.Containers {
			return []local.Socket{{Net: "udp", Own: true}}
		}
		return []local.Socket{{Net: "udp", Addr: netip.AddrPortFrom(anyAddress(), c.setup.TunnelPort)}}
	}
	// The relay takes nobody from other addresses than these, so its port isn't open at one that the internet reaches.
	addresses := slices.DeleteFunc(c.vpnAddresses(), func(a netip.Addr) bool { return !papers.Near(a) })
	if c.host.Containers {
		list = append(list, local.Socket{Net: "tcp", Own: true})
	} else {
		addresses = append(addresses, c.setup.Listen...)
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	for _, a := range slices.Compact(addresses) {
		list = append(list, local.Socket{Net: "tcp", Addr: netip.AddrPortFrom(a, c.setup.Port)})
	}
	return list
}

// anyAddress is [::], which also takes IPv4, or 0.0.0.0 on a machine without IPv6.
func anyAddress() netip.Addr {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// vpnAddresses are this server's own addresses in its VPNs.
func (c *Control) vpnAddresses() (list []netip.Addr) {
	for _, n := range c.vpnNetworks() {
		list = append(list, n.Addr())
	}
	return list
}

func (c *Control) vpnNetworks() (list []netip.Prefix) {
	for _, s := range c.vpn.All() {
		i, err := net.InterfaceByName(s.Server.InterfaceName)
		if err != nil {
			continue // an external one whose interface isn't there now
		}
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if n, err := netip.ParsePrefix(a.String()); err == nil && !n.Addr().IsLinkLocalUnicast() {
				list = append(list, n)
			}
		}
	}
	return list
}
