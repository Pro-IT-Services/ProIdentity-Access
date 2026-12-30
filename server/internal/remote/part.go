//go:build linux

package remote

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"time"

	"proidentity/remote/local"
	"proidentity/remote/tunnel"
)

// part is what Control knows about relay or tunnel.
type part struct {
	name string
	user int // its number, -1 while it has none

	taken bool      // there is a connection, and there is only one at a time
	since time.Time // the minute in which came connections are counted
	came  int
	conn  *local.Conn // nil until it has said hello
	// asked is the program file that was asked to start again, because it differs from ours. If
	// it comes back, a new start doesn't help. Nor does it after others, which are counted.
	asked  string
	others int
	old    string    // why it doesn't fit to this server
	said   time.Time // when a line about its connections was logged the last time
	// leaving means that Control has asked it to start again. Then our copies of its ports
	// stay open. After a crash they don't: whatever a hacked program has done to a port has
	// also happened to our copy.
	leaving bool

	copies  map[local.Socket]int  // open sockets
	has     []local.Socket        // what it says it holds
	known   map[local.Socket]bool // what it may say: what it has brought along or got from us
	trouble map[local.Socket]string
	hasKey  bool
	devices []tunnel.Device // that the tunnel knows of. nil: it hasn't got them yet
	busy    bool            // it may hold something, so it hasn't been told to let go yet
	state   local.Message   // the last one
	heard   time.Time       // when that came
	routers []netip.Addr    // that the relay knows of
}

func newPart(name string) part {
	return part{name: name, user: -1, copies: map[local.Socket]int{}, trouble: map[local.Socket]string{}}
}

// The limits for what relay and tunnel say. If somebody has taken one of them over, it must
// neither fill the memory or the journal of the VPN server, nor write what root reads.
const (
	helloTime   = 5 * time.Second
	maxOthers   = 3  // different program files, one after the other
	maxCome     = 10 // connections in a minute
	maxPorts    = 1000
	maxRelayed  = 4000 // sessions. The relay takes no more connections
	maxDevices  = 10000
	buildDigits = 16
)

// rarely logs something about the connections of a part, but not more than once a minute.
func (p *part) rarely(format string, args ...any) {
	if time.Since(p.said) > time.Minute {
		p.said = time.Now()
		log.Printf("remote management: the "+p.name+" "+format, args...)
	}
}

// serve talks to relay or tunnel until the connection ends. A second one at the same time is
// refused. If the first one has just ended, the program tries again.
func (c *Control) serve(p *part, conn *local.Conn) {
	defer conn.Close()
	if !c.take(p, true) {
		return
	}
	defer c.take(p, false)
	m, fds, err := conn.Hello(helloTime)
	for on := c.hello(p, conn, m, fds, err); on; {
		m, fds, err := conn.Receive()
		on = c.heard(p, m, fds, err)
	}
}

func (c *Control) take(p *part, on bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if on && p.taken {
		p.rarely("has a connection already, and another one was refused")
		return false
	}
	if on {
		if time.Since(p.since) > time.Minute {
			p.since, p.came = time.Now(), 0
		}
		if p.came++; p.came > maxCome {
			p.rarely("connects again and again, and has to wait for a minute")
			return false
		}
	}
	p.taken = on
	return true
}

// heard deals with one message, or with the end of the connection. It is false when nothing
// more should be read.
func (c *Control) heard(p *part, m local.Message, fds []int, err error) bool {
	local.CloseAll(fds)
	c.mu.Lock()
	defer c.mu.Unlock() // also after a panic, or nothing here would ever answer again
	if err == nil && !p.fine(m) {
		p.rarely("says something that it can't know, so its connection was ended")
		err = errWrong
	}
	if err != nil {
		p.gone()
		if p == &c.relay {
			for id, s := range c.sessions { // everything that went through it has ended
				if s.runs {
					c.over(id, "it was closed")
				}
			}
		}
		c.update() // the VPN lets nobody to a port that anybody on this server could take now
		return false
	}
	p.state, p.has, p.heard = local.Message{States: m.States, Conns: m.Conns}, m.Sockets, time.Now()
	if p == &c.relay {
		c.relayed(m.Sessions)
	} else {
		if len(p.has) == 0 { // a new port knows nobody
			p.devices = nil
		}
		c.throughTunnel(m.States)
	}
	c.update()
	return true
}

var errWrong = errors.New("not a message that belongs here")

// fine says whether a state can be true.
func (p *part) fine(m local.Message) bool {
	return m.Do == "state" && len(m.Sessions) <= maxRelayed && len(m.States) <= maxDevices && len(m.Sockets) <= maxPorts &&
		!slices.ContainsFunc(m.Sockets, func(s local.Socket) bool { return !s.Valid() || !s.Own && !p.known[s] })
}

// hello begins with a program that has just started, or that was here before Control.
func (c *Control) hello(p *part, conn *local.Conn, m local.Message, fds []int, err error) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, no := hex.DecodeString(m.Build); err == nil && (no != nil || len(m.Build) != buildDigits || slices.ContainsFunc(m.Sockets, func(s local.Socket) bool { return !s.Valid() })) {
		err = errWrong
	}
	if err != nil {
		p.rarely("hasn't said hello as it should: %v", err)
		local.CloseAll(fds)
		return false
	}
	if err := conn.Hurry(); err != nil { // it is sent to while c.mu is held
		log.Printf("ERROR: remote management: %v", err)
	}
	p.conn, p.state, p.known, p.routers = conn, local.Message{}, map[local.Socket]bool{}, nil
	p.has, p.hasKey, p.devices, p.busy = nil, false, nil, true
	for _, s := range m.Sockets {
		p.known[s] = true
	}
	p.send(local.Message{Do: "hello", Tunnel: c.tunnel.user})

	p.keep(fds, m.Sockets)
	switch {
	case m.Build == c.build:
		p.old, p.asked, p.others = "", "", 0
		p.leaving = false
	case m.Build != p.asked && p.others < maxOthers:
		p.rarely("runs another version of the program and starts again")
		p.asked = m.Build
		p.others++
		p.leaving = true
		p.send(local.Message{Do: "restart"})
	default:
		p.leaving = false
		if p.old == "" {
			p.old = "the " + p.name + " still runs another version of the program after a new start. " + c.remedy()
			log.Printf("ERROR: remote management is paused: %s", p.old)
		}
	}
	c.update()
	return true
}

func (c *Control) remedy() string {
	if c.host.Containers {
		return "Bring all containers to the same image: sudo PROIDENTITY_FORCE_UPDATE=1 proidentity update"
	}
	return "See: systemctl status " + c.host.Service + "-relay " + c.host.Service + "-tunnel"
}

// keep takes over the ports that a program already holds, after a new start of Control, so
// they never close. One that can't be used any more is given up, here and there.
func (p *part) keep(fds []int, named []local.Socket) {
	var bad []local.Socket
	var why error
	for i, fd := range fds {
		s, err := local.Check(fd)
		if err != nil || p.copies[s] != 0 {
			local.CloseAll([]int{fd})
			if err != nil {
				why = fmt.Errorf("%v: %w", s, err)
				if i < len(named) {
					bad = append(bad, named[i]) // as it calls it itself
				}
			}
			continue
		}
		p.copies[s] = fd
		p.has, p.known[s] = append(p.has, s), true
	}
	if why != nil {
		p.rarely("gives up ports that can't be used any more: %v", why)
	}
	if len(bad) > 0 {
		p.send(local.Message{Do: "unlisten", Sockets: bad})
	}
}

// ports opens what is missing and passes it on, and closes what nobody wants any more. An
// address that isn't there doesn't hold up the others.
func (p *part) ports(want []local.Socket) {
	var unwanted []local.Socket
	for s, fd := range p.copies {
		if !slices.Contains(want, s) {
			local.CloseAll([]int{fd})
			delete(p.copies, s)
		}
	}
	for _, s := range p.has {
		if !slices.Contains(want, s) {
			unwanted = append(unwanted, s)
		}
	}
	if len(unwanted) > 0 {
		p.send(local.Message{Do: "unlisten", Sockets: unwanted})
	}
	for s := range p.trouble {
		if !slices.Contains(want, s) {
			delete(p.trouble, s)
		}
	}

	var missing []local.Socket
	var fds []int
	for _, s := range want {
		if slices.Contains(p.has, s) {
			continue
		}
		if !s.Own {
			fd, err := p.copy(s)
			if err != nil {
				if p.trouble[s] != err.Error() {
					log.Printf("remote management: %v can't be opened: %v", s, err)
				}
				p.trouble[s] = err.Error()
				continue
			}
			fds = append(fds, fd)
		}
		delete(p.trouble, s)
		missing = append(missing, s)
	}
	for _, s := range missing {
		p.known[s] = true
	}
	if len(missing) > 0 {
		p.send(local.Message{Do: "listen", Sockets: missing}, fds...)
		p.busy = true
	}
}

// copy is our own copy of a port, or a port that is opened now.
func (p *part) copy(s local.Socket) (int, error) {
	if fd, ok := p.copies[s]; ok {
		if _, err := local.Check(fd); err == nil {
			return fd, nil
		}
		local.CloseAll([]int{fd})
		delete(p.copies, s)
	}
	fd, err := local.Open(s)
	if err == nil {
		p.copies[s] = fd
	}
	return fd, err
}

func (p *part) closeCopies() {
	for s, fd := range p.copies {
		local.CloseAll([]int{fd})
		delete(p.copies, s)
	}
}

// idle makes a program close everything and forget its keys. It stays, so switching on again
// needs nothing new from the system.
func (p *part) idle() {
	p.closeCopies()
	clear(p.trouble)
	if p.conn != nil && p.busy && !p.leaving {
		p.send(local.Message{Do: "idle"})
		p.busy, p.hasKey, p.devices = false, false, nil
	}
}

func (p *part) gone() {
	p.conn.Close()
	p.conn, p.has = nil, nil
	if !p.leaving {
		p.closeCopies()
	}
}

// send can't fail for the caller: a broken connection shows up in serve.
func (p *part) send(m local.Message, fds ...int) {
	if err := p.conn.Send(m, fds...); err != nil {
		p.conn.Close()
	}
}

// line says how it is doing, for "remote status". Of the ports it names only those that it
// should have.
func (p *part) line(want []local.Socket) string {
	if p.conn == nil {
		return "not running"
	}
	names := make([]string, 0, len(want))
	for _, s := range want {
		if slices.Contains(p.has, s) {
			names = append(names, s.String())
		}
	}
	if len(names) == 0 && len(want) == 0 && p.name == "relay" && p.hasKey { // a server with only a public address
		return "running, reached only through the tunnel"
	} else if len(names) == 0 {
		return "running, without a port"
	}
	slices.Sort(names)
	text := "running"
	if p.name == "tunnel" {
		here := 0
		for _, d := range p.state.States {
			if time.Since(d.Handshake) < 3*time.Minute { // WireGuard makes a new one every two
				here++
			}
		}
		text += fmt.Sprintf(", %d of %d devices connected", here, len(p.state.States))
	} else {
		text += fmt.Sprintf(", %d connections", p.state.Conns)
	}
	for i, n := range names {
		if i == 0 {
			text += ", ports: " + n
		} else {
			text += ", " + n
		}
	}
	return text
}
