//go:build linux

package remote

import (
	"log"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/text"
)

// The firewall lets people in the VPN reach only what a resource gives them. So that nobody needs one for remote management, the VPN server
// hears from here who reaches the relay's port through it: everybody who may use remote management at all, and computers that were let in,
// whoever works there. For all others the port stays closed. Behind it nothing changes: there certificates and the signed list decide.

// throughVPN is that for now. c.mu is held.
func (c *Control) throughVPN() (o remotehook.Opening) {
	if !c.on() {
		return o
	}
	own, err := ownAddresses()
	if err != nil {
		log.Printf("ERROR: remote management: %v", err)
		return o
	}
	for _, s := range c.wanted(&c.relay) { // only where the relay really listens. Elsewhere this could be another program, or another computer by now
		if a := s.Addr.Addr(); !s.Own && a.Is4() && slices.Contains(c.relay.has, s) && slices.Contains(own, a) {
			o.At = append(o.At, s.Addr)
		}
	}
	for _, p := range c.list.People { // as in standing. The VPN server knows the full admins itself, and a role that the panel has just taken away isn't looked up here
		if uses(*c.list, p) {
			o.People = append(o.People, p.ID)
		}
	}
	for id, until := range c.access.Invited {
		if time.Now().Unix() < until && !slices.Contains(o.People, id) {
			o.People = append(o.People, id)
		}
	}
	for _, d := range c.setup.Agents {
		if d.vpn != "" {
			o.Sessions = append(o.Sessions, d.vpn)
		}
	}
	slices.Sort(o.People)
	slices.Sort(o.Sessions)
	return o
}

// tellVPN is a part of update: whatever has changed, the VPN hears of it at once. If it couldn't bring every session in line, the
// look every 10 seconds tells it again. c.mu is held, but the VPN server isn't waited for.
func (c *Control) tellVPN(again bool) {
	if c.telling || !(again && c.behind) && reflect.DeepEqual(c.throughVPN(), c.opened) {
		return
	}
	c.telling = true
	c.work.Go("vpn", func() { // only one at a time, because each goes through all sessions. What changes meanwhile is told together
		c.mu.Lock()
		defer c.mu.Unlock()
		defer func() { c.telling = false }()
		for o := c.throughVPN(); c.behind || !reflect.DeepEqual(o, c.opened); o = c.throughVPN() {
			c.opened, c.behind = o, true
			if c.tellNow(o) != nil { // the VPN server has logged it
				return
			}
			c.behind = false
		}
	})
}

// tellNow gives c.mu back meanwhile.
func (c *Control) tellNow(o remotehook.Opening) error {
	c.mu.Unlock()
	defer c.mu.Lock()
	return c.vpn.Open(o)
}

// deviceVPN is for an accepted computer that is connected with a VPN of ours. from is where it asks from, on 443.
func (c *Control) deviceVPN(k *keys, q text.QuestionVPN, from string) (text.Labeled, error) {
	answer := text.AnswerVPN{AnswerHead: k.answer(q.QuestionHead, "ok")}
	there, err := c.isAt(q.Keys, q.Address, from)
	if !there {
		answer.Result = "unknown"
	}
	return answer, err
}

// isAt notes in which VPN session an accepted computer is. That it has this address there is only its word, and other companies' VPNs give out
// the same ones. So it counts only if the question comes from the same place as the app did that has begun this session, or through this very
// session: from there nobody else can send. A computer that lies gains nothing. It reaches the port itself, and behind it only as itself.
func (c *Control) isAt(keys text.Hash, address, from string) (bool, error) {
	at, _ := netip.ParseAddr(address)
	if at = at.Unmap(); !slices.ContainsFunc(c.vpnNetworks(), func(n netip.Prefix) bool { return n.Contains(at) }) {
		return false, nil
	}
	list, err := c.people.sessionsAt(at)
	if err != nil {
		return false, err
	}
	list = slices.DeleteFunc(list, func(s vpnSession) bool { return !samePlace(from, at.String()) && !samePlace(from, s.Source) })
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.device(func(d *device) bool { return d.sum == keys })
	if d == nil || d.State != accepted || len(list) != 1 {
		return false, nil
	}
	d.vpn = list[0].ID
	c.update()
	return true, nil
}

// samePlace: one address, or with IPv6 one network, because a computer has several addresses in it.
func samePlace(a, b string) bool {
	x, e1 := netip.ParseAddr(a)
	y, e2 := netip.ParseAddr(b)
	if e1 != nil || e2 != nil {
		return false
	}
	x, y = x.Unmap(), y.Unmap()
	if x.Is6() && y.Is6() {
		n, _ := x.Prefix(64)
		return n.Contains(y)
	}
	return x == y
}
