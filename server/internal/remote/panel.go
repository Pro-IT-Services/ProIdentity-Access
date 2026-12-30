//go:build linux

package remote

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"proidentity/internal/remotehook"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What the panel shows of devices and rights. It changes nothing and shows no code and no key:
// a page from a hacked server could show any code. Comparing and confirming is for the app.

func (c *Control) panelDevices() papers.PanelDevices {
	out := papers.PanelDevices{Devices: []papers.PanelDevice{}, Waiting: []papers.PanelDevice{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return out
	}
	c.forget()
	outside := c.outsideNow()
	for _, d := range c.setup.Agents {
		x := papers.PanelDevice{Computer: d.Computer, Version: d.Version, Address: d.Address, Asked: d.Asked}
		switch d.State {
		case waiting:
			out.Waiting = append(out.Waiting, x)
		case accepted:
			x.Name, x.Group, x.Connected, x.Way, x.LastSeen, x.Critical = d.Name, c.groupName(d.entry.Group), d.events != nil, d.way(outside), d.LastSeen, c.list.Others(d.sum)
			if o := c.twin(d); o != nil {
				x.Trouble = "Same SSH host key as " + o.Name + ", so nobody can connect to either of them"
			} else if d.Knows > c.list.Number {
				x.Trouble = "Knows a newer list of rights than this server"
			} else if a := c.agents.Devices[name(d.sum)]; a != nil && a.Gone != 0 {
				x.Trouble = "Somebody has taken the agent away there. Remove it in the Access app, too"
			}
			out.Devices = append(out.Devices, x)
		}
	}
	for _, t := range c.access.targets {
		if d, _ := c.at(t.ID); d != nil {
			x := papers.PanelDevice{Name: t.Name, Group: c.groupName(t.Group), Through: d.Name, Address: t.Address, Connected: d.events != nil, LastSeen: d.LastSeen, Critical: c.list.Others(t.Stands.Keys)}
			if t.Found == nil {
				x.Trouble = "Nothing was found there yet. Look again in the Access app"
			}
			out.Devices = append(out.Devices, x)
		}
	}
	slices.SortFunc(out.Devices, func(a, b papers.PanelDevice) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func (c *Control) panelRights() papers.PanelRights {
	out := papers.PanelRights{People: []papers.PanelPerson{}, Groups: []papers.PanelGroup{}, Limited: []papers.PanelLimited{}, Rules: []papers.PanelRule{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return out
	}
	out.OneAdmin = c.list.Settings.OneAdmin
	names := map[string]string{}
	for _, p := range c.list.People {
		x := papers.PanelPerson{Username: p.Username, Keys: len(p.Keys), Computers: len(p.Computers), Phones: len(p.Phones), Manages: p.Manages, Recordings: p.Recordings, Alone: p.Alone}
		if p.Name != nil {
			x.Name = *p.Name
		}
		names[access.PersonName(p.ID)] = p.Username
		out.People = append(out.People, x)
	}
	waiting := func(username, name string) {
		i := slices.IndexFunc(out.People, func(p papers.PanelPerson) bool { return p.Username == username })
		if i < 0 {
			i = len(out.People)
			out.People = append(out.People, papers.PanelPerson{Username: username, Name: name})
		}
		out.People[i].Waiting++
	}
	for _, w := range c.access.Waiting {
		waiting(w.Username, w.Name)
	}
	for _, w := range c.access.Phones {
		if waits(w.Asked) {
			waiting(w.Username, w.Name)
		}
	}
	entry := known(c.list.MainKey, c.access.Entries)
	for _, x := range c.list.Limited {
		for _, h := range c.list.Devices {
			if e, ok := entry(h); ok && h.Keys == x.Device && time.Now().Unix() < int64(x.Until) {
				out.Limited = append(out.Limited, papers.PanelLimited{Username: names[access.PersonName(x.Person)], Device: e.Name, Rights: rightNames(x.Kinds), Until: int64(x.Until)})
			}
		}
	}
	for _, r := range c.list.Roles {
		names[access.RoleName(r.ID)] = "Role " + r.Name
	}
	for _, r := range c.list.Rules() {
		x := papers.PanelRule{Who: names[r.Who], Rights: rightNames(r.Kinds), Ask: []string{}}
		for _, h := range c.list.Devices {
			if e, ok := entry(h); ok && h.Keys == r.Device {
				x.Device = e.Name
			}
		}
		for _, y := range r.Yes {
			if names[y] != "" { // whoever is gone doesn't stand there any more
				x.Ask = append(x.Ask, names[y])
			}
		}
		if r.Ask && len(x.Ask) == 0 {
			x.Ask = append(x.Ask, "nobody any more")
		}
		out.Rules = append(out.Rules, x)
	}
	for _, g := range c.list.MachineGroups() {
		x := papers.PanelGroup{Name: g.Name, Rights: []papers.PanelRight{}}
		for _, d := range c.setup.Agents {
			if d.State == accepted && d.entry.Group == g.ID {
				x.Devices++
			}
		}
		for _, t := range c.access.targets {
			if t.Group == g.ID {
				x.Devices++
			}
		}
		for _, r := range c.list.Grants {
			if r.Group == g.ID {
				has := func(kind string) bool { return slices.Contains(r.Kinds, kind) }
				x.Rights = append(x.Rights, papers.PanelRight{Who: names[r.Who], Use: has(text.SessionTerminal), Watch: has(text.SessionWatch),
					Screen: has(text.SessionScreen), ScreenView: has(text.SessionScreenView), Direct: has(text.RightDirect), Web: has(text.SessionWeb), Desktop: has(text.SessionDesktop),
					CopyTo: has(text.AbilityCopyTo), CopyFrom: has(text.AbilityCopyFrom)})
			}
		}
		out.Groups = append(out.Groups, x)
	}
	return out
}

// panelJoin makes the line for a new device. The address in it is the one in this person's
// browser, so it is one that works.
func (c *Control) panelJoin(w http.ResponseWriter, r *http.Request, who remotehook.Caller) {
	c.installers.remember(c, r)
	c.mu.Lock()
	k, on, address, may := c.keys, c.on(), "", error(nil)
	var at []netip.AddrPort
	only := false
	script, ok := c.agents.file("unix-setup")
	if on {
		address, at, only, may = c.leads(c.address(r))
	}
	c.mu.Unlock()
	switch {
	case !on:
		refuse(w, http.StatusNotFound, papers.CodeOff, errOff)
		return
	case !ok:
		refuseWith(w, errNoAgents)
		return
	case papers.CheckAddress(address) != nil:
		refuseWith(w, invalid("open the panel under the address that the device can reach, with https"))
		return
	case may != nil:
		refuseWith(w, may)
		return
	}
	j, err := c.newJoin(who.Username)
	var code string
	if err == nil {
		code, err = papers.LineCode(j.Code, k.server.MainKey, text.ID{})
	}
	if j.LocalOnly = only; err == nil {
		j.Line, err = papers.UnixLine(address, papers.WithLocal(code, at), script.SHA256)
	}
	if err == nil {
		j.Windows, err = papers.JoinLineWindows(address, j.Code, k.server.MainKey, at)
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, j)
}
