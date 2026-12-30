package remote

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

const codeNameTaken = "name-taken"

// Devices is the page of the devices, with those that wait to be added. Whoever may not confirm changes has only those on which he has a right,
// or for which a question of his waits. The server gives the app no others, but those that it needs for something else (papers.Device).
type Devices struct {
	List    uint64   `json:"list"` // as in Access
	Groups  []Group  `json:"groups"`
	Devices []Device `json:"devices"`
	// These two are only for people who may confirm: computers that they can let in at once, and those that stand apart.
	Arrived []Arrived `json:"arrived"`
	Waiting []Waiting `json:"waiting"`
	// NobodyOutside: no computer has ever come through the tunnel, so perhaps the router doesn't forward its port yet. Only if one is Blocked.
	NobodyOutside bool `json:"nobody_outside"`
}

// Device is one line of the list.
type Device struct {
	ID string `json:"id"` // of the page, see pageID
	Confirmed
	Computer  string `json:"computer"`
	System    string `json:"system"`
	Connected bool   `json:"connected"`
	LastSeen  int64  `json:"last_seen"`
	Terminal  bool   `json:"terminal"` // this person may open one
	Screen    bool   `json:"screen"`   // this person may see and control it
	See       bool   `json:"see"`      // this person may see it
	Watch     bool   `json:"watch"`
	Windows   bool   `json:"windows"` // it has a screen, and the others have a terminal
	Mac       bool   `json:"mac"`
	Page      bool   `json:"page"`    // this person may open its web page, and this app can
	Desktop   bool   `json:"desktop"` // this person may open a Remote Desktop there, and it is switched on or was found
	VNC       bool   `json:"vnc"`     // the same for VNC, if this app can
	// Critical: so many others have to agree to each connection, unless this person may open it alone.
	Critical int  `json:"critical"`
	Alone    bool `json:"alone"`
	// Until is the end of an access for a limited time, if this person has only that for something here. Ask are the kinds
	// that this person could ask for.
	Until int64    `json:"until"`
	Ask   []string `json:"ask"`
	Kinds []string `json:"kinds,omitempty"` // only for whoever may confirm changes: what others can get there for a limited time
	// Code is the short code of a device that was let in among many, as long as nobody has compared it. Gone: somebody has taken the
	// agent away there, says the server.
	Code string `json:"code,omitempty"`
	Gone bool   `json:"gone"`
	// Outside: it is connected from outside the company's network. Blocked: it reaches the server, but its network lets the tunnel not through.
	Outside bool   `json:"outside"`
	Blocked bool   `json:"blocked"`
	Way     string `json:"way"` // papers.Way…, while it is connected. "": its agent doesn't say it
	// Shut is the private port of the server, if it reaches the server, but not that port, and computers outside are switched off.
	Shut    uint16 `json:"shut,omitempty"`
	Scanner bool   `json:"scanner"` // it checks files for everybody, and nobody can do anything else with it
	// Approval: for these kinds each connection of this person needs somebody's yes, by a rule, and who can say it: usernames. None: nobody is
	// left. A critical device asks for its others besides.
	Approval map[string][]string `json:"approval,omitempty"`
	// RulesWait: what comes only from a rule doesn't work there yet, because its agent (or that of the one in between) is older than rules.
	RulesWait bool `json:"rules_wait,omitempty"`
	// Rules of this machine, and the kinds that one can give there: only for whoever may confirm changes.
	Rules     []Rule   `json:"rules,omitempty"`
	RuleKinds []string `json:"rule_kinds,omitempty"`
	// Target is what stands in the list about a device without a program of ours. nil: it has one.
	Target *Target `json:"target,omitempty"`
}

// Confirmed is what somebody has confirmed about a device, by the signed list. OK is false if the
// server shows it with other keys, another name or another group. Then nothing goes on.
type Confirmed struct {
	OK      bool   `json:"ok"`
	Name    string `json:"name"`
	Group   string `json:"group"` // its name
	GroupID string `json:"group_id"`
}

// Waiting is a device that has asked to be added. The person compares the code with the one that
// the device shows.
type Waiting struct {
	Code     string `json:"code"`
	Computer string `json:"computer"`
	System   string `json:"system"`
	Address  string `json:"address"`
	User     string `json:"user"`
	Asked    int64  `json:"asked"`
	Apart    string `json:"apart"`    // appside.Apart…
	Scanner  bool   `json:"scanner"`  // it wants to check files for everybody
	GroupID  string `json:"group_id"` // of its installer, if there is this group
}

// stands is a device of the server's list, as somebody has confirmed it.
type stands struct {
	Confirmed
	hash   text.Hash // of its keys, or what stands in their place (text.KeyTarget)
	group  text.ID
	keys   text.KeyAgent
	seen   bool           // somebody has compared its code (text.AccessDevice.Compared)
	scans  bool           // it wants to be a scanner
	target *access.Target // without a program of ours. Then it has no keys
	err    error          // why it isn't OK
}

func (v stands) place() access.Place { return access.Place{Keys: v.hash, Group: v.group} }

func (r *rights) device(d papers.Device) (v stands) {
	v.Name = d.Name
	var name string
	if d.Through == (text.ID{}) {
		a, err := r.list.Device(d.Entry)
		name, v.group, v.keys, v.seen, v.err = a.Name, a.Group, a.KeyAgent, a.Compared, err
		if err == nil {
			v.hash, v.err = text.Sum(a.KeyAgent)
		}
	} else {
		t, err := r.list.Target(d.Entry, d.Found)
		name, v.group, v.hash, v.target, v.err = t.Name, t.Group, t.Stands.Keys, &t, err
	}
	if v.err != nil {
		return v
	}
	v.Confirmed = Confirmed{OK: true, Name: name, GroupID: v.group.String()}
	for _, g := range r.list.MachineGroups() {
		if g.ID == v.group {
			v.Group = g.Name
		}
	}
	return v
}

func (s *Service) Devices() (Devices, error) {
	ctx, out := context.Background(), Devices{Groups: []Group{}, Devices: []Device{}, Arrived: []Arrived{}, Waiting: []Waiting{}}
	r, list, err := s.devices(ctx)
	if err != nil {
		return out, err
	}
	out.List, out.Groups = r.list.Number, r.groups()
	for _, d := range list {
		v := r.device(d)
		if v.OK && !r.me.Manages && !r.list.Sees(r.me.ID, v.place(), d.System, v.target) {
			continue
		}
		x := Device{ID: pageID(v, d), Confirmed: v.Confirmed, Computer: d.Computer, System: cmp.Or(d.Version, d.System), Connected: d.Connected, LastSeen: d.LastSeen,
			Critical: r.list.Others(v.hash), Alone: r.me.Alone, Ask: []string{}, Gone: d.Gone != 0, Outside: d.Outside, Way: d.Way, Blocked: d.Blocked != 0 && !d.Connected, Shut: d.Shut, Scanner: r.scans(v.hash)}
		if v.OK && v.target == nil && !v.seen {
			x.Code = text.ShortCode(v.hash)
		}
		may := func(kind string) bool {
			until, ok := r.list.MayOn(r.me.ID, v.place(), kind)
			if x.Until = max(x.Until, int64(until)); !v.OK || !ok {
				return false
			}
			if r.list.ByRule(r.me.ID, v.place(), kind) && !d.Rules {
				x.RulesWait = true
				return false
			}
			if asks := r.list.Asks(r.me.ID, v.place(), kind); len(asks.Rules) > 0 {
				if x.Approval == nil {
					x.Approval = map[string][]string{}
				}
				x.Approval[kind] = r.asked(asks)
			}
			return true
		}
		// can is what this person may do there. What the device could do besides is only asked for.
		copies := false
		can := func(kind string, there bool) bool {
			if !there || !v.OK || x.Scanner || x.Critical > 0 && !copies && !access.OnCritical(kind) {
				return false
			}
			if r.me.Manages {
				x.Kinds = append(x.Kinds, kind)
			}
			if !may(kind) {
				x.Ask = append(x.Ask, kind)
				return false
			}
			return true
		}
		windows, mac := strings.HasPrefix(d.System, "windows"), strings.HasPrefix(d.System, "darwin")
		has := func(kind string) bool { return v.target != nil && v.target.Has(kind) }
		x.Windows, x.Mac, x.Watch = windows, mac, may(text.SessionWatch)
		x.Terminal = can(text.SessionTerminal, v.target == nil && !windows || has(text.SessionTerminal))
		x.Screen, x.See = can(text.SessionScreen, windows), can(text.SessionScreenView, windows)
		x.Page = can(text.SessionWeb, s.host.Window != nil && has(text.SessionWeb))
		x.Desktop = can(text.SessionDesktop, d.Desktop || has(text.SessionDesktop))
		x.VNC = can(text.SessionVNC, s.host.Window != nil && has(text.SessionVNC))
		if v.target != nil {
			x.Target = r.shownTarget(v.target, list)
			x.Target.Mine = !x.Target.Found && s.added(r.linked, v.target) != nil
		}
		if v.target != nil && (x.Critical > 0 || !has(text.SessionDesktop)) { // nothing can be copied there
		} else if copies = x.Critical == 0 || r.list.Settings.Checked || slices.ContainsFunc(r.list.Groups, func(g text.AccessGroup) bool { return g.ID == v.group && g.Unscanned }); copies {
			for _, kind := range []string{text.AbilityCopyTo, text.AbilityCopyFrom} {
				can(kind, true)
			}
		}
		if r.me.Manages && v.OK && !x.Scanner {
			if x.Rules, x.RuleKinds = r.rulesOf(v.place()), append(slices.Clone(x.Kinds), text.SessionWatch); windows {
				x.RuleKinds = append(x.RuleKinds, text.RightDirect)
			}
			x.RulesWait = x.RulesWait || len(x.Rules) > 0 && !d.Rules
		}
		out.Devices = append(out.Devices, x)
	}
	if !r.me.Manages {
		return out, nil
	}
	if slices.ContainsFunc(out.Devices, func(d Device) bool { return d.Blocked }) {
		x, err := s.Outside()
		if err != nil {
			return out, err
		}
		out.NobodyOutside = x.Last == 0
	}
	var got []papers.WaitingDevice
	if _, err := s.ask(ctx, "GET", "/v1/app/waiting", nil, &got); err != nil {
		return out, err
	}
	got = slices.DeleteFunc(got, func(w papers.WaitingDevice) bool {
		q, _, err := papers.OpenJoin(r.working.MainKey, w.Question)
		return err != nil || slices.ContainsFunc(r.list.Waiting, func(w access.Waiting) bool { // the second person finds it among the changes that wait
			return slices.ContainsFunc(w.Change.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == q.Keys })
		})
	})
	var names []string
	for _, d := range out.Devices {
		names = append(names, d.Name)
	}
	out.Arrived, out.Waiting = s.arrive(ctx, r, got, names)
	return out, nil
}

// pageID is what the page calls a device: the hash of the keys that somebody has confirmed. So a
// hacked server can't put another one behind the line that the person has clicked. Only a device
// that nobody has confirmed so has the server's ID, and nothing can be done with it.
func pageID(v stands, d papers.Device) string {
	if !v.OK {
		return d.ID.String()
	}
	return keysName(v.hash)
}

// devices loads the devices first and then the steps, so the list is never older than an entry.
func (s *Service) devices(ctx context.Context) (r *rights, list []papers.Device, err error) {
	if _, err = s.ask(ctx, "GET", "/v1/app/devices", nil, &list); err != nil {
		return nil, nil, err
	}
	if r, err = s.rights(ctx); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.list)
	for _, d := range list {
		if v := r.device(d); v.OK {
			s.list[pageID(v, d)] = d
		}
	}
	return r, list, nil
}

func (s *Service) listed(device string) (papers.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.list[device]
	return d, ok
}

// Line is what somebody runs on a new device: Line as root on Linux, Windows in a PowerShell that
// was started as administrator. They have the same code, so only one of them works. Windows is "" at an IP address: there an installer does it
// (papers.JoinLineWindows).
type Line struct {
	Line    string `json:"line"`
	Windows string `json:"windows"`
	Scanner string `json:"scanner"` // makes a Linux machine a scanner
	Eset    string `json:"eset"`    // the same with ESET beside ClamAV. Empty: that isn't offered
	Until   int64  `json:"until"`
	// LocalOnly is as in Lines. NeedsPermit: without a permit there is no line for a computer, only for a scanner.
	LocalOnly   bool `json:"local_only"`
	NeedsPermit bool `json:"needs_permit"`
}

// NewLine is for one device. The app puts the code of the main key that it knows into the line, so
// it leads only to this server.
func (s *Service) NewLine() (Line, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return Line{}, problem(codeSignedOut, nil)
	}
	known, err := s.known(in)
	if err != nil {
		return Line{}, err
	}
	address := strings.TrimSuffix(in.Address, "/")
	if known.Access != nil && known.Access.Settings.Address != nil {
		address = *known.Access.Settings.Address
	}
	to, at, only, err := s.leads(in, address)
	none := false
	if p, ok := errors.AsType[*Problem](err); ok && p.Code == papers.CodeNeedsPermit {
		none, to, err = true, address, nil
	}
	if err != nil { // before there is a code that nobody can use
		return Line{}, err
	}
	release, err := s.released(context.Background(), in)
	if err != nil {
		return Line{}, err
	}
	var j papers.Join
	if _, err := s.ask(context.Background(), "POST", "/v1/app/joins", nil, &j); err != nil {
		return Line{}, err
	}
	lines, err := linesFor(to, address, j.Code, known.MainKey, text.ID{}, text.ID{}, at, release)
	if err != nil {
		return Line{}, err
	}
	windows, err := papers.JoinLineWindows(to, j.Code, known.MainKey, at)
	if err != nil {
		return Line{}, problem(codeServer, err)
	}
	if none {
		lines.Unix, windows = "", ""
	}
	return Line{lines.Unix, windows, lines.Scanner, lines.Eset, j.Until, only, none}, nil
}

// AddDevice confirms a device whose code the person has compared, with its name and group. newGroup
// is the name of a new one instead.
func (s *Service) AddDevice(list uint64, code, name, group, newGroup string) (Draft, error) {
	s.mu.Lock()
	keys, ok := s.waiting[code]
	scans := s.toScan[code]
	s.mu.Unlock()
	if !ok {
		return Draft{}, problem(codeRequest, nil)
	}
	return s.setDevice(list, func(*rights) (stands, error) { return stands{keys: keys, seen: true, scans: scans}, nil }, name, group, newGroup)
}

// SetDevice gives a device another name or group. Its keys are the confirmed ones, never what the
// server says now.
func (s *Service) SetDevice(list uint64, id, name, group, newGroup string) (Draft, error) {
	return s.setDevice(list, func(r *rights) (stands, error) {
		d, err := s.confirmed(r, id)
		if err == nil && d.target != nil {
			err = problem(codeRequest, errors.New("this one has no keys"))
		}
		return d, err
	}, name, group, newGroup)
}

func (s *Service) confirmed(r *rights, id string) (stands, error) {
	d, ok := s.listed(id)
	if !ok {
		return stands{}, problem(papers.CodeNotFound, nil)
	}
	v := r.device(d)
	if !v.OK {
		return v, problem(codeDevice, v.err)
	}
	return v, nil
}

// setDevice puts an entry for a device into a change. Without a name and a group it keeps those that it has.
func (s *Service) setDevice(number uint64, of func(*rights) (stands, error), name, group, newGroup string) (Draft, error) {
	ctx := context.Background()
	now, list, err := s.devices(ctx)
	if err != nil {
		return Draft{}, err
	}
	r, err := now.shown(number)
	if err != nil {
		return Draft{}, err
	}
	is, err := of(now)
	if err != nil {
		return Draft{}, err
	}
	if name == "" && is.OK {
		name, group = is.Name, is.group.String()
	}
	if groups := r.list.MachineGroups(); is.scans && group == "" && newGroup == "" && len(groups) > 0 { // nobody has a session with it, so the group says nothing
		group = groups[0].ID.String()
	}
	if err := text.CheckName(name); err != nil {
		return Draft{}, problem(codeName, err)
	}
	for _, d := range list {
		if v := r.device(d); v.OK && strings.EqualFold(v.Name, name) && v.keys != is.keys {
			return Draft{}, problem(codeNameTaken, nil)
		}
	}
	c := change{ApprovalAccess: r.change()}
	entry := text.AccessDevice{KeyAgent: is.keys, Name: name, Compared: is.seen}
	if entry.Group, err = r.groupFor(&c.ApprovalAccess, group, newGroup); err != nil {
		return Draft{}, err
	}
	h, err := access.HashOf(entry)
	if err != nil {
		return Draft{}, problem(codeDevice, err)
	}
	c.Devices = []text.AccessDeviceHash{h}
	b, err := text.Bytes(entry)
	if err != nil {
		return Draft{}, problem(codeDevice, err)
	}
	c.devices = []papers.Bytes{b}
	if is.scans {
		c.ApprovalAccess = r.list.AddScanner(c.ApprovalAccess, entry)
	}
	return s.propose(ctx, r, c)
}

// groupFor is the group of a device: one that is there, or a new one with this name.
func (r *rights) groupFor(c *text.ApprovalAccess, group, newGroup string) (id text.ID, err error) {
	if newGroup != "" {
		return r.newGroup(c, newGroup)
	}
	groups := r.list.MachineGroups()
	i := slices.IndexFunc(groups, func(g text.AccessGroup) bool { return g.ID.String() == group })
	if i < 0 {
		return id, problem(codeRequest, errors.New("this group isn't there any more"))
	}
	return groups[i].ID, nil
}

// RemoveDevice takes a device out, with all that are reached through it. It gets no more connections, and
// has to be added anew.
func (s *Service) RemoveDevice(list uint64, id string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		d, err := s.confirmed(r, id)
		if err != nil {
			return err
		}
		c.Gone = []string{access.DeviceName(d.hash)}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, x := range s.list {
			if v := r.device(x); v.OK && v.target != nil && v.target.Through == d.hash {
				c.Gone = append(c.Gone, access.DeviceName(v.hash))
			}
		}
		slices.Sort(c.Gone[1:])
		gone := slices.Clone(c.Gone)
		r.list.DropRules(&c.ApprovalAccess, func(x access.Rule) bool { return slices.Contains(gone, access.DeviceName(x.Device)) })
		return nil
	})
}
