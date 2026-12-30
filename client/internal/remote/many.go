package remote

import (
	"context"
	"errors"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Letting in many computers at once: those that have come with the installer of one group and fit. All others stand apart, and
// are added one by one, after comparing the code.

// Arrived are the computers for one group.
type Arrived struct {
	GroupID string     `json:"group_id"`
	Group   string     `json:"group"`
	List    []Newcomer `json:"list"` // those that fit come first
}

// Newcomer is a computer as it calls itself. Only its address says the server.
type Newcomer struct {
	ID      string `json:"id"`
	Code    string `json:"code"`
	Name    string `json:"name"`
	User    string `json:"user"` // who is signed in there
	System  string `json:"system"`
	Address string `json:"address"`
	Asked   int64  `json:"asked"`
	Outside bool   `json:"outside"`            // it asks from outside the local network and the VPN, or its installer was for that, so it isn't ticked
	NoLocal bool   `json:"no_local,omitempty"` // the server has neither, so its address says nothing, and it isn't ticked either
	Proven  bool   `json:"proven"`             // it has come with an installer that this app has made, so nobody has to compare its code
}

func shownNewcomer(n appside.Newcomer) Newcomer {
	return Newcomer{ID: keysName(n.Hash), Code: n.Code, Name: n.Name, User: n.User, System: strings.TrimSpace(n.Version), Address: n.Address, Asked: n.Asked, Outside: (!n.Near && !n.NoLocal) || n.Outside, NoLocal: !n.Near && n.NoLocal && !n.Outside, Proven: n.Proven}
}

// arrive sorts those that wait. names are those of all devices in the list.
func (s *Service) arrive(ctx context.Context, r *rights, waiting []papers.WaitingDevice, names []string) (many []Arrived, single []Waiting) {
	many, single = []Arrived{}, []Waiting{}
	keys, ready, scans := map[string]text.KeyAgent{}, map[string]appside.Newcomer{}, map[string]bool{}
	alone := func(n appside.Newcomer) {
		keys[n.Code], scans[n.Code] = n.Keys, n.Scanner
		w := Waiting{Code: n.Code, Computer: n.Name, System: strings.TrimSpace(n.Version), Address: n.Address, User: n.User, Asked: n.Asked, Apart: n.Apart, Scanner: n.Scanner}
		if n.Apart != appside.ApartGroup && n.Group != (text.ID{}) {
			w.GroupID = n.Group.String()
		}
		single = append(single, w)
	}
	proves, err := s.prover(ctx, r)
	if err != nil {
		proves = func(appside.Newcomer) bool { return false }
	}
	inGroup := map[text.ID]bool{}
	for _, g := range r.list.MachineGroups() {
		inGroup[g.ID] = true
		a := Arrived{GroupID: g.ID.String(), Group: g.Name, List: []Newcomer{}}
		for _, n := range appside.Newcomers(r.list, g.ID, waiting, names) {
			switch n.Apart {
			case appside.ApartGroup, appside.ApartOne: // of another one, or below
			case "", appside.ApartAddress, appside.ApartOutside:
				ready[keysName(n.Hash)] = n // LetIn looks itself who proves it then
				n.Proven = proves(n)
				x := shownNewcomer(n)
				a.List = append(a.List, x)
			default:
				alone(n)
			}
		}
		if len(a.List) > 0 {
			many = append(many, a)
		}
	}
	for _, n := range appside.Newcomers(r.list, text.ID{}, waiting, names) { // with a line for one device, or for a group that is gone
		if !inGroup[n.Group] {
			alone(n)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting, s.arrived, s.toScan = keys, ready, scans
	return many, single
}

// prover finds out which installers of this app still prove something at this moment: nobody has stopped them, their time isn't over, and not as many
// computers as they are for stand in the list or in a change that waits. What it gives says whether a computer proves that it came with one of
// them, for its group. One that was in the list before proves nothing with its old question, which the server could show again.
func (s *Service) prover(ctx context.Context, r *rights) (proves func(appside.Newcomer) bool, err error) {
	var all []papers.Installer
	if len(r.known.Installers) > 0 {
		if _, err := s.ask(ctx, "GET", "/v1/app/installers", nil, &all); err != nil {
			return nil, err
		}
	}
	left := map[text.ID]int{}
	for _, i := range all {
		if o, ours := r.known.Installers[i.ID.String()]; ours && !i.Stopped && o.runs() {
			left[i.ID] = o.Computers
		}
	}
	if len(left) > 0 {
		look, devices := s.beside(ctx, r), slices.Clone(r.list.Devices)
		for _, w := range r.list.Waiting {
			devices = append(devices, w.Change.Devices...)
		}
		for _, h := range devices {
			if e, ok := look.entry(h); ok {
				left[e.Installer]--
			}
		}
	}
	return func(n appside.Newcomer) bool {
		o, group := r.known.Installers[n.Installer.String()], n.Group
		_, before := r.known.Confirmed[keysName(n.Hash)]
		if before || !n.Near && !n.NoLocal || n.Outside || left[n.Installer] <= 0 || group != o.Group || n.Proof == nil || *n.Proof != papers.ProofOf(o.Secret, n.Installer, group, n.Hash) {
			return false
		}
		left[n.Installer]--
		return true
	}, nil
}

// LetIn lets in all that the person has ticked, with one touch for all of them. Then the second person sees the same.
func (s *Service) LetIn(list uint64, group string, ids []string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		id, err := r.groupFor(nil, group, "")
		if err != nil {
			return err
		}
		var ticked []appside.Newcomer
		s.mu.Lock()
		for _, x := range ids {
			if n, ok := s.arrived[x]; ok && n.Group == id {
				ticked = append(ticked, n)
			}
		}
		s.mu.Unlock()
		if len(ticked) != len(ids) {
			return problem(codeRequest, errors.New("one of these doesn't wait any more"))
		}
		proves, err := s.prover(context.Background(), r)
		if err != nil {
			return err
		}
		for i := range ticked {
			ticked[i].Proven = proves(ticked[i])
		}
		if c.devices, err = appside.LetIn(&c.ApprovalAccess, id, ticked); err != nil {
			return problem(codeRequest, err)
		}
		return nil
	})
}

// ReplaceDevice is for a computer that has lost its keys, or was installed anew: it takes the place of an entry, with its name, its
// group and its mark. The person has compared its code.
func (s *Service) ReplaceDevice(list uint64, code, id string) (Draft, error) {
	s.mu.Lock()
	keys, ok := s.waiting[code]
	scans := s.toScan[code]
	s.mu.Unlock()
	if !ok {
		return Draft{}, problem(codeRequest, nil)
	}
	return s.simply(list, func(r *rights, c *change) error {
		old, err := s.confirmed(r, id)
		if err == nil && old.target != nil {
			err = problem(codeRequest, errors.New("this one has no agent"))
		}
		if err != nil {
			return err
		}
		entry := text.AccessDevice{KeyAgent: keys, Name: old.Name, Group: old.group, Compared: true}
		h, e1 := access.HashOf(entry)
		b, e2 := text.Bytes(entry)
		if err := errors.Join(e1, e2); err != nil {
			return problem(codeDevice, err)
		}
		c.Gone, c.Devices, c.devices = []string{access.DeviceName(old.hash)}, []text.AccessDeviceHash{h}, []papers.Bytes{b}
		if n := r.list.Others(old.hash); n > 0 {
			c.Critical = []text.AccessCritical{{Device: h.Keys, Through: h.Keys, Others: uint64(n)}}
		}
		if err := r.moveRules(&c.ApprovalAccess, old.hash, h.Keys); err != nil {
			return err
		}
		if scans {
			c.ApprovalAccess = r.list.AddScanner(c.ApprovalAccess, entry)
		}
		return nil
	})
}

// CompareDevice says that the person has compared the code of a device that was let in among many.
func (s *Service) CompareDevice(list uint64, id, code string) (Draft, error) {
	return s.setDevice(list, func(r *rights) (stands, error) {
		d, err := s.confirmed(r, id)
		if err == nil && (d.target != nil || text.ShortCode(d.hash) != code) {
			err = problem(codeRequest, errors.New("this isn't the code of this device"))
		}
		d.seen = true
		return d, err
	}, "", "", "")
}

// newcomers of a change that waits, for the second person: the same as the first one has seen, as far as they still ask.
func (r *rights) newcomers(w access.Waiting, waiting []papers.WaitingDevice) (out []Newcomer) {
	for _, n := range appside.Newcomers(r.list, text.ID{}, waiting, nil) {
		if slices.ContainsFunc(w.Change.Devices, func(h text.AccessDeviceHash) bool { return h.Keys == n.Hash }) {
			out = append(out, shownNewcomer(n))
		}
	}
	return out
}
