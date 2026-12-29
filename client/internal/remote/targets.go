package remote

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"wg-client/internal/secretstore"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Devices without a program of ours: a switch, a printer, a camera. One that has it reaches them.

const (
	lookWait = 45 * time.Second // the device in between needs up to 30

	codeAddress  = "address"  // neither an IP address nor a name
	codePorts    = "ports"    // none, too many, or the same one twice
	codeIdentity = "identity" // it shows another certificate or host key than when it was added
	codeUnmarked = "unmarked" // it is the same device as a critical one, whose name is in the detail, and isn't marked like that
)

// Target is what the page shows about such a device, all from the signed list.
type Target struct {
	Through   string   `json:"through"` // name of the device that reaches it
	ThroughID string   `json:"through_id"`
	Address   string   `json:"address"`
	At        string   `json:"at"`  // the IP address that counts, if Address is a name and somebody has looked there
	Web       []uint64 `json:"web"` // ports, also those where nothing was found
	SSH       uint64   `json:"ssh"`
	RDP       uint64   `json:"rdp"`
	VNC       uint64   `json:"vnc"`
	Found     bool     `json:"found"`    // somebody has looked there, so it can be opened
	Password  bool     `json:"password"` // its terminal takes nothing else: old encryption
	Mine      bool     `json:"mine"`     // nobody has looked there yet, and this app can: it has made the entry
}

func (r *rights) shownTarget(t *access.Target, all []papers.Device) *Target {
	v := &Target{Through: r.nameOf(t.Through, all), ThroughID: keysName(t.Through), Address: t.Address, Web: append([]uint64{}, t.Web...), SSH: t.SSH, RDP: t.RDP, VNC: t.VNC, Found: t.Found != nil}
	if v.Found {
		v.At = behindName(t.Address, *t.Found)
	}
	v.Password = v.Found && t.Found.SSH != nil && t.Found.SSH.Old
	return v
}

// behindName is the IP address that was found for a name. Somebody on that network can answer falsely just
// then, so the person sees it. "": it was typed as an IP address.
func behindName(typed string, f text.Found) string {
	if typed == f.Address {
		return ""
	}
	return f.Address
}

// nameOf is the name of a device by its keys hash. "": the server doesn't show it.
func (r *rights) nameOf(keys text.Hash, all []papers.Device) string {
	for _, d := range all {
		if v := r.device(d); v.OK && v.hash == keys {
			return v.Name
		}
	}
	return ""
}

// NewTarget is what the person has typed. Exactly this is signed.
type NewTarget struct {
	ID       string   `json:"id"`      // "": a new one. Otherwise it is confirmed anew, with whatever is there now
	Through  string   `json:"through"` // the page's ID of the device that reaches it
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	NewGroup string   `json:"new_group"`
	Address  string   `json:"address"`
	Web      []uint64 `json:"web"`
	SSH      uint64   `json:"ssh"`
	RDP      uint64   `json:"rdp"`
	VNC      uint64   `json:"vnc"`
}

// adding is such a device between the touch and what was found there. A second person has to agree first, perhaps only
// tomorrow, so its secret lies where the app has its others.
type adding struct {
	appside.Adding
	signed *text.Signed // what was found, if the server doesn't have it yet
}

func (l *linked) finderName(t *access.Target) string {
	return "remote-finder/" + l.Address + "/" + l.me.ID + "/" + t.ID.String()
}

// added is nil if somebody else has made this entry of the list.
func (s *Service) added(l *linked, t *access.Target) *adding {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, known := s.adding[t.Stands.Entry]
	if !known {
		if b, err := secretstore.Get(l.finderName(t)); err == nil && len(b) == len(sign.Seeds{}) {
			if x, err := appside.GoOn(*t, sign.Seeds(b)); err == nil {
				a = &adding{Adding: x}
			}
		}
		s.adding[t.Stands.Entry] = a
	}
	return a
}

// compared is a device whose code somebody has compared. Another one could be the server's own, and would lead every password to it.
func (s *Service) compared(r *rights, id string) (stands, error) {
	d, err := s.confirmed(r, id)
	if err == nil && !d.seen {
		err = problem(codeNotCompared, nil)
	}
	return d, err
}

// SetTarget puts it into the list, once a second person has agreed. Only then the device in between looks there: see
// LookThere.
func (s *Service) SetTarget(number uint64, n NewTarget) (Draft, error) {
	if err := text.CheckName(n.Name); err != nil {
		return Draft{}, problem(codeName, err)
	}
	if err := access.CheckAddress(n.Address); err != nil {
		return Draft{}, problem(codeAddress, err)
	}
	ctx := context.Background()
	now, list, err := s.devices(ctx)
	if err != nil {
		return Draft{}, err
	}
	r, err := now.shown(number)
	if err != nil {
		return Draft{}, err
	}
	through, err := s.compared(now, n.Through)
	if err != nil {
		return Draft{}, err
	}
	if through.target != nil {
		return Draft{}, problem(codeRequest, errors.New("this one can't reach others"))
	}
	entry := text.AccessTarget{MainKey: r.list.MainKey, Name: n.Name, Through: through.hash, Address: n.Address, Web: n.Web, SSH: n.SSH, RDP: n.RDP, VNC: n.VNC}
	if n.ID != "" {
		before, err := s.confirmed(now, n.ID)
		if err != nil {
			return Draft{}, err
		}
		if before.target == nil {
			return Draft{}, problem(codeRequest, errors.New("this one has a program of ours"))
		}
		entry.ID = before.target.ID
	}
	for _, d := range list {
		if v := now.device(d); v.OK && strings.EqualFold(v.Name, n.Name) && (v.target == nil || v.target.ID != entry.ID) {
			return Draft{}, problem(codeNameTaken, nil)
		}
	}
	c := change{ApprovalAccess: r.change()}
	if entry.Group, err = r.groupFor(&c.ApprovalAccess, n.Group, n.NewGroup); err != nil {
		return Draft{}, err
	}
	a, err := appside.NewTarget(entry)
	if err != nil {
		return Draft{}, problem(codePorts, err)
	}
	b, err := text.Bytes(a.AccessTarget)
	if err != nil {
		return Draft{}, problem(codeRequest, err)
	}
	c.Devices, c.targets = []text.AccessDeviceHash{a.Stands}, []papers.Bytes{b}
	// What leads to a critical device through the same one gets its mark with it. Without that it would open nothing.
	all, after := s.targets(r.rights, a.Target), r.list.With(c.ApprovalAccess)
	for _, t := range all {
		if o := after.Unmarked(t, all); o != nil {
			c.Critical = append(c.Critical, t.Mark(uint64(after.Others(o.Stands.Keys))))
		}
	}
	c.done = func() {
		_ = secretstore.Put(r.finderName(&a.Target), a.Secret[:]) // without it the app only has to go on running
		s.mu.Lock()
		defer s.mu.Unlock()
		s.adding[a.Stands.Entry] = &adding{Adding: a}
	}
	return s.propose(ctx, r, c)
}

// Seen is what the device in between has found there.
type Seen struct {
	Web   bool   `json:"web"`
	SSH   bool   `json:"ssh"`
	RDP   bool   `json:"rdp"`
	VNC   bool   `json:"vnc"`
	Plain bool   `json:"plain"` // a page without encryption
	Old   bool   `json:"old"`   // something needs old encryption
	At    string `json:"at"`    // as in Target
	Same  string `json:"same"`  // name of a device that is the same one: at the same address, or with the same SSH host key
	Like  string `json:"like"`  // name of one that shows the same certificate, so it could be the same
	// Hidden are so many others with which nobody can compare it. See beside.targets.
	Hidden int `json:"hidden"`
}

// begun is such a device that stands in the list now, and that this app has put there.
func (s *Service) begun(id string) (r *rights, a *adding, err error) {
	if r, _, err = s.devices(context.Background()); err != nil {
		return nil, nil, err
	}
	d, err := s.confirmed(r, id)
	if err != nil {
		return nil, nil, err
	}
	if d.target != nil && d.target.Found == nil {
		a = s.added(r.linked, d.target)
	}
	if a == nil {
		return nil, nil, problem(codeNothing, nil)
	}
	return r, a, nil
}

// LookThere has the device in between look at what somebody has just added. It logs in nowhere.
func (s *Service) LookThere(id string) (Seen, error) {
	r, a, err := s.begun(id)
	if err != nil {
		return Seen{}, err
	}
	through, err := s.compared(r, keysName(a.Through))
	if err != nil {
		return Seen{}, err
	}
	var got papers.Seen
	if _, err := s.ask(context.Background(), "POST", "/v1/app/targets/"+a.ID.String()+"/look", nil, &got); err != nil {
		return Seen{}, err
	}
	if got.Seen == nil {
		if !slices.Contains(papers.LookWhys, got.Why) {
			got.Why = papers.LookNoAnswer
		}
		return Seen{}, &Problem{Code: "look-" + got.Why}
	}
	f, err := a.Saw(*got.Seen, through.keys)
	if err != nil {
		return Seen{}, problem(codeServer, err)
	}
	out := Seen{Web: len(f.Web) > 0, SSH: f.SSH != nil, RDP: f.RDP != nil, VNC: f.VNC, Old: f.SSH != nil && f.SSH.Old, At: behindName(a.Address, f)}
	here := a.Target
	here.Found = &f
	all, hidden := s.beside(context.Background(), r).targets(r.list)
	if o := r.list.Unmarked(here, all); o != nil { // neither the server nor the device in between would take it
		return Seen{}, &Problem{codeUnmarked, o.Name}
	}
	out.Hidden = hidden
	for _, t := range all {
		if t.ID == a.ID && !t.Known() {
			out.Hidden--
		} else if t.ID != a.ID && t.SameAs(here) {
			out.Same = t.Name
		} else if t.ID != a.ID && t.Like(here) {
			out.Like = t.Name
		}
	}
	for _, w := range f.Web {
		out.Plain, out.Old = out.Plain || w.Certificate == nil, out.Old || w.Old
	}
	return out, nil
}

// KeepTarget makes fast what was found. From then on only this address, certificate and host key count. Without old,
// what needs old encryption is left out.
func (s *Service) KeepTarget(id string, old bool) error {
	r, a, err := s.begun(id)
	if err == nil {
		_, err = s.compared(r, keysName(a.Through))
	}
	if err != nil {
		return err
	}
	if a.signed == nil {
		found, err := a.Finish(old)
		if errors.Is(err, access.ErrNothing) {
			return problem(codeNothing, err)
		} else if err != nil {
			return problem(codeRequest, err)
		}
		a.signed = &found
	}
	if _, err = s.ask(context.Background(), "POST", "/v1/app/targets/"+a.ID.String()+"/found", a.signed, nil); err != nil {
		return err
	}
	_ = secretstore.Delete(r.finderName(&a.Target))
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.adding, a.Stands.Entry)
	return nil
}
