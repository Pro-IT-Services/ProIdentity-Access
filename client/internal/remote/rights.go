package remote

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

const (
	codeNoRight = "no-right" // on this device
	codeRequest = "other-request"
	codeName    = "name"
	codeNothing = "nothing"     // to confirm
	codeViewer  = "last-viewer" // nobody would see recordings any more
	codeKeyGoes = "key-goes"    // the touched key is the one that shall be removed
)

// rights is the access list as this app has checked it, step by step from the main key that it
// knows, and what the server keeps for this person.
type rights struct {
	*linked
	known *knownServer
	list  access.List
	me    text.AccessPerson // without keys if this person isn't in the list yet
	got   papers.Access
	pc    *thisComputer // with which this person confirms here, with the code from the phone. nil: not here
	// onlyKey: what comes is about a critical device, or something else for which a code isn't enough.
	onlyKey bool
}

// rights loads the new steps. Only what follows the known list counts, so a hacked server can
// neither change it nor go back.
func (s *Service) rights(ctx context.Context) (*rights, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return nil, problem(codeSignedOut, nil)
	}
	known, err := s.known(in)
	if err != nil {
		return nil, err
	}
	r := &rights{known: known}
	list, after := known.Access, uint64(0)
	if list != nil {
		after = list.Number
	}
	if r.linked, err = s.ask(ctx, "GET", fmt.Sprintf("/v1/app/access?after=%d", after), nil, &r.got); err != nil {
		return nil, err
	}
	if r.Client != in.Client {
		return nil, problem(codeSignedOut, nil)
	}
	var devices []text.AccessDeviceHash
	steps := map[uint64]string{}
	alerts := map[string][]Alert{r.linked.me.ID: nil}
	for id := range known.Told { // these steps come only once, also for whoever else signs in here
		alerts[id] = nil
	}
	look := s.beside(ctx, r)
	first := false
	if list != nil && known.Told[r.linked.me.ID] == nil { // whoever isn't in the list yet has nothing to hear
		_, first = list.Person(r.linked.me.ID)
	}
	if first {
		if alerts[r.linked.me.ID], err = s.toldBefore(ctx, r, *list, look); err != nil {
			return nil, err
		}
	}
	for _, step := range r.got.Steps {
		l, by, err := access.Next(known.MainKey, list, step)
		if err == nil && l.Server != known.ServerID {
			err = errors.New("the access list is for another server")
		}
		if err != nil {
			return nil, problem(codeAccess, err)
		}
		if list != nil {
			for id := range alerts {
				for _, a := range s.told(id, *list, l, by, step, look.entry) {
					a.Seen = a.Seen && id == r.linked.me.ID // whoever has just done it
					alerts[id] = append(alerts[id], a)
				}
			}
		}
		list, devices = &l, append(devices, l.Devices...)
		steps[l.Number] = keysName(l.Hash)
	}
	if list == nil {
		return nil, problem(codeAccess, errors.New("the server shows no access list"))
	}
	if len(r.got.Steps) > 0 || first {
		if err := s.memory.newerAccess(in.Address, *list, steps, devices, alerts); err != nil {
			return nil, err
		}
		if r.known, err = s.known(in); err != nil {
			return nil, err
		}
	}
	r.list = *list
	if r.got.Newer > list.Number && r.got.Newer-list.Number > farAhead {
		r.got.Newer = 0
	}
	if r.me, ok = list.Person(r.linked.me.ID); !ok {
		r.me = text.AccessPerson{ID: r.linked.me.ID, Username: r.linked.me.Username}
	}
	r.pc, err = here(r.known, r.me)
	return r, err
}

// toldBefore is for somebody who uses this computer for the first time: what has happened until the list that is known here.
// It is only for reading. What counts goes on from the known list, so these steps have to lead exactly to that one.
func (s *Service) toldBefore(ctx context.Context, r *rights, known access.List, look *beside) (alerts []Alert, err error) {
	var got papers.Access
	if _, err := s.ask(ctx, "GET", "/v1/app/access?after=0", nil, &got); err != nil {
		return nil, err
	}
	var list *access.List
	for _, step := range got.Steps {
		l, by, err := access.Next(r.known.MainKey, list, step)
		if err != nil {
			return nil, problem(codeAccess, err)
		}
		if l.Number > known.Number {
			if list == nil { // a new whole list, which is told like every new step
				return nil, nil
			}
			break
		}
		if list != nil {
			alerts = append(alerts, s.told(r.linked.me.ID, *list, l, by, step, look.entry)...)
		}
		list = &l
	}
	if list == nil || list.Number != known.Number || list.Hash != known.Hash {
		return nil, problem(codeAccess, errors.New("the server shows other steps than those that have led to the list that is known here"))
	}
	return alerts, nil
}

// farAhead is more steps than anybody will ever sign. A hacked server could say that a device knows
// the highest number there is: after a whole list with that one no step would ever be possible again.
const farAhead = 1 << 20

// asShown is the list that the page showed when the person began to change something. Everything that
// is signed goes this one way: it is made from this list and from what the page gives back, and never
// from what has come since. So nobody signs something else than what was on the screen, be it because
// a colleague was faster or because the server is hacked.
type asShown struct{ *rights }

func (r *rights) shown(list uint64) (asShown, error) {
	if r.got.Newer > 0 { // whatever is signed now, neither this server nor the devices would take
		return asShown{}, problem(codeOlder, fmt.Errorf("a device knows list %d", r.got.Newer))
	}
	if r.list.Number != list {
		return asShown{}, problem(papers.CodeOldList, fmt.Errorf("the page shows list %d, and now it is number %d", list, r.list.Number))
	}
	return asShown{r}, nil
}

func (s *Service) asShown(ctx context.Context, list uint64) (asShown, error) {
	r, err := s.rights(ctx)
	if err != nil {
		return asShown{}, err
	}
	return r.shown(list)
}

// known is what the app remembers about this server.
func (s *Service) known(in SignIn) (*knownServer, error) {
	k, err := s.memory.server(in.Address)
	if err == nil && k == nil {
		err = problem(codeUnknown, nil)
	}
	return k, err
}

// Access is what the pages "Security keys" and "Who may what" show, all from the signed list.
type Access struct {
	List       uint64   `json:"list"`       // its number. The page gives it back with every change
	Server     string   `json:"server"`     // code of the main key, for a colleague's new app
	Registered bool     `json:"registered"` // has something that counts: a security key or a phone
	Manage     bool     `json:"manage"`     // may confirm changes
	Agrees     bool     `json:"agrees"`     // a rule asks for this person's yes
	Recordings bool     `json:"recordings"`
	Phone      bool     `json:"phone"`    // may approve on the phone, too
	Older      bool     `json:"older"`    // the server was put back to an older state: only the recovery file helps
	OlderOn    string   `json:"older_on"` // the device that knows newer steps, and who has signed them, as the server says. "": this person may not hear which one
	OlderBy    []string `json:"older_by"`
	// OlderHere: this app doesn't know these steps either, so after the recovery file only this person has rights.
	OlderHere bool       `json:"older_here"`
	Keys      []Key      `json:"keys"`      // this person's
	Own       string     `json:"own"`       // code of the key that this app has registered and that waits for a colleague
	Foreign   bool       `json:"foreign"`   // a key waits in this person's name that this app doesn't know
	Next      bool       `json:"next"`      // a further key is registered, and a present one has to confirm it
	Further   string     `json:"further"`   // code of a further key that has been confirmed so and waits for a second person
	Phones    []Key      `json:"phones"`    // this person's
	AddPhone  bool       `json:"add_phone"` // the server can ask phones
	OwnPhone  *OwnPhone  `json:"own_phone,omitempty"`
	Codes     bool       `json:"codes"`     // the company lets people confirm with the code from the phone
	Code      bool       `json:"code"`      // this person does so on this computer
	Computers []Key      `json:"computers"` // all of this person's
	Joins     *Joins     `json:"joins,omitempty"`
	Joining   bool       `json:"joining,omitempty"` // this computer is such a further one, and the first one hasn't let it in yet
	NewPhones []NewPhone `json:"new_phones"`        // whose codes don't count at the moment: one's own, and all others for those who may confirm
	Waiting   []Asks     `json:"waiting"`           // keys and phones of others, only for those who may confirm
	Colleague bool       `json:"colleague"`         // somebody else may confirm, too
	Two       bool       `json:"two"`               // there was a second person who may confirm. Without one nothing else can be given
	OneAdmin  bool       `json:"one_admin"`         // unless the company has chosen one admin: then each who may confirm does it alone
	Confirm   int        `json:"confirm"`           // so many people may confirm now
	Critical  int        `json:"critical"`          // so many devices need others who agree
	Docker    bool       `json:"docker"`            // as in State
	Quiet     bool       `json:"quiet"`             // nobody is told that somebody watches live
	Checked   bool       `json:"checked"`           // a scanner has to look at copied files first
	Scanners  int        `json:"scanners"`
	People    []Person   `json:"people"`
	Roles     []Role     `json:"roles"`
	Groups    []Group    `json:"groups"`
	News      News       `json:"news"`
}

type Key struct {
	ID          string `json:"id"`
	Model       string `json:"model"`
	Code        string `json:"code"`
	NotCompared bool   `json:"not_compared"` // a phone whose code nobody has compared
	Here        bool   `json:"here"`         // a computer: this one
}

// Asks is somebody's security key or phone that waits. Everything in it is checked, but only the code
// says whose it is.
type Asks struct {
	Person   string `json:"person"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Computer string `json:"computer"`
	Model    string `json:"model"`
	Code     string `json:"code"`
	Before   bool   `json:"before"`  // this person has another key, which it replaces
	Several  bool   `json:"several"` // more than one waits for this person, so one may be a stranger's
	Phone    bool   `json:"phone"`   // it is a phone. Then without Model and Before
	ByCode   bool   `json:"by_code"` // a computer: this person has no security key. Model is its name
	Reset    bool   `json:"reset"`   // a phone that ProIdentity took after a reset of the account: more care
	Root     bool   `json:"root"`    // somebody has typed its code on the server, for the second person who may confirm
}

type Person struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Name      string `json:"name"`
	Me        bool   `json:"me"`
	Keys      []Key  `json:"keys"`
	Computers []Key  `json:"computers"`
	Phones    []Key  `json:"phones"`
	Rights
	Limited []Limited `json:"limited"`
}

// Limited is an access of somebody that ends by itself.
type Limited struct {
	Device string   `json:"device"` // as the page calls it
	Name   string   `json:"name"`
	Kinds  []string `json:"kinds"`
	Until  int64    `json:"until"`
}

type Role struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	People  []string `json:"people"`  // usernames, as the signed list has them
	Without []string `json:"without"` // members who have no security key yet, as the server names them
	Rights
}

// Rights are of a person or a role. A role has only groups.
type Rights struct {
	Manages    bool    `json:"manages"`
	Recordings bool    `json:"recordings"`
	Alone      bool    `json:"alone"` // opens critical devices without others
	Groups     []Grant `json:"groups"`
}

type Grant struct {
	Group    string `json:"group"` // its ID
	Terminal bool   `json:"terminal"`
	Watch    bool   `json:"watch"`
	Screen   bool   `json:"screen"`  // sees and controls
	See      bool   `json:"see"`     // only sees
	Direct   bool   `json:"direct"`  // one of the two, and the person at the PC isn't asked
	Web      bool   `json:"web"`     // opens web pages of devices without a program of ours
	Desktop  bool   `json:"desktop"` // opens Remote Desktop, and VNC
	// Files to the device and from it, for whoever has a terminal, controls the screen or has a Remote Desktop.
	CopyTo   bool `json:"copy_to"`
	CopyFrom bool `json:"copy_from"`
}

// kinds of a grant, in the order in which they are signed.
func (g Grant) kinds() (kinds []string) {
	files := g.Terminal || g.Screen || g.Desktop
	for _, x := range []struct {
		has  bool
		kind string
	}{{g.Terminal, text.SessionTerminal}, {g.Watch, text.SessionWatch}, {g.Screen, text.SessionScreen}, {g.See && !g.Screen, text.SessionScreenView}, {g.Web, text.SessionWeb}, {g.Desktop, text.SessionDesktop}, {g.Direct && (g.Screen || g.See), text.RightDirect},
		{g.CopyTo && files, text.AbilityCopyTo}, {g.CopyFrom && files, text.AbilityCopyFrom}} {
		if x.has {
			kinds = append(kinds, x.kind)
		}
	}
	return kinds
}

type Group struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Unscanned bool   `json:"unscanned"` // files that no scanner could check, the critical devices too. A threat never
}

func (s *Service) keysOf(p text.AccessPerson) []Key {
	out := []Key{}
	for i, k := range access.Keys(p) {
		id, err := k.ID()
		if err != nil {
			continue
		}
		out = append(out, Key{ID: fmt.Sprintf("%x", id), Code: text.ShortCode(id), Model: s.model(id, p.Keys[i])})
	}
	return out
}

// model is what the maker's proof says. The page asks for all keys every few seconds, so each one
// is looked at once.
func (s *Service) model(id text.Hash, k text.AccessKey) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.models[id]
	if !ok {
		if r, err := text.Read[text.ApprovalRegisterKey](k.Registration); err == nil {
			found, _ := s.policy.Check(r, k.Object, nil)
			name = found.Model.Name
		}
		s.models[id] = name
	}
	return name
}

func (r *rights) of(who string) []Grant {
	out := []Grant{}
	for _, g := range r.list.Grants {
		if g.Who == who && !access.HoldsRule(g.Group) {
			has := func(kind string) bool { return slices.Contains(g.Kinds, kind) }
			out = append(out, Grant{g.Group.String(), has(text.SessionTerminal), has(text.SessionWatch), has(text.SessionScreen), has(text.SessionScreenView), has(text.RightDirect),
				has(text.SessionWeb), has(text.SessionDesktop), has(text.AbilityCopyTo), has(text.AbilityCopyFrom)})
		}
	}
	return out
}

func (r *rights) groups() []Group {
	out := []Group{}
	for _, g := range r.list.MachineGroups() {
		out = append(out, Group{g.ID.String(), g.Name, g.Unscanned})
	}
	slices.SortFunc(out, func(a, b Group) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func name(n *string) string {
	if n == nil {
		return ""
	}
	return *n
}

func (s *Service) Access() (Access, error) {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return Access{}, err
	}
	code, err := mainKeyCode(r.known.MainKey)
	if err != nil {
		return Access{}, problem(codeMemory, err)
	}
	out := Access{List: r.list.Number, Server: code, Registered: r.signs() || r.phone(), Codes: r.list.Settings.Codes, Code: r.pc != nil, Computers: computersOf(r.me, r.pc), NewPhones: r.newPhones(), Manage: r.me.Manages, Agrees: r.list.Agrees(r.me.ID), Recordings: r.me.Recordings, Phone: r.phone(), Docker: r.got.Docker, Older: r.got.Newer > 0, OlderHere: r.behind(), OlderOn: r.got.NewerOn, OlderBy: append([]string{}, r.got.NewerBy...), Keys: s.keysOf(r.me),
		Phones: phonesOf(r.me), AddPhone: r.got.AddPhone, Waiting: []Asks{}, People: []Person{}, Roles: []Role{}, Groups: r.groups(), Two: r.list.Two, OneAdmin: r.list.Settings.OneAdmin, Critical: len(r.list.Critical), Colleague: r.colleague(), Quiet: r.list.Settings.Quiet, Checked: r.list.Settings.Checked, Scanners: len(r.list.Scanners), Further: s.further(r)}
	look := s.beside(ctx, r)
	for _, p := range r.list.People {
		me, limited := p.ID == r.me.ID, []Limited{}
		if me || r.me.Manages { // the others hear nothing of devices that they don't see
			limited = r.limited(p.ID, look)
		}
		if p.Manages && access.Signs(p) {
			out.Confirm++
		}
		out.People = append(out.People, Person{ID: p.ID, Username: p.Username, Name: name(p.Name), Me: me, Keys: s.keysOf(p), Computers: computersOf(p, r.pc), Phones: phonesOf(p),
			Rights: Rights{p.Manages, p.Recordings, p.Alone, r.of(access.PersonName(p.ID))}, Limited: limited})
	}
	for _, x := range r.list.Roles {
		role := Role{ID: x.ID, Name: x.Name, People: []string{}, Without: []string{}, Rights: Rights{Groups: r.of(access.RoleName(x.ID))}}
		for _, id := range x.People {
			who := id
			if p, ok := r.list.Person(id); ok {
				who = p.Username
			}
			role.People = append(role.People, who)
		}
		out.Roles = append(out.Roles, role)
	}
	newKeys, mine, own := map[string]papers.WaitingKey{}, r.known.Registered[r.me.ID], -1
	out.Joins, _ = s.joins(r)
	for _, w := range r.got.Waiting {
		if w.Person == r.me.ID && w.New != nil && len(w.Proof) > 0 {
			out.Joining = out.Joining || r.pc == nil && joining(r, w)
			continue // a further computer that proves itself: Joins
		}
		into, k, err := s.newKey(r, w)
		if err != nil {
			continue // it couldn't be confirmed anyway
		}
		if w.Person == r.me.ID {
			// Somebody with this person's password can let a key wait here, too, and the server can
			// show whatever it wants. So the page gets no code but that of a key from this app.
			if i := slices.Index(mine, k.Code); i < 0 {
				out.Foreign = true
			} else if i > own { // the newest one
				own, out.Own = i, k.Code
			}
			continue
		}
		newKeys[k.Code] = w
		if !r.proposed(func(p text.AccessPerson) bool {
			return p.ID == w.Person && into.in(p)
		}) {
			out.waits(k)
		}
	}
	newPhones := map[string]papers.WaitingPhone{}
	for _, w := range r.got.Phones {
		phone, k, err := r.newPhone(w)
		if err != nil {
			continue
		}
		if newPhones[k.Code] = w; w.Person == r.me.ID {
			out.OwnPhone = &OwnPhone{k}
		}
		confirms := w.Person != r.me.ID || out.OneAdmin && r.me.Manages // otherwise others confirm it
		if confirms && !r.proposed(func(p text.AccessPerson) bool {
			return p.ID == w.Person && slices.ContainsFunc(p.Phones, access.SamePhone(phone))
		}) {
			out.waits(k)
		}
	}
	if out.News, err = s.news(ctx, r, look); err != nil {
		return Access{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newKeys, s.newPhones, out.Next = newKeys, newPhones, s.registered != nil
	return out, nil
}

// colleague says whether somebody else may confirm changes, too.
func (r *rights) colleague() bool {
	return slices.ContainsFunc(r.list.People, func(p text.AccessPerson) bool { return p.ID != r.me.ID && p.Manages && access.Signs(p) })
}

// proposed says whether somebody has compared the code already, so that a change with this key or phone waits: then it
// stands there, for the second person.
func (r *rights) proposed(has func(text.AccessPerson) bool) bool {
	return slices.ContainsFunc(r.list.Waiting, func(w access.Waiting) bool { return slices.ContainsFunc(w.Change.People, has) })
}

func (a *Access) waits(k Asks) {
	for i, o := range a.Waiting {
		if o.Phone == k.Phone && (o.Person == k.Person || o.Username == k.Username) {
			a.Waiting[i].Several, k.Several = true, true
		}
	}
	a.Waiting = append(a.Waiting, k)
}

// newOne is a security key or a computer that waits.
type newOne struct {
	key text.AccessKey
	pc  *text.AccessComputer
}

func (n newOne) in(p text.AccessPerson) bool {
	if n.pc != nil {
		return slices.Contains(p.Computers, *n.pc)
	}
	return slices.ContainsFunc(p.Keys, func(o text.AccessKey) bool { return bytes.Equal(o.Credential, n.key.Credential) })
}

// newKey checks one that waits, a security key with the maker's proof, as everybody will who relies on it.
func (s *Service) newKey(r *rights, w papers.WaitingKey) (n newOne, a Asks, err error) {
	before, _ := r.list.Person(w.Person)
	if err := r.sameNames(w.Person, w.Username, w.Name); err != nil {
		return n, a, problem(codeRequest, err)
	}
	a = Asks{Person: w.Person, Username: w.Username, Name: w.Name, Computer: w.Computer, Before: access.Signs(before), Root: w.Root, ByCode: w.New != nil}
	if w.New != nil && w.Secret != nil {
		c, code, err := access.NewComputer(r.known.ServerID, w.Person, w.Register, w.New, *w.Secret, w.HPKE)
		a.Code, a.Model = code, c.Name
		return newOne{pc: &c}, a, err
	}
	k, found, code, err := s.newSecurity(r, w)
	a.Code, a.Model = code, found
	return newOne{key: k}, a, err
}

func (s *Service) newSecurity(r *rights, w papers.WaitingKey) (k text.AccessKey, model, code string, err error) {
	k, code, err = access.NewKey(s.policy, r.known.ServerID, w.Person, w.Register, w.Object, w.HPKE)
	if err != nil {
		return k, "", "", err
	}
	v, err := text.Read[text.ApprovalRegisterKey](w.Register)
	if err != nil {
		return k, "", "", err
	}
	if v.Username != w.Username {
		return k, "", "", problem(codeRequest, nil)
	}
	found, err := s.policy.Check(v, k.Object, nil)
	return k, found.Model.Name, code, err
}

// sameNames: a hacked server can't let something wait in the place of somebody else in the list.
func (r *rights) sameNames(id, username, name string) error {
	if name != "" && text.CheckName(name) != nil ||
		slices.ContainsFunc(r.list.People, func(p text.AccessPerson) bool { return (p.ID == id) != (p.Username == username) }) {
		return errors.New("the server names this person otherwise")
	}
	return nil
}

// RegisterKey asks for two touches of a new security key. A first one then waits for a colleague.
// A further one has to be confirmed with a present one: ConfirmOwn.
func (s *Service) RegisterKey() error {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return err
	}
	k, err := s.register(ctx, r)
	if err != nil {
		return err
	}
	if !r.signs() {
		return s.send(ctx, r, k)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registered = &furtherKey{Registered: *k}
	return nil
}

// send lets a new key wait on the server. The app first remembers its code: see Access.Own.
func (s *Service) send(ctx context.Context, r *rights, k *appside.Registered) error {
	code, err := k.Code()
	if err != nil {
		return keyProblem(err)
	}
	if err := s.memory.registered(r.Address, r.me.ID, code); err != nil {
		return err
	}
	_, err = s.ask(ctx, "POST", "/v1/app/keys", k.NewKey, nil)
	return err
}

// furtherKey is a new security key of somebody who has one already.
type furtherKey struct {
	appside.Registered
	sent bool // the server has it. It takes each one only once
}

func (s *Service) askRegister(ctx context.Context, r *rights) (v text.ApprovalRegisterKey, err error) {
	var asked papers.Asked
	if _, err := s.ask(ctx, "POST", "/v1/app/keys/ask", nil, &asked); err != nil {
		return v, err
	}
	if v, err = read[text.ApprovalRegisterKey](asked); err != nil {
		return v, err
	}
	if v.Server != r.known.ServerID || v.Person != r.me.ID || v.Username != r.me.Username {
		return v, problem(codeAsks, errors.New("the security key would be registered for somebody else"))
	}
	return v, nil
}

func (s *Service) register(ctx context.Context, r *rights) (*appside.Registered, error) {
	v, err := s.askRegister(ctx, r)
	if err != nil {
		return nil, err
	}
	var all [][]byte // also those of others: one key for two people would be one person who signs twice
	for _, p := range r.list.People {
		for _, k := range p.Keys {
			if p.ID == r.me.ID || !s.host.OneKey {
				all = append(all, k.Credential)
			}
		}
	}
	return s.newSecurityKey(ctx, v, all, r.got.Locked)
}

// newSecurityKey asks for two touches. The caller has compared server and person in v.
func (s *Service) newSecurityKey(ctx context.Context, v text.ApprovalRegisterKey, all [][]byte, present []papers.Locked) (*appside.Registered, error) {
	var k appside.Registered
	err := s.useKey(ctx, func(ctx context.Context, key securitykey.Token) (err error) {
		k, err = appside.Register(ctx, key, s.policy, v, all, present...)
		return err
	})
	return &k, err
}

// ConfirmOwn adds the further key with one touch of a present one. Then somebody who may confirm agrees.
func (s *Service) ConfirmOwn(list uint64) (Draft, error) {
	s.mu.Lock()
	k := s.registered
	s.mu.Unlock()
	if k == nil {
		return Draft{}, problem(codeNothing, nil)
	}
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	me := r.me
	me.Keys = append(slices.Clone(me.Keys), k.Access)
	c := r.change()
	c.People = []text.AccessPerson{me}
	return s.propose(ctx, r, change{ApprovalAccess: c, unlock: func(own hpke.PrivateKey, n *papers.NewStep) error {
		if err := k.LockFor(own); err != nil {
			return err
		}
		n.Locked = []papers.Locked{k.Locked}
		if k.sent {
			return nil
		}
		err := s.send(ctx, r.rights, &k.Registered) // the server takes only steps whose keys it has checked
		k.sent = err == nil
		return err
	}, done: s.ForgetNewKey})
}

// further is the code of such a key while a second person has to agree, as its owner reads it out.
func (s *Service) further(r *rights) string {
	for _, w := range r.list.Waiting {
		if p, ok := r.list.With(w.Change).Person(r.me.ID); ok && w.By[0] == r.me.ID && len(p.Keys) > len(r.me.Keys) && p.HPKE != nil {
			if id, err := access.Keys(p)[len(p.Keys)-1].ID(); err == nil {
				code, _ := access.KeyCode(p.ID, id, *p.HPKE)
				return code
			}
		}
	}
	return ""
}

// AskColleague is for somebody who has lost every key that counts: the new one waits for somebody
// who may confirm it, and takes the place of the old ones then.
func (s *Service) AskColleague() error {
	s.mu.Lock()
	k := s.registered
	s.mu.Unlock()
	if k == nil {
		return problem(codeNothing, nil)
	}
	if !k.sent {
		ctx := context.Background()
		r, err := s.rights(ctx)
		if err != nil {
			return err
		}
		if err := s.send(ctx, r, &k.Registered); err != nil {
			return err
		}
	}
	s.ForgetNewKey()
	return nil
}

// ForgetNewKey drops a further key that wasn't confirmed.
func (s *Service) ForgetNewKey() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registered = nil
}

// ConfirmKey lets somebody in whose security key waits, with these rights, after both have
// compared the code. A present key of the same person is replaced: it was lost.
func (s *Service) ConfirmKey(list uint64, shown Asks, give Rights) (Draft, error) {
	s.mu.Lock()
	w, ok := s.newKeys[shown.Code]
	s.mu.Unlock()
	if !ok || w.Person != shown.Person || w.Username != shown.Username || w.Name != shown.Name || w.Computer != shown.Computer {
		return Draft{}, problem(codeRequest, nil)
	}
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	k, _, err := s.newKey(r.rights, w)
	if err != nil {
		return Draft{}, keyProblem(err)
	}
	own := text.HPKEKey(w.HPKE)
	p, _ := r.list.Person(w.Person)
	p.ID, p.Username, p.HPKE, p.Keys, p.Computers = w.Person, w.Username, &own, nil, nil
	if k.pc != nil {
		p.Computers = []text.AccessComputer{*k.pc}
	} else {
		p.Keys = []text.AccessKey{k.key}
	}
	if w.Name != "" {
		p.Name = &w.Name
	}
	return s.give(ctx, r, p, give)
}

// SetPerson gives somebody in the list other rights.
func (s *Service) SetPerson(list uint64, id string, give Rights) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	p, ok := r.list.Person(id)
	if !ok {
		return Draft{}, problem(codeRequest, nil)
	}
	return s.give(ctx, r, p, give)
}

func (s *Service) give(ctx context.Context, r asShown, p text.AccessPerson, give Rights) (Draft, error) {
	p.Manages, p.Recordings, p.Alone = give.Manages, give.Recordings, give.Alone
	c := change{ApprovalAccess: r.change()}
	c.People = []text.AccessPerson{p}
	var err error
	if c.Grants, err = r.grants(access.PersonName(p.ID), give.Groups); err != nil {
		return Draft{}, err
	}
	// Whoever sees recordings needs their key, and gets it anew with another own key.
	before, _ := r.list.Person(p.ID)
	if p.Recordings && (!before.Recordings || before.HPKE == nil || *before.HPKE != *p.HPKE) {
		if !r.me.Recordings {
			return Draft{}, problem(papers.CodeNotAllowed, errors.New("only somebody who sees recordings can let others see them"))
		}
		c.unlock = func(own hpke.PrivateKey, n *papers.NewStep) error {
			key, err := r.recordings(own)
			if err != nil {
				return err
			}
			locked, err := appside.LockRecordings(r.list, p, key)
			if err != nil {
				return problem(codeOwnKey, err)
			}
			n.Recordings = map[string]papers.Bytes{p.ID: locked}
			return nil
		}
	}
	return s.propose(ctx, r, c)
}

// grants are what changes for somebody. A group that isn't named keeps nothing.
func (r *rights) grants(who string, want []Grant) (out []text.AccessGrant, err error) {
	for _, g := range r.list.MachineGroups() { // rules stay as they are
		var kinds []string
		if i := slices.IndexFunc(want, func(w Grant) bool { return w.Group == g.ID.String() }); i >= 0 {
			kinds = want[i].kinds()
		}
		i := slices.IndexFunc(r.list.Grants, func(x text.AccessGrant) bool { return x.Who == who && x.Group == g.ID })
		if i < 0 && kinds == nil || i >= 0 && slices.Equal(r.list.Grants[i].Kinds, kinds) {
			continue
		}
		out = append(out, text.AccessGrant{Who: who, Group: g.ID, Kinds: kinds})
	}
	return out, nil
}

// RemovePerson takes somebody out, with all keys and rights.
func (s *Service) RemovePerson(list uint64, id string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if _, ok := r.list.Person(id); !ok {
			return problem(codeRequest, nil)
		}
		c.Gone = []string{access.PersonName(id)}
		r.list.DropRules(&c.ApprovalAccess, func(x access.Rule) bool { return x.Who == access.PersonName(id) })
		return nil
	})
}

// RemoveKey takes one security key away, for example a lost one. The last one goes only with the
// person. An own one goes only with a touch of one that stays: nobody sees which of two keys of the
// same model a line means, and the one at hand is certainly not lost.
func (s *Service) RemoveKey(list uint64, person, key string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		p, _ := r.list.Person(person)
		keys := s.keysOf(p)
		i := slices.IndexFunc(keys, func(k Key) bool { return k.ID == key })
		if i < 0 || len(p.Keys)+len(p.Computers) < 2 || len(keys) != len(p.Keys) {
			return problem(codeRequest, nil)
		}
		p.Keys = slices.Delete(slices.Clone(p.Keys), i, i+1)
		c.People = []text.AccessPerson{p}
		if p.ID == r.me.ID && len(p.Keys) > 0 {
			c.stay = p.Keys
		}
		return nil
	})
}

// Known is whom the server knows: people to invite, and roles with their members of today. What
// counts is only what stands in the list.
type Known struct {
	People []Someone `json:"people"` // who aren't in the list yet
	Roles  []Role    `json:"roles"`
}

type Someone struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
}

func (s *Service) Known() (Known, error) {
	ctx, out := context.Background(), Known{People: []Someone{}, Roles: []Role{}}
	r, err := s.rights(ctx)
	if err != nil {
		return out, err
	}
	got, err := s.people(ctx)
	if err != nil {
		return out, err
	}
	for _, p := range got.People {
		if _, in := r.list.Person(p.ID); !in {
			out.People = append(out.People, Someone{p.ID, p.Username, p.Name})
		}
	}
	for _, x := range got.Roles {
		role, _, err := r.today(got, x)
		if err != nil {
			return out, err
		}
		out.Roles = append(out.Roles, role)
	}
	return out, nil
}

// today is a role of the server with its members of today. ids are those in the signed list, and
// their names come from there: otherwise a hacked server could call anybody so. The others have no
// security key yet, and nothing is signed for them.
func (r *rights) today(got papers.People, x papers.Role) (role Role, ids []string, err error) {
	role = Role{ID: x.ID, Name: x.Name, People: []string{}, Without: []string{}, Rights: Rights{Groups: r.of(access.RoleName(x.ID))}}
	for _, id := range x.People {
		who := id
		if i := slices.IndexFunc(got.People, func(p papers.Account) bool { return p.ID == id }); i >= 0 {
			who = got.People[i].Username
		}
		p, in := r.list.Person(id)
		switch {
		case !in:
			role.Without = append(role.Without, who)
		case who != id && who != p.Username:
			return role, nil, problem(codeRequest, fmt.Errorf("the server says %q instead of %q", who, p.Username))
		default:
			role.People, ids = append(role.People, p.Username), append(ids, id)
		}
	}
	return role, ids, nil
}

func (s *Service) people(ctx context.Context) (got papers.People, err error) {
	_, err = s.ask(ctx, "GET", "/v1/app/people", nil, &got)
	return got, err
}

// Invite lets somebody who isn't an administrator open remote management, to register a key.
func (s *Service) Invite(id string) error {
	got, err := s.people(context.Background())
	if err != nil {
		return err
	}
	for _, p := range got.People {
		if p.ID == id {
			_, err = s.ask(context.Background(), "POST", "/v1/app/people/"+id+"/invite", nil, nil)
			return err
		}
	}
	return problem(codeRequest, nil)
}

// SetRole gives a role of the server rights, and confirms who is in it: the members that the
// person has seen. Who has no security key yet is added when somebody confirms the role again. Without rights the role goes out of the list.
func (s *Service) SetRole(list uint64, shown Role, groups []Grant) (Draft, error) {
	got, err := s.people(context.Background())
	if err != nil {
		return Draft{}, err
	}
	return s.simply(list, func(r *rights, c *change) error {
		who := access.RoleName(shown.ID)
		_, there := r.role(shown.ID)
		if len(groups) == 0 && !r.inRules(who) {
			if !there {
				return problem(codeNothing, nil)
			}
			c.Gone = []string{who}
			return nil
		}
		for _, x := range got.Roles {
			if x.ID != shown.ID {
				continue
			}
			now, ids, err := r.today(got, x)
			if err != nil {
				return err
			}
			if now.Name != shown.Name || !slices.Equal(now.People, shown.People) {
				return problem(codeRequest, nil)
			}
			if text.CheckName(x.Name) != nil {
				return problem(codeName, nil)
			}
			c.Roles = []text.AccessRole{{ID: x.ID, Name: x.Name, People: ids}}
			c.Grants, err = r.grants(who, groups)
			return err
		}
		return problem(codeRequest, nil)
	})
}

func (r *rights) role(id string) (text.AccessRole, bool) {
	i := slices.IndexFunc(r.list.Roles, func(x text.AccessRole) bool { return x.ID == id })
	if i < 0 {
		return text.AccessRole{}, false
	}
	return r.list.Roles[i], true
}

// SetGroup gives a group of devices another name. Without an ID it is a new one, and this person
// gets its devices, otherwise nobody would. unscanned: see Group.
func (s *Service) SetGroup(list uint64, id, name string, unscanned bool) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		if id == "" {
			_, err := r.newGroup(&c.ApprovalAccess, name)
			return err
		}
		groups := r.list.MachineGroups()
		i := slices.IndexFunc(groups, func(g text.AccessGroup) bool { return g.ID.String() == id })
		if i < 0 {
			return problem(codeRequest, nil)
		}
		if name != groups[i].Name {
			if err := r.freeName(name); err != nil {
				return err
			}
		}
		c.Groups = []text.AccessGroup{{ID: groups[i].ID, Name: name, Unscanned: unscanned}}
		return nil
	})
}

func (r *rights) freeName(name string) error {
	if err := text.CheckName(name); err != nil {
		return problem(codeName, err)
	}
	if slices.ContainsFunc(r.list.Groups, func(g text.AccessGroup) bool { return strings.EqualFold(g.Name, name) }) {
		return problem(codeName, errors.New("there is a group with this name"))
	}
	return nil
}

func (r *rights) newGroup(c *text.ApprovalAccess, name string) (text.ID, error) {
	if err := r.freeName(name); err != nil {
		return text.ID{}, err
	}
	g := text.AccessGroup{ID: papers.NewID(), Name: name}
	c.Groups = append(c.Groups, g)
	c.Grants = append(c.Grants, text.AccessGrant{Who: access.PersonName(r.me.ID), Group: g.ID, Kinds: Grant{Terminal: true, Watch: true, Screen: true, Web: true, Desktop: true}.kinds()})
	return g.ID, nil
}
