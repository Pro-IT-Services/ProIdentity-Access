package remote

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"wg-client/internal/secretstore"

	"proidentity/remote/access"
	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/text"
)

// Whoever has no security key confirms with the 6-digit code from the phone (first-terminal.md, "The code from the phone"). This computer has a key of
// its own, which signs what a security key would sign. The code goes only to the server.

const (
	codeNoCode      = "no-computer-key" // this computer doesn't confirm for this person
	codeKeyStore    = "computer-key"    // what the system keeps can't be read now, for example a locked keychain
	codeTyped       = "other-characters"
	codeNoneInvites = "no-invitation" // no other computer of this person shows characters now
	codeTime        = 5 * time.Minute // for typing one
)

// thisComputer is the own key of the app here, once the signed list has it.
type thisComputer struct {
	secret appside.Computer
	text.AccessComputer
	id text.Hash
}

// here finds it. nil: this computer doesn't confirm for this person. Each secret has a name of its own, so a new one never takes the place of another.
func here(known *knownServer, me text.AccessPerson) (*thisComputer, error) {
	for _, name := range known.Computers[me.ID] {
		b, err := secretstore.Get(name)
		if errors.Is(err, secretstore.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, problem(codeKeyStore, err)
		}
		if len(b) != len(appside.Computer{}) {
			continue
		}
		c := appside.Computer(b)
		if a, id, ok := c.Of(me); ok {
			return &thisComputer{c, a, id}, nil
		}
	}
	return nil, nil
}

// newComputerKey makes one and keeps it, before anybody else hears of it.
func newComputerKey() (c appside.Computer, name string, err error) {
	c, name = appside.NewComputer(), secretstore.LocalPrefix+papers.NewID().String()
	if err = secretstore.Put(name, c[:]); err == nil {
		var b []byte
		if b, err = secretstore.Get(name); err == nil && string(b) != string(c[:]) {
			err = errors.New("it isn't there as it was stored")
		}
	}
	if err != nil {
		return c, name, problem(codeKeyStore, err)
	}
	return c, name, nil
}

// computerName is what this computer calls itself in the list.
func computerName() string {
	name, err := os.Hostname()
	if err != nil || text.CheckName(name) != nil {
		return "PC"
	}
	return name
}

func (m *memory) computer(address, person, name string) error {
	return m.change(func(f *memoryFile) error {
		s := f.Servers[address]
		if s == nil {
			return problem(codeUnknown, nil)
		}
		if s.Computers == nil {
			s.Computers = map[string][]string{}
		}
		s.Computers[person] = append(s.Computers[person], name)
		return nil
	})
}

// signs says whether this person can sign here something of every kind, and not only approve on a phone.
func (r *rights) signs() bool { return len(r.me.Keys) > 0 || r.pc != nil }

// byCode says whether the code from the phone comes next, and not a security key. Who has both, chooses (UseCode).
func (s *Service) byCode(r *rights) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.pc != nil && !r.onlyKey && (len(r.me.Keys) == 0 || s.wantsCode)
}

// UseCode is what somebody has chosen who has both on this computer.
func (s *Service) UseCode(code bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wantsCode = code
}

// onComputer is approve without a security key.
func (s *Service) onComputer(r *rights, v text.Approval, open bool) (yes papers.Approval, own hpke.PrivateKey, err error) {
	if yes, err = r.pc.secret.Sign(r.pc.AccessComputer, v); err != nil {
		return yes, nil, problem(codeKeyStore, err)
	}
	if _, err := r.list.Approved(s.policy, r.me, v, yes); err != nil {
		return yes, nil, problem(codeNoCode, err)
	}
	if !open {
		return yes, nil, nil
	}
	i := slices.IndexFunc(r.got.Locked, func(l papers.Locked) bool { return string(l.Key) == string(r.pc.id[:]) })
	if i < 0 || r.me.HPKE == nil {
		return yes, nil, problem(codeOwnKey, errors.New("nothing is locked for this computer"))
	}
	if own, err = r.pc.secret.Open(r.list, r.got.Locked[i], r.pc.id, *r.me.HPKE); err != nil {
		return yes, nil, problem(codeOwnKey, err)
	}
	return yes, own, nil
}

type codeFor struct{}

// withCode sends something that this person has signed. Without a security key the page asks for the 6 digits first, and once more as long as they are
// wrong or used already.
func (s *Service) withCode(ctx context.Context, yes papers.Approval, send func(context.Context) error) error {
	if yes.Computer == nil {
		return send(ctx)
	}
	s.touch.busy.Lock()
	defer s.touch.busy.Unlock()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer s.host.Tell(KeyEvent, KeyAsks{})
	asks := KeyAsks{Do: "code"}
	for {
		got := make(chan []byte, 1)
		s.touch.set(stop, got)
		s.host.Tell(KeyEvent, asks)
		var code []byte
		select {
		case code = <-got:
		case <-ctx.Done():
		case <-time.After(codeTime):
		}
		s.touch.set(stop, nil)
		if code == nil {
			return problem(codeKeyCancelled, nil)
		}
		s.host.Tell(KeyEvent, KeyAsks{Do: "code", Sent: true})
		err := send(context.WithValue(ctx, codeFor{}, string(code)))
		p, ok := errors.AsType[*Problem](err)
		if !ok || p.Code != papers.CodeWrong && p.Code != papers.CodeUsed {
			return err
		}
		asks.Why = p.Code
	}
}

// --- becoming one ---------------------------------------------------------------------------

// RegisterComputer is RegisterKey for somebody who confirms with the code from the phone: this computer waits for a colleague, who compares its code.
func (s *Service) RegisterComputer() error {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return err
	}
	k, name, err := s.registerComputer(ctx, r, nil)
	if err != nil {
		return err
	}
	if err := s.memory.computer(r.Address, r.me.ID, name); err != nil {
		return err
	}
	return s.send(ctx, r, k)
}

// registerComputer makes the key of this computer and signs with it. present is the own key of the person, if another computer has it: that one locks it
// for this computer then.
func (s *Service) registerComputer(ctx context.Context, r *rights, present *text.HPKEKey) (*appside.Registered, string, error) {
	v, err := s.askRegister(ctx, r)
	if err != nil {
		return nil, "", err
	}
	secret, name, err := newComputerKey()
	if err != nil {
		return nil, "", err
	}
	k, err := appside.RegisterComputer(secret, computerName(), v, present)
	if err != nil {
		return nil, "", problem(codeKeyStore, err)
	}
	return &k, name, nil
}

// InviteComputer gives the 16 characters that are typed on a further computer of this person. Only this app knows them.
func (s *Service) InviteComputer() (string, error) {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return "", err
	}
	code := papers.NewJoinCode()
	proof, err := papers.InvitationProof(code, r.known.MainKey)
	if err != nil {
		return "", problem(codeMemory, err)
	}
	if _, err := s.ask(ctx, "POST", "/v1/app/computers", papers.Invitation{Proof: proof}, nil); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invited = code
	return code, nil
}

// JoinComputer is the further computer, on which somebody has typed them. They also prove the server, so nobody compares its code here.
func (s *Service) JoinComputer(typed string) error {
	in, ok := s.host.SignIn()
	if !ok {
		return problem(codeSignedOut, nil)
	}
	code, err := text.TypedCode(typed)
	if err != nil {
		return problem(codeTyped, nil)
	}
	status, st, err := s.status(in)
	if err != nil {
		return err
	}
	if st.Show != "compare" && st.Show != "ready" {
		return problem(codeOther, nil)
	}
	var i papers.Invitation
	if err := in.Client.Ask("/remote/computer", nil, &i); err != nil {
		if p, ok := errors.AsType[*Problem](coded(err)); ok && p.Code == papers.CodeNotFound {
			return problem(codeNoneInvites, nil)
		}
		return problem(codeServer, coded(err))
	}
	if proof, err := papers.InvitationProof(code, status.MainKey); err != nil || !papers.SameProof(proof, i.Proof) {
		return problem(codeTyped, err)
	}
	if st.Show == "compare" {
		if err := s.memory.addServer(in.Address, knownServer{ServerID: status.ServerID, MainKey: status.MainKey}); err != nil {
			return err
		}
	}
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return err
	}
	if r.me.HPKE == nil {
		return problem(codeNoneInvites, nil)
	}
	k, name, err := s.registerComputer(ctx, r, r.me.HPKE)
	if err != nil {
		return err
	}
	v, err := text.Read[text.ApprovalRegisterKey](k.Register)
	if err == nil {
		k.Proof, err = papers.ComputerProof(code, r.known.MainKey, *k.OnComputer, v)
	}
	if err != nil {
		return problem(codeMemory, err)
	}
	if err := s.memory.computer(r.Address, r.me.ID, name); err != nil {
		return err
	}
	_, err = s.ask(ctx, "POST", "/v1/app/keys", k.NewKey, nil)
	return err
}

// Joins is a further computer of this person that has proven itself with the characters that this app shows.
type Joins struct {
	Name    string `json:"name"`
	Address string `json:"address"` // as the server says
}

func (s *Service) joins(r *rights) (j *Joins, c text.AccessComputer) {
	s.mu.Lock()
	code := s.invited
	s.mu.Unlock()
	if code == "" {
		return nil, c
	}
	for _, w := range slices.Backward(r.got.Waiting) {
		if w.Person != r.me.ID || w.New == nil || w.Secret == nil || r.me.HPKE == nil || string(w.HPKE) != string(r.me.HPKE[:]) {
			continue
		}
		c, _, err := access.NewComputer(r.known.ServerID, w.Person, w.Register, w.New, *w.Secret, w.HPKE)
		v, e := text.Read[text.ApprovalRegisterKey](w.Register)
		if errors.Join(err, e) != nil {
			continue
		}
		if proof, err := papers.ComputerProof(code, r.known.MainKey, c, v); err == nil && papers.SameProof(proof, w.Proof) && !slices.Contains(r.me.Computers, c) &&
			!r.proposed(func(p text.AccessPerson) bool { return p.ID == r.me.ID && slices.Contains(p.Computers, c) }) {
			return &Joins{c.Name, w.Address}, c
		}
	}
	return nil, c
}

// joining says whether this further computer is the one here.
func joining(r *rights, w papers.WaitingKey) bool {
	if w.Secret == nil {
		return false
	}
	c, _, err := access.NewComputer(r.known.ServerID, w.Person, w.Register, w.New, *w.Secret, w.HPKE)
	if err != nil {
		return false
	}
	pc, err := here(r.known, text.AccessPerson{ID: r.me.ID, Computers: []text.AccessComputer{c}})
	return err == nil && pc != nil
}

// LetComputerIn adds it. The own key of the person is locked for it here.
func (s *Service) LetComputerIn(list uint64) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	j, pc := s.joins(r.rights)
	if j == nil {
		return Draft{}, problem(codeRequest, nil)
	}
	me := r.me
	me.Computers = append(slices.Clone(me.Computers), pc)
	c := r.change()
	c.People = []text.AccessPerson{me}
	return s.propose(ctx, r, change{ApprovalAccess: c, unlock: func(own hpke.PrivateKey, n *papers.NewStep) error {
		locked, err := appside.LockForComputer(r.known.ServerID, pc, own)
		n.Locked = []papers.Locked{locked}
		return err
	}})
}

// RemoveComputer takes one away, for example a lost one: at once.
func (s *Service) RemoveComputer(list uint64, person, id string) (Draft, error) {
	return s.simply(list, func(r *rights, c *change) error {
		p, _ := r.list.Person(person)
		i := slices.IndexFunc(computersOf(p, nil), func(k Key) bool { return k.ID == id })
		if i < 0 || len(p.Keys)+len(p.Computers) < 2 {
			return problem(codeRequest, nil)
		}
		p.Computers = slices.Delete(slices.Clone(p.Computers), i, i+1)
		c.People = []text.AccessPerson{p}
		return nil
	})
}

// computersOf are those of a person, as the page shows them.
func computersOf(p text.AccessPerson, pc *thisComputer) []Key {
	out := []Key{}
	for _, c := range access.Computers(p) {
		if id, err := c.ID(); err == nil {
			out = append(out, Key{ID: fmt.Sprintf("%x", id), Model: c.Name, Code: text.ShortCode(id), Here: pc != nil && pc.id == id})
		}
	}
	return out
}

// SetCodes says whether people of this company may confirm with the code from the phone. Off takes all their computers out of the list, at once. If this
// person has had one, there is a new own key and a new key for recordings, so whatever was copied here once opens nothing new. That needs a second look, or a
// second person.
func (s *Service) SetCodes(list uint64, on bool) (Draft, error) {
	ctx := context.Background()
	r, err := s.asShown(ctx, list)
	if err != nil {
		return Draft{}, err
	}
	now := *r.list.Settings
	if now.Codes == on {
		return Draft{}, nil
	}
	c := change{ApprovalAccess: r.change()}
	now.Codes = on
	c.Settings = &now
	if !on && len(r.me.Computers) > 0 && len(r.me.Keys) > 0 && r.me.Manages && r.me.Recordings {
		if c.renew, err = r.renewOwn(&c.ApprovalAccess); err != nil {
			return Draft{}, err
		}
	}
	return s.propose(ctx, r, c)
}

// renewed is a new own key of this person, which every security key locks with a touch of its own.
type renewed struct {
	own   hpke.PrivateKey
	locks func(before []appside.Key, n *papers.NewStep) error // the new key for recordings
}

func (r *rights) renewOwn(c *text.ApprovalAccess) (*renewed, error) {
	own, public, err := appside.NewOwn()
	if err != nil {
		return nil, problem(codeOwnKey, err)
	}
	me := r.me
	me.Computers, me.HPKE = nil, &public
	c.People = []text.AccessPerson{me}
	locks, err := appside.NewRecordingsKey(r.list, c)
	if err != nil {
		return nil, problem(codeOwnKey, err)
	}
	return &renewed{own, locks}, nil
}

// signRenewed signs a change with a new own key: the first touch approves it, and each key of this person gives its secret for the lock.
func (s *Service) signRenewed(ctx context.Context, r *rights, c change, n *papers.NewStep) (yes papers.Approval, err error) {
	keys, boxes := access.Keys(r.me), appside.ByKeys(r.got.Locked)
	if len(boxes) == 0 || r.me.HPKE == nil {
		return yes, problem(codeOwnKey, errors.New("nothing is locked for this person"))
	}
	salt, err := appside.SaltOf(boxes[0])
	if err != nil {
		return yes, problem(codeOwnKey, err)
	}
	var before []appside.Key
	err = s.useKey(ctx, func(ctx context.Context, key securitykey.Token) error {
		for len(keys) > 0 {
			signature, secret, err := key.Sign(ctx, c.ApprovalAccess, keys, &salt)
			if err != nil {
				return err
			}
			locked, err := appside.LockPersonal(c.renew.own, signature.Key, text.Random(boxes[0].Salt), secret)
			if err != nil {
				return problem(codeOwnKey, err)
			}
			if n.Locked = append(n.Locked, locked); yes.KeyID == nil {
				yes = papers.ByKey(signature)
				i := slices.IndexFunc(boxes, func(l papers.Locked) bool { return string(l.Key) == string(signature.Key[:]) })
				if i < 0 {
					return problem(codeOwnKey, errors.New("nothing is locked for this security key"))
				}
				own, err := appside.OpenPersonal(boxes[i], secret, *r.me.HPKE)
				if err != nil {
					return problem(codeOwnKey, err)
				}
				before = appside.AllRecordings(r.list, r.me, own, r.got)
			}
			clear(secret)
			keys = slices.DeleteFunc(keys, func(k approval.Key) bool { id, err := k.ID(); return err == nil && id == signature.Key })
		}
		return nil
	})
	if err != nil {
		return yes, err
	}
	if _, err := r.list.Approved(s.policy, r.me, c.ApprovalAccess, yes); err != nil {
		return yes, keyProblem(err)
	}
	if err := c.renew.locks(before, n); err != nil {
		return yes, problem(codeOwnKey, err)
	}
	return yes, nil
}

// --- another phone --------------------------------------------------------------------------

// NewPhone is somebody whose codes count for nothing, because they come from another phone than before.
type NewPhone struct {
	Person   string `json:"person"`
	Username string `json:"username"`
	Code     string `json:"code"` // for root on the server
	Me       bool   `json:"me"`
}

func (r *rights) newPhones() []NewPhone {
	out := []NewPhone{}
	for _, n := range r.got.NewCodes {
		p, _ := r.list.Person(n.Person)
		code, err := text.TypedCode(n.Code)
		if p.Username != n.Username || p.ID == "" || err != nil {
			continue
		}
		out = append(out, NewPhone{p.ID, p.Username, code, p.ID == r.me.ID})
	}
	return out
}

// ConfirmNewPhone lets the codes of that phone count: one's own with a security key, those of somebody else like every other thing.
func (s *Service) ConfirmNewPhone(person string) error {
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return err
	}
	who, _ := r.list.Person(person)
	if r.onlyKey = who.ID == r.me.ID; who.ID == "" || !r.signs() || r.onlyKey && len(r.me.Keys) == 0 {
		return problem(papers.CodeOnlyKey, nil)
	}
	var asked papers.Asked
	if _, err := s.ask(ctx, "POST", "/v1/app/codes/ask", papers.AskCodes{Person: person}, &asked); err != nil {
		return fallen(err)
	}
	v, err := read[text.ApprovalCodes](asked)
	if err != nil {
		return err
	}
	if v.MainKey != r.list.MainKey || v.Person != who.ID || v.Username != who.Username {
		return problem(codeAsks, errors.New("the codes of somebody else would count"))
	}
	yes, _, err := s.approve(ctx, r, v, false)
	if err != nil {
		return err
	}
	return s.withCode(ctx, yes, func(ctx context.Context) error {
		_, err := s.ask(ctx, "POST", "/v1/app/codes", papers.ApprovedCodes{Text: asked.Text, Approval: yes}, nil)
		return fallen(err)
	})
}

// --- which security keys work ---------------------------------------------------------------

// KeysThatWork is the list behind "Which keys work?", as this program has it. It needs no connection.
func (s *Service) KeysThatWork() []attest.Kind {
	list, _ := attest.Default().Works()
	return list
}

// firmware says in the detail of codeKeyFirmware which key it was, which firmware it has and what it needs.
func firmware(err error) string {
	old, ok := errors.AsType[*attest.OldFirmware](err)
	if !ok {
		return err.Error()
	}
	return strings.Join([]string{old.Model, old.Firmware, old.Needs}, "|")
}
