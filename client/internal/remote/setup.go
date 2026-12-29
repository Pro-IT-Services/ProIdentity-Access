package remote

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wg-client/internal/managed"

	"proidentity/remote/access"
	"proidentity/remote/appside"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Setting up a server and the way back with the recovery file (first-terminal.md, stages 3 and 10). The
// main key is made here and stays only in the recovery file.

const (
	codeNotSaved = "not-saved"     // the recovery file
	codeFile     = "recovery-file" // it isn't one, or the code doesn't open it
	codeFileOf   = "recovery-other"
	codeLost     = "recordings-lost" // the server doesn't show the key for recordings as it was locked for the file
	maxFile      = 64 << 10
)

// making is a set-up between the touches and the moment when the person has the recovery file and
// its code. Only in memory: if the app closes, it begins anew.
type making struct {
	client *managed.Client
	setup  papers.Setup
	server text.ID
	secret appside.MainKey
	saved  bool
	path   string // of the recovery file
	on     string // the name of this computer's secret, for somebody without a security key
	me     string // user ID
}

// beforeOn is the state of a server that isn't on yet. Only administrators see anything.
func (s *Service) beforeOn(in SignIn, state string, known bool) (State, error) {
	me, err := whoIs(in)
	if err != nil || !me.Admin {
		return State{}, err
	}
	if known { // it was set up before, so somebody may be pretending to be this server
		return State{Show: "changed"}, nil
	}
	if state == papers.StateSetup {
		return State{Show: "setup"}, nil
	}
	st := State{Show: "confirm"}
	n, err := s.memory.setting(in.Address)
	if n != nil {
		st.Code = n.Code
	}
	return st, err
}

// SetUp makes the main key and asks for two touches, or with code for nothing: then this person confirms with the code from the phone, and root's line on
// the server is enough proof that it is the right one. group is the name of the first group of
// devices, oneAdmin whether one admin is enough for every change (SetOneAdmin). Nothing is sent before Finish but the public main key.
func (s *Service) SetUp(group string, oneAdmin, code bool) error {
	in, ok := s.host.SignIn()
	if !ok {
		return problem(codeSignedOut, nil)
	}
	if text.CheckName(group) != nil {
		return problem(codeName, nil)
	}
	me, err := whoIs(in)
	if err != nil {
		return err
	}
	secret := appside.NewMainKey()
	key, err := secret.Key()
	if err != nil {
		return problem(codeMemory, err)
	}
	public, err := key.Public()
	if err != nil {
		return problem(codeMemory, err)
	}
	var asked papers.SetupAsked
	if err := in.Client.Ask("/remote/setup/ask", papers.SetupAsk{MainKey: public}, &asked); err != nil {
		return problem(codeServer, coded(err))
	}
	paper, e1 := text.Read[text.PaperWorkingKeys](asked.Paper)
	v, e2 := read[text.ApprovalRegisterKey](papers.Asked{Text: asked.Register})
	if err := errors.Join(e1, e2); err != nil {
		return problem(codeServer, err)
	}
	mine, err := text.FingerprintOf(public)
	if err != nil {
		return problem(codeMemory, err)
	}
	if paper.MainKey != mine || v.Person != me.ID || v.Username != me.Username {
		return problem(codeAsks, errors.New("the server's papers are for another main key or person"))
	}
	registered, on := &appside.Registered{}, ""
	if code {
		var pc appside.Computer
		if pc, on, err = newComputerKey(); err != nil {
			return err
		}
		if *registered, err = appside.RegisterComputer(pc, computerName(), v, nil); err != nil {
			err = problem(codeKeyStore, err)
		}
	} else {
		registered, err = s.newSecurityKey(context.Background(), v, nil, nil)
	}
	if err != nil {
		return err
	}
	setup, err := appside.First(secret, paper, v, me.name(), *registered, group, oneAdmin, uint64(time.Now().Unix()))
	if err != nil {
		return problem(codeServer, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.making = &making{client: in.Client, setup: setup, server: v.Server, secret: secret, on: on, me: me.ID}
	return nil
}

func (s *Service) made(in SignIn) (*making, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.making == nil || s.making.client != in.Client {
		return nil, problem(codeNothing, nil)
	}
	return s.making, nil
}

// SaveRecoveryFile shows the system's dialog and writes the file. It returns the code that opens
// it, or "" if the person has chosen no place. Each time it is a new file with a new code.
func (s *Service) SaveRecoveryFile() (string, error) {
	in, _ := s.host.SignIn()
	m, err := s.made(in)
	if err != nil {
		return "", err
	}
	path, err := s.host.SaveFile("proidentity-recovery.json")
	if err != nil || path == "" {
		return "", err
	}
	file, code, err := m.secret.File(in.Address)
	if err == nil {
		err = write(path, file)
	}
	if err == nil { // is it really there?
		var b []byte
		if b, err = os.ReadFile(path); err == nil {
			_, _, err = appside.OpenFile(b, code)
		}
	}
	if err != nil {
		return "", problem(codeNotSaved, err)
	}
	m.saved, m.path = true, path
	return code, nil
}

// fileHere says whether the recovery file still lies on this computer, where a broken disk or a new Windows takes both.
func (s *Service) fileHere(address string, known *knownServer) bool {
	if known.Recovery == "" {
		return false
	}
	if _, err := os.Stat(known.Recovery); err == nil {
		return true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	_ = s.memory.fileAt(address, "") // somebody has moved it
	return false
}

func (m *memory) fileAt(address, path string) error {
	return m.change(func(f *memoryFile) error {
		if s := f.Servers[address]; s != nil {
			s.Recovery = path
		}
		return nil
	})
}

// CopyRecoveryFile puts the same file somewhere else, with the same 32 characters. It returns whether that is another place than this computer: then the
// app doesn't remind any more.
func (s *Service) CopyRecoveryFile() (elsewhere bool, err error) {
	in, _ := s.host.SignIn()
	known, err := s.known(in)
	if err != nil {
		return false, err
	}
	path, err := s.host.SaveFile(filepath.Base(known.Recovery))
	if err != nil || path == "" {
		return false, err
	}
	b, err := os.ReadFile(known.Recovery)
	if err == nil && path != known.Recovery {
		err = write(path, b)
	}
	if err != nil {
		return false, problem(codeNotSaved, err)
	}
	if onThisComputer(path) {
		return false, nil
	}
	return true, s.memory.fileAt(in.Address, "")
}

// Finish sends the set-up, once the person has the recovery file and its code. Then somebody types
// the code from State on the server.
func (s *Service) Finish() error {
	in, _ := s.host.SignIn()
	m, err := s.made(in)
	if err != nil {
		return err
	}
	if !m.saved {
		return problem(codeNotSaved, nil)
	}
	list, _, err := access.Next(m.setup.MainKey, nil, m.setup.First)
	if err != nil {
		return problem(codeServer, err)
	}
	code, err := access.Code(m.setup.First)
	if err != nil {
		return problem(codeMemory, err)
	}
	known := knownServer{ServerID: m.server, MainKey: m.setup.MainKey, Access: &list}
	if m.on != "" {
		known.Computers = map[string][]string{m.me: {m.on}}
	}
	if onThisComputer(m.path) {
		known.Recovery = m.path
	}
	if err := s.memory.setUp(in.Address, newServer{known, code}); err != nil {
		return err
	}
	if err := in.Client.Ask("/remote/setup", m.setup, nil); err != nil {
		return problem(codeServer, coded(err))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.making = nil
	return nil
}

// ChooseRecoveryFile shows the system's dialog and returns the name of the file, "" if none was
// chosen.
func (s *Service) ChooseRecoveryFile() (string, error) {
	path, err := s.host.ChooseFile()
	if err != nil || path == "" {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recovery = path
	return filepath.Base(path), nil
}

// Recover is for the day on which too few people have a security key that counts. The recovery file and its code give
// the main key, which signs a whole new list. In it only this person and those in keep (user IDs) may still confirm
// changes; everything else is as before. With fresh, this person registers a new security key (two touches) in the place
// of the lost ones, or with code this computer, and confirms with the code from the phone from then on. If the server doesn't show the key for recordings as it was locked for the file, it ends with codeLost before
// any touch, unless lose says that what was recorded so far may stay closed. oneAdmin is as in SetOneAdmin. It returns whether older recordings
// can still be opened.
func (s *Service) Recover(code string, keep []string, fresh, byCode, lose, oneAdmin bool) (older bool, err error) {
	s.mu.Lock()
	path := s.recovery
	s.mu.Unlock()
	f, err := os.Stat(path)
	if err != nil || f.Size() > maxFile {
		return false, problem(codeFile, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, problem(codeFile, err)
	}
	secret, public, err := appside.OpenFile(b, strings.Join(strings.Fields(code), "")) // it may be copied from two lines
	if err != nil {
		return false, problem(codeFile, err)
	}
	ctx := context.Background()
	r, err := s.rights(ctx)
	if err != nil {
		return false, err
	}
	if public != r.known.MainKey {
		return false, problem(codeFileOf, nil)
	}
	if !fresh && (!access.Signs(r.me) || r.me.HPKE == nil || r.behind()) { // then nobody can say which of the old keys he still has
		return false, problem(papers.CodeNoKey, nil)
	}
	if all, err := appside.AllRecovery(r.list, secret, r.got); !lose && (err != nil || !opensPresent(r.list, all)) {
		return false, problem(codeLost, err)
	}
	var k *appside.Registered
	if on := ""; fresh && byCode {
		if k, on, err = s.registerComputer(ctx, r, nil); err == nil {
			err = s.memory.computer(r.Address, r.me.ID, on)
		}
		if err != nil {
			return false, err
		}
	} else if fresh {
		if k, err = s.register(ctx, &rights{linked: r.linked, known: r.known, list: r.list, me: text.AccessPerson{ID: r.me.ID, Username: r.me.Username}}); err != nil {
			return false, err
		}
	}
	step, older, err := recovered(r, k, keep, oneAdmin, secret)
	if err != nil {
		return false, problem(codeAccess, err)
	}
	if k != nil {
		if err := s.send(ctx, r, k); err != nil { // the server takes only steps whose keys it has checked
			return false, err
		}
	}
	s.mu.Lock()
	s.signed[sha256.Sum256(step.Whole.Text)] = true
	s.mu.Unlock()
	if _, err = s.ask(ctx, "POST", "/v1/app/access", step, nil); err == nil && onThisComputer(path) {
		_ = s.memory.fileAt(r.Address, path) // only for the reminder (fileHere)
	}
	return older, err
}

// behind: a device knows newer steps than this app, which nobody can show here.
func (r *rights) behind() bool { return r.got.Newer > r.list.Number }

// opensPresent says whether the recovery file opens the key for recordings that counts now.
func opensPresent(l access.List, all []appside.Key) bool {
	return len(all) > 0 && all[0].Viewers.Key == l.Settings.Recordings
}

// recovered makes the whole list. This person always sees recordings, because the others who did may have lost their
// keys, too. If a device knows steps that this app doesn't, nobody else keeps a right (behind). The key for them stays: the recovery file opens it. Only if the server doesn't have it any more, or something else in
// its place, there is a new one, and what was recorded with the lost one stays closed. There is a new one, too, if this person had a computer that
// confirms: whoever has stolen it may have copied the present one. The same if somebody else may have been taken out meanwhile (behind). Whatever else the file opens is locked for the key that counts now.
func recovered(r *rights, k *appside.Registered, keep []string, oneAdmin bool, secret appside.MainKey) (n papers.NewStep, older bool, err error) {
	me := r.me
	if me.Manages, me.Recordings = true, true; k != nil {
		k.Into(&me)
		n.Locked = []papers.Locked{k.Locked}
	}
	choice := r.change()
	r.list.Choose(&choice, oneAdmin)
	if len(me.Computers) > 0 {
		choice.Settings.Codes = true
	}
	list := r.list.With(choice)
	me.Alone = me.Alone && !oneAdmin
	// A server that was put back to an older state may know devices that are ahead of it.
	list.Number, list.Made, list.Previous = max(r.list.Number, r.got.Newer)+1, uint64(time.Now().Unix()), nil
	list.People = append(slices.DeleteFunc(slices.Clone(list.People), func(p text.AccessPerson) bool { return p.ID == me.ID }), me)
	for i, p := range list.People {
		list.People[i].Manages = p.Manages && (p.ID == me.ID || slices.Contains(keep, p.ID))
	}
	if r.behind() { // somebody may have been taken out in the steps that are missing here, or a key or phone of this person, and mustn't come back
		me.Phones = nil // the keys and computers from before are gone with the new one
		list.People, list.Limited = []text.AccessPerson{me}, nil
		list.Grants = slices.DeleteFunc(slices.Clone(list.Grants), func(g text.AccessGrant) bool { return g.Who != access.PersonName(me.ID) })
	}
	all, err := appside.AllRecovery(list, secret, r.got)
	if err != nil {
		return n, false, err
	}
	var key hpke.PrivateKey
	if older = opensPresent(list, all); older && (k == nil || len(r.me.Computers) == 0) && !r.behind() {
		key = all[0].Private
	} else {
		if key, err = lock.NewKey(); err != nil {
			return n, false, err
		}
		settings := *list.Settings
		settings.Recordings = lock.Public(key)
		list.Settings = &settings
	}
	if n.Older, err = appside.LockOlder(list, all); err != nil {
		return n, false, err
	}
	if n.Recovery, err = appside.LockRecovery(list, key); err != nil {
		return n, false, err
	}
	n.Recordings = map[string]papers.Bytes{}
	for _, p := range list.People {
		if p.Recordings {
			if n.Recordings[p.ID], err = appside.LockRecordings(list, p, key); err != nil {
				return n, false, err
			}
		}
	}
	mainKey, err := secret.Key()
	if err != nil {
		return n, false, err
	}
	whole, err := mainKey.Sign(list.ApprovalAccess)
	if err != nil {
		return n, false, err
	}
	n.Whole = &whole
	_, _, err = access.Next(r.known.MainKey, &r.list, n.Step)
	return n, older, err
}
