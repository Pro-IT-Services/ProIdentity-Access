package remote

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wg-client/internal/secretstore"

	"proidentity/remote/approval"
	"proidentity/remote/appside"
	"proidentity/remote/attest"
	"proidentity/remote/papers"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// setUpWithCode is a server that somebody without a security key has just set up.
func setUpWithCode(t *testing.T, oneAdmin bool) (s *standIn, a *app, recovery string) {
	secretstore.UseMemory()
	s = emptyStandIn(t)
	s.release("0.9.3", "0.0.0", nil)
	maker := softkey.Shared()
	s.policy, s.newKey = maker.Policy(), func() securitykey.Token { return softkey.Token{Key: softkey.New(maker)} }
	a = s.newApp(t, "anna")
	a.use(s.newKey(), nil)
	a.save = filepath.Join(t.TempDir(), "recovery.json")
	if err := a.SetUp("Servers", oneAdmin, true); err != nil {
		t.Fatal(err)
	}
	recovery = must(a.SaveRecoveryFile())
	if err := a.Finish(); err != nil {
		t.Fatal(err)
	}
	s.Status = papers.Status{State: papers.StateOn, ServerID: s.Private.Server, ServerName: "Example", Permissions: []string{papers.PermissionUse, papers.PermissionManage}, Server: &s.Server.Server}
	if st := must(a.State()); st.Show != "ready" || !st.FileHere {
		t.Fatalf("%+v", st)
	}
	if a.touches != 0 || a.typed != 0 {
		t.Fatalf("the set-up needs %d touches and %d codes", a.touches, a.typed)
	}
	// What the tests do beside the page as anna is signed with the same secret.
	secret := appside.Computer(must(secretstore.Get(must(a.memory.server(address)).Computers["id-anna"][0])))
	pc := s.list.People[0].Computers[0]
	s.people["anna"] = waytest.Person{AccessPerson: s.list.People[0], On: &secret, Registered: appside.Registered{OnComputer: &pc}}
	return s, a, recovery
}

// signsTwice is a change that needs a second look, or a second person.
func (a *app) signsTwice(t *testing.T, d Draft, err error) {
	t.Helper()
	if err := a.signs(d, err); err != nil || d.Again == 0 {
		t.Fatalf("%v, %+v", err, d)
	}
	again, err := a.AnswerChange(d.Again, d.Again, true)
	if err := a.signs(again, err); err != nil {
		t.Fatal(err)
	}
}

// Whoever has no security key sets up a server and works with it: one code opens the first terminal, one each recording, one each change. A wrong or used
// code is asked for once more, and nothing else is.
func TestWithCode(t *testing.T) {
	s, a, _ := setUpWithCode(t, true)
	x := a.access(t)
	if !x.Registered || !x.Code || !x.Codes || !x.Manage || !x.Recordings || len(x.Keys) != 0 || len(x.Computers) != 1 || !x.Computers[0].Here || x.Confirm != 1 {
		t.Errorf("%+v", x)
	}
	name, _ := os.Hostname()
	if x.Computers[0].Model != name {
		t.Error("this computer is called", x.Computers[0].Model)
	}
	b := string(must(os.ReadFile(a.memory.path())))
	if n := len(must(a.memory.server(address)).Computers["id-anna"]); n != 1 || strings.Contains(b, "remote-computer-key") {
		t.Error("the app remembers", n, "names")
	}

	d := s.add("SRV-WEB01", "web01", "", true)
	s.may("anna", text.SessionTerminal, text.SessionWatch, text.SessionScreen)
	a.devices(t)
	s.codes.looked = 0
	id := a.terminal(t, d)
	if a.typed != 1 || s.codes.looked != 1 {
		t.Errorf("the first terminal needs %d codes", a.typed)
	}
	a.input(t, id, "ls\r", "notes.txt")
	a.Close(id)

	// First a wrong one, then one that was used, then the right one. The page hears why.
	var whys []string
	n := 0
	a.types = func(k KeyAsks) string {
		whys = append(whys, k.Why)
		n++
		return []string{"123456", "900001", "900777"}[n-1]
	}
	if err := a.SetGroup("", "Office"); err != nil || !slices.Equal(whys, []string{"", papers.CodeWrong, papers.CodeUsed}) {
		t.Error(err, whys)
	}
	a.types = func(KeyAsks) string { return "" }
	if err := a.SetGroup("", "Nobody types"); code(err) != codeKeyCancelled {
		t.Error(err)
	}
	a.types = nil
	s.codes.pause = true
	if err := a.SetGroup("", "In a pause"); code(err) != papers.CodePause {
		t.Error(err)
	}
	s.codes.pause = false

	// The recording opens here, because the own key is locked for this computer.
	list := a.recordings(t)
	if len(list.Recordings) != 1 {
		t.Fatalf("%+v", list)
	}
	a.typed = 0
	o, err := a.Open(list.Recordings[0].ID, "a test")
	if err != nil || a.typed != 1 {
		t.Fatal(err, a.typed)
	}
	a.ClosePlayer(o.ID)
	if a.touches != 0 {
		t.Error("a security key was asked for")
	}
	// Without the secret of this computer nothing goes, and nobody makes another one.
	for _, name := range must(secretstore.Names()) {
		if strings.HasPrefix(name, secretstore.LocalPrefix) {
			_ = secretstore.Delete(name)
		}
	}
	if x := a.access(t); x.Registered || x.Code || len(x.Computers) != 1 {
		t.Errorf("%+v", x)
	}
	if err := a.SetGroup("", "Later"); code(err) != papers.CodeNoKey {
		t.Error(err)
	}
}

// With two people the first one lets the second one in after root has typed the code, and then each confirms with codes. A computer that came with an own
// installer needs none.
func TestTwoWithCodes(t *testing.T) {
	s, a, _ := setUpWithCode(t, false)
	jana := s.app(t, "jana")
	if x := jana.access(t); x.Registered || !x.Codes {
		t.Fatalf("%+v", x)
	}
	if err := jana.RegisterComputer(); err != nil {
		t.Fatal(err)
	}
	own := jana.access(t).Own
	w := a.access(t).Waiting
	if len(w) != 1 || !w[0].ByCode || w[0].Code != own || own == "" || w[0].Before {
		t.Fatalf("%q %+v", own, w)
	}
	give := Rights{Manages: true, Groups: []Grant{{Group: a.access(t).Groups[0].ID, Terminal: true}}}
	s.asks[0].Root = true
	if err := a.ConfirmKey(w[0], give); err != nil {
		t.Fatal(err)
	}
	if x := jana.access(t); !x.Registered || !x.Code || !x.Manage || x.Confirm != 2 || len(x.Keys) != 0 {
		t.Fatalf("%+v", x)
	}
	if err := a.SetGroup("", "Office"); err != nil {
		t.Fatal(err)
	}
	if got := jana.yes(t); !strings.Contains(got, "Office") || jana.typed != 1 {
		t.Error(got, jana.typed)
	}

	s.verified(t, "example.com")
	i := must(a.NewInstaller(a.access(t).Groups[0].ID, 5, 7, false, false))
	at, line := wordsOf(must(a.InstallerLines(i.ID)).Unix)
	with := must(papers.JoinSettings(at, line, s.Server.Server))
	s.comes("PC-7", "", "192.168.1.7", with.JoinCode, *with.Group, func(q *text.QuestionJoin) { p := papers.ProofOf(*with.Secret, q.Installer, *with.Group, q.Keys); q.Proof = &p })
	arrived := must(a.Devices()).Arrived
	if len(arrived) != 1 || !arrived[0].List[0].Proven {
		t.Fatalf("%+v", arrived)
	}
	a.typed, jana.typed = 0, 0
	if err := a.signs(a.LetIn(a.newest(), arrived[0].GroupID, []string{arrived[0].List[0].ID})); err != nil {
		t.Fatal(err)
	}
	jana.yes(t) // her yes to it needs a code, because she hasn't made the installer
	if a.typed != 0 || jana.typed != 1 {
		t.Errorf("letting it in needs %d and %d codes", a.typed, jana.typed)
	}
}

// A second computer: 16 characters from the first one, typed on the new one, which also proves the server to it. Then two codes with one admin.
func TestFurtherComputer(t *testing.T) {
	s, a, _ := setUpWithCode(t, true)
	b := s.newApp(t, "anna")
	if st := must(b.State()); st.Show != "compare" {
		t.Fatalf("%+v", st)
	}
	if err := b.JoinComputer("0000-0000-0000-0000"); code(err) != codeNoneInvites {
		t.Error(err)
	}
	shown := must(a.InviteComputer())
	if err := b.JoinComputer("ABCD-EFGH-JKMN-PQRS"); code(err) != codeTyped {
		t.Error(err)
	}
	real := s.Status.Server
	fake := *real // a hacked server with another main key
	fake.MainKey.PQ[5]++
	s.Status.Server = &fake
	if err := b.JoinComputer(shown); code(err) != codeTyped {
		t.Error("another server passes:", err)
	}
	s.Status.Server = real
	if err := b.JoinComputer(strings.ToLower(strings.ReplaceAll(shown, "-", " "))); err != nil {
		t.Fatal(err)
	}
	if st, x := must(b.State()), b.access(t); st.Show != "ready" || x.Registered || x.Code || !x.Joining || a.access(t).Joining {
		t.Errorf("%+v %+v", st, x)
	}
	x := a.access(t)
	if x.Joins == nil || x.Joins.Address != "192.0.2.7" || x.Foreign || len(x.Waiting) != 0 {
		t.Fatalf("%+v", x)
	}
	proof := s.asks[0].Proof
	s.asks[0].Proof = append(papers.Bytes{proof[0] + 1}, proof[1:]...)
	if x := a.access(t); x.Joins != nil {
		t.Error("a computer without a proof is shown:", x.Joins)
	}
	s.asks[0].Proof = proof
	a.access(t)
	a.typed = 0
	d, err := a.LetComputerIn(a.newest())
	a.signsTwice(t, d, err)
	if a.typed != 2 {
		t.Errorf("a second computer needs %d codes", a.typed)
	}
	if x := b.access(t); !x.Registered || !x.Code || x.Joining || len(x.Computers) != 2 || a.access(t).Joins != nil {
		t.Fatalf("%+v", x)
	}
	if err := b.SetGroup("", "From the laptop"); err != nil {
		t.Error(err)
	}
	r := must(b.rights(t.Context()))
	if _, own, err := b.approve(t.Context(), r, r.change(), true); err != nil || own == nil {
		t.Error("the own key doesn't open there:", err)
	}

	// The first one is lost: it goes with one code, at once.
	i := slices.IndexFunc(b.access(t).Computers, func(k Key) bool { return !k.Here })
	if err := b.signs(b.RemoveComputer(b.newest(), "id-anna", b.access(t).Computers[i].ID)); err != nil {
		t.Fatal(err)
	}
	if x := a.access(t); x.Code || x.Registered || len(x.Computers) != 1 {
		t.Errorf("%+v", x)
	}
	if _, err := b.RemoveComputer(b.newest(), "id-anna", b.access(t).Computers[0].ID); code(err) != codeRequest {
		t.Error("the last one goes:", err)
	}
}

// The only computer is lost. The recovery file lets in a new one, without a code, and what was recorded before opens there.
func TestLostComputer(t *testing.T) {
	s, a, recovery := setUpWithCode(t, true)
	d := s.add("SRV-WEB01", "web01", "", true)
	s.may("anna", text.SessionTerminal)
	a.devices(t)
	a.Close(a.terminal(t, d))
	file := a.save
	secretstore.UseMemory()
	b := s.app(t, "anna")
	b.choose = file
	must(b.ChooseRecoveryFile())
	s.codes.pause = true
	before := s.list.Settings.Recordings
	if older, err := b.Recover(recovery, nil, true, true, false, true); err != nil || !older || b.typed != 0 {
		t.Fatal(older, err, b.typed)
	}
	s.codes.pause = false
	if s.list.Settings.Recordings == before {
		t.Error("whoever has copied the key for recordings from the lost computer opens later ones, too")
	}
	if !must(b.State()).FileHere {
		t.Error("nobody says that the recovery file lies on this computer")
	}
	x := b.access(t)
	if !x.Code || len(x.Computers) != 1 || !x.Codes || !x.Manage || len(b.devices(t)) != 1 {
		t.Fatalf("%+v", x)
	}
	list := b.recordings(t)
	if len(list.Recordings) != 1 {
		t.Fatalf("%+v", list)
	}
	if _, err := b.Open(list.Recordings[0].ID, "a test"); err != nil {
		t.Error(err)
	}
	if err := a.SetGroup("", "The lost one"); err == nil {
		t.Error("the lost computer still signs")
	}
}

// Later there is a security key. Then the code goes, and with it the own key and the key for recordings that could have been copied. Each security key
// locks the new one.
func TestToSecurityKey(t *testing.T) {
	s, a, _ := setUpWithCode(t, true)
	d := s.add("SRV-WEB01", "web01", "", true)
	s.may("anna", text.SessionTerminal)
	a.devices(t)
	a.Close(a.terminal(t, d))
	var keys []securitykey.Token
	for range 2 {
		keys = append(keys, s.newKey())
		a.use(keys[len(keys)-1], nil)
		if err := a.RegisterKey(); err != nil {
			t.Fatal(err)
		}
		if len(keys) == 2 {
			a.use(keys[0], nil)
		}
		draft, err := a.Service.ConfirmOwn(a.newest())
		a.signsTwice(t, draft, err)
	}
	if x := a.access(t); len(x.Keys) != 2 || !x.Code {
		t.Fatalf("%+v", x)
	}
	before := must(a.rights(t.Context()))
	both := &twoKeys{keys: keys}
	a.key, a.touches, a.typed = both, 0, 0
	draft, err := a.SetCodes(a.newest(), false)
	if err != nil || len(draft.Facts) != 4 {
		t.Fatalf("%v %+v", err, draft.Facts)
	}
	a.signsTwice(t, draft, nil)
	if both.n != 3 || a.typed != 0 { // one for each key, and the second look
		t.Errorf("%d touches and %d codes", both.n, a.typed)
	}
	x := a.access(t)
	if x.Codes || x.Code || len(x.Computers) != 0 || len(x.Keys) != 2 || !x.Registered {
		t.Fatalf("%+v", x)
	}
	r := must(a.rights(t.Context()))
	if *r.me.HPKE == *before.me.HPKE || r.list.Settings.Recordings == before.list.Settings.Recordings {
		t.Error("whatever was copied here still opens what is new")
	}
	if _, err := before.pc.secret.Open(r.list, r.got.Locked[0], before.pc.id, *r.me.HPKE); err == nil {
		t.Error("the computer opens the new own key")
	}
	list := a.recordings(t)
	for _, k := range keys { // each one opens what was recorded before
		a.use(k, nil)
		if _, err := a.Open(list.Recordings[0].ID, "a test"); err != nil {
			t.Error(err)
		}
	}
	if d := must(a.SetCodes(a.newest(), true)); d.Again == 0 {
		t.Error("codes are allowed again without a second look")
	}
}

// twoKeys are both plugged in, and each is touched once it is asked for alone or first.
type twoKeys struct {
	securitykey.Token
	keys []securitykey.Token
	n    int
}

func (k *twoKeys) Sign(ctx context.Context, v text.Approval, keys []approval.Key, salt *text.Hash) (s approval.Signature, secret []byte, err error) {
	k.n++
	for _, one := range k.keys {
		if s, secret, err = one.Sign(ctx, v, keys, salt); err == nil {
			return s, secret, nil
		}
	}
	return s, nil, err
}

// The codes of a new phone count for nothing until somebody has confirmed it, and the page says so with the line for root.
func TestNewPhone(t *testing.T) {
	s, a, _ := setUpWithCode(t, true)
	s.codes.changed = true
	if err := a.SetGroup("", "Office"); code(err) != papers.CodeNewPhone {
		t.Error(err)
	}
	x := a.access(t)
	if len(x.NewPhones) != 1 || !x.NewPhones[0].Me || len(x.NewPhones[0].Code) != 19 {
		t.Fatalf("%+v", x.NewPhones)
	}
	if err := a.ConfirmNewPhone("id-anna"); code(err) != papers.CodeOnlyKey {
		t.Error("the new phone confirms itself:", err)
	}
	s.codes.changed = false
	if err := a.RegisterKey(); err != nil {
		t.Fatal(err)
	}
	draft, err := a.Service.ConfirmOwn(a.newest())
	a.signsTwice(t, draft, err)
	s.codes.changed = true
	a.touches, a.typed = 0, 0
	if err := a.ConfirmNewPhone("id-anna"); err != nil || a.touches != 1 || a.typed != 0 {
		t.Error(err, a.touches, a.typed)
	}
	if x := a.access(t); len(x.NewPhones) != 0 {
		t.Errorf("%+v", x.NewPhones)
	}
}

// With a critical device only a security key counts, also for somebody who has both on this computer and prefers codes.
func TestCodeAtCritical(t *testing.T) {
	secretstore.UseMemory()
	s := newStandIn(t)
	d, other := s.add("SRV-DB01", "db01", "", true), s.add("SRV-02", "srv02", "", true)
	s.may("jana", text.SessionTerminal)
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { v := *s.list.Settings; v.Codes = true; c.Settings = &v })
	jana, anna := s.app(t, "jana"), s.app(t, "anna")
	if err := jana.RegisterComputer(); err != nil {
		t.Fatal(err)
	}
	w := anna.access(t).Waiting
	if len(w) != 1 || !w[0].Before {
		t.Fatalf("%+v", w)
	}
	if err := anna.ConfirmKey(w[0], Rights{Manages: true, Recordings: true, Groups: []Grant{{Group: anna.access(t).Groups[0].ID, Terminal: true}}}); err != nil {
		t.Fatal(err)
	}
	jana.devices(t)
	jana.Close(jana.terminal(t, d))
	if jana.typed != 1 {
		t.Error("the terminal needs", jana.typed, "codes")
	}
	db := must(text.Sum(d.keys))
	others := func(n uint64) {
		s.step(s.people["anna"], func(c *text.ApprovalAccess) {
			c.Critical = []text.AccessCritical{{Device: db, Through: db, Others: n}}
		})
	}
	others(1)
	jana.typed = 0
	jana.devices(t)
	id := must(jana.Connect(jana.idOf(d), Login{User: "root", Why: "The database is full"}))
	if st := jana.last(id); st.Why != papers.CodeOnlyKey || jana.typed != 0 {
		t.Errorf("%+v, %d codes", st, jana.typed)
	}
	if _, err := jana.SetCritical(jana.newest(), jana.idOf(d), 0); code(err) != papers.CodeOnlyKey {
		t.Error(err)
	}
	if n := anna.access(t); n.Confirm != 3 {
		t.Error("so many may confirm:", n.Confirm)
	}

	// Its recordings, too: if the signed list says that it is critical now, whatever its name was then, or the server that it was one since then.
	session, _, rec := s.records(other)
	if err := rec.End("exit"); err != nil {
		t.Fatal(err)
	}
	opens := func(says papers.Recording) string {
		s.Stored = func(out *papers.Recordings) {
			for i := range out.Recordings {
				r := &out.Recordings[i]
				r.Through, r.Shows, r.Critical = says.Through, says.Shows, says.Critical
			}
		}
		jana.typed = 0
		jana.recordings(t)
		_, err := jana.Open(session.String(), "a test")
		return fmt.Sprint(code(err), " ", jana.typed)
	}
	unknown := papers.Recording{Through: "SRV-02"} // the server doesn't know any more what it shows
	got := []string{opens(papers.Recording{}), opens(papers.Recording{Through: "SRV-02", Shows: &db}), opens(unknown)}
	others(0)
	if got = append(got, opens(unknown), opens(papers.Recording{Critical: true})); !slices.Equal(got, []string{"<nil> 1", "only-key 0", "only-key 0", "<nil> 1", "only-key 0"}) {
		t.Errorf("%q", got)
	}
}

// The recovery file is on this same computer: one line reminds, until it lies somewhere else or was moved.
func TestFileHere(t *testing.T) {
	_, a, recovery := setUpWithCode(t, true)
	b := must(os.ReadFile(a.save))
	if err := os.Remove(a.save); err != nil {
		t.Fatal(err)
	}
	if must(a.State()).FileHere {
		t.Error("it was moved, and the app still reminds")
	}
	if must(a.State()).FileHere {
		t.Error("the app reminds again")
	}
	if len(b) == 0 || recovery == "" {
		t.Error("there was no file")
	}
}

// The list that the page shows is the program's own, and a refusal names the key.
func TestKeysThatWork(t *testing.T) {
	a := newStandIn(t).app(t, "anna")
	list := a.KeysThatWork()
	if len(list) != 4 || !strings.HasPrefix(list[0].Name, "Security Key NFC") || list[0].Firmware != "5.7" || list[3].Firmware != "5.7.2" {
		t.Errorf("%+v", list)
	}
	if said := firmware(&attest.OldFirmware{Model: "YubiKey 5 Series with NFC", Firmware: "5.4.3", Needs: "5.7"}); said != "YubiKey 5 Series with NFC|5.4.3|5.7" {
		t.Error(said)
	}
}
