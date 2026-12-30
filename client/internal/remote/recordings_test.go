package remote

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"wg-client/internal/managed"

	"proidentity/remote/appside"
	"proidentity/remote/files"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/securitykey"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// terminal opens one and waits for the prompt.
func (a *app) terminal(t testing.TB, d *device) string {
	t.Helper()
	id, err := a.Connect(a.idOf(d), Login{User: "root", Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doPassword, "")
	if err := a.Service.Password(id, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doReady, "")
	a.until(t, id, "# ")
	return id
}

func (a *app) input(t testing.TB, id, keys, want string) {
	t.Helper()
	if err := a.Input(id, []byte(keys)); err != nil {
		t.Fatal(err)
	}
	a.until(t, id, want)
}

// last skips what is still on its way.
func (a *app) last(id string) Step { return a.skipTo(id, doEnd) }

func (a *app) skipTo(id, do string) Step {
	st := a.Next(id)
	for st.Do != do && st.Do != doEnd {
		st = a.Next(id)
	}
	return st
}

func (a *app) recordings(t testing.TB) Recordings {
	t.Helper()
	list, err := a.Recordings()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (a *app) running(t testing.TB) []Running {
	t.Helper()
	list, err := a.Running()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (a *app) shown(t testing.TB, id string) (out string, last Shown) {
	t.Helper()
	for {
		list, err := a.Shown(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			return out, last
		}
		for _, x := range list {
			if x.At < last.At {
				t.Errorf("%+v after %+v", x, last)
			}
			out, last = out+string(x.Output), x
		}
	}
}

func TestPlayRecording(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	a.input(t, id, "hello\r", "you: hello")
	if err := a.Input(id, []byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	expect(t, a.last(id), doEnd, terminal.WhyExit)
	s.quiet()

	r := a.recordings(t).Recordings[0]
	if r.Name != "SRV-WEB01" || !r.OK || r.Username != "anna" || r.State != papers.RecordingComplete {
		t.Fatalf("%+v", r)
	}
	for _, reason := range []string{"", " a ", strings.Repeat("x", 201)} {
		if _, err := a.Open(r.ID, reason); code(err) != codeReason {
			t.Errorf("opened for the reason %q: %v", reason, err)
		}
	}
	open := func() Opened {
		t.Helper()
		o, err := a.Open(r.ID, "a test")
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	before := a.touches
	o := open()
	if a.touches != before+1 {
		t.Error("one recording needs", a.touches-before, "touches")
	}
	if !o.Complete || o.Differs || o.Problem != "" || o.Device != "SRV-WEB01" || o.Username != "anna" || o.Computer != "PC-1" || len(o.Marks) != 2 ||
		o.Marks[0].Note != "login root" || o.Marks[1].Note != "end exit" {
		t.Errorf("%+v", o)
	}
	for range 2 { // Play goes back to the beginning
		if err := a.Play(o.ID, 0); err != nil {
			t.Fatal(err)
		}
		if out, last := a.shown(t, o.ID); !strings.Contains(out, "you: hello") || !strings.HasPrefix(out, "Linux web01") || last.At > o.Until-o.Began+1 || last.Mark == nil || last.Mark.Note != "end exit" {
			t.Errorf("%q %+v", out, last)
		}
	}
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	a.ClosePlayer(o.ID)
	if _, err := a.Shown(o.ID); code(err) != codeGone {
		t.Error("a closed recording goes on:", err)
	}

	// Somebody else signs in: what was open is closed for him.
	o, client := open(), a.in.Client
	a.in.Client = managed.NewClient(s.URL, "token jana")
	if err := a.Play(o.ID, 0); code(err) != codeGone {
		t.Error("the next person plays what was opened before:", err)
	}
	a.in.Client = client

	// The server names another person, or spoils what it has.
	s.Stored = func(l *papers.Recordings) { l.Recordings[0].Username = "jana" }
	if a.recordings(t); !open().Differs {
		t.Error("nobody notices that the server names somebody else")
	}
	s.Stored = nil
	a.recordings(t)
	for name, f := range map[string]func([][]byte) [][]byte{
		"the end":  func(p [][]byte) [][]byte { return p[:len(p)-1] },
		"a middle": func(p [][]byte) [][]byte { return slices.Delete(p, 1, 2) },
	} {
		s.Spoil = f
		if o := open(); o.Complete || o.Problem == "" || o.Until < o.Began {
			t.Errorf("%s: %+v", name, o)
		}
	}
	// What was changed behind the index shows when it is loaded. Nothing of it is shown.
	s.Spoil = func(p [][]byte) [][]byte {
		p[1][len(p[1])-1] ^= 1
		return p
	}
	o = open()
	if err := a.Play(o.ID, 0); err != nil || !o.Complete {
		t.Fatalf("%+v %v", o, err)
	}
	for {
		list, err := a.Shown(o.ID)
		if code(err) == codeChanged {
			break
		}
		if err != nil || len(list) == 0 {
			t.Fatal("nobody notices a changed byte:", err)
		}
		for _, x := range list {
			if len(x.Output) > 0 {
				t.Error("shown from a changed piece")
			}
		}
	}
	s.Spoil = func(p [][]byte) [][]byte { return p[1:] }
	if _, err := a.Open(r.ID, "a test"); code(err) != codeUnproven {
		t.Error("without the first piece:", err)
	}
	s.Spoil = nil

	// Another recordings key, as after the way back with the recovery file.
	key := must(lock.NewKey())
	s.step(s.people["anna"], func(c *text.ApprovalAccess) { x := *s.list.Settings; x.Recordings, c.Settings = lock.Public(key), &x })
	me, _ := s.list.Person("id-anna")
	s.keys["id-anna"] = must(appside.LockRecordings(*s.list, me, key))
	if _, err := a.Open(r.ID, "a test"); code(err) != codeLocked {
		t.Error("locked with the key before:", err)
	}

	// Somebody who doesn't see recordings gets nothing, whatever the server says.
	jana := s.app(t, "jana")
	jana.Service.recordings = a.Service.recordings
	if _, err := jana.Open(r.ID, "a test"); code(err) != papers.CodeNotAllowed || jana.touches != 0 {
		t.Error("opened by somebody without the right:", err)
	}
	// The server asks for something else than the person wants.
	a.use(s.people["anna"].Token, securitykey.ErrCancelled)
	if _, err := a.Open(r.ID, "a test"); code(err) != codeKeyCancelled {
		t.Error("opened without a touch:", err)
	}
	a.use(s.people["peter"].Token, nil)
	if _, err := a.Open(r.ID, "a test"); code(err) != codeKeyUnknown {
		t.Error("opened with somebody else's key:", err)
	}
}

// records begins a recording of a terminal, without the session.
func (s *standIn) records(d *device) (session text.ID, kept *store, w *recording.Writer) {
	session, kept = papers.NewID(), &store{}
	now := uint64(time.Now().Unix())
	ticket := s.signed(text.TicketSession{MainKey: s.Working.MainKey, List: s.Working.List.Number, Session: session, AgentValue: text.Random{1}, App: papers.NewID(), AppKeys: text.Hash{1}, Agent: d.ID, AgentKeys: must(text.Sum(d.keys)), Device: d.Name,
		Computer: "PC-1", Person: "id-anna", Username: "anna", Kind: text.SessionTerminal, Access: s.list.Number, Asked: now, Made: now, Until: now + 3600})
	w = must(recording.NewWriter(kept, d.way.Key, s.list.ForRecording(), ticket))
	w.Resize(100, 30)
	s.mu.Lock()
	s.stores[session] = kept
	s.mu.Unlock()
	return session, kept, w
}

// 2,000 small files don't hide the one after them.
func TestManyFilesInARecording(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	session, _, w := s.records(d)
	const small, secret = 2000, "/srv/crm/customers.sql"
	for i := range small + 1 {
		f := files.Fact{Do: files.From, Path: fmt.Sprintf("/home/anna/icons/%d.svg", i), Size: 300}
		if i == small {
			f.Path = secret
		}
		w.File(f.Bytes(), false)
		f.Over, f.Sum = true, [32]byte{1}
		w.File(f.Bytes(), true)
	}
	if err := w.End("exit"); err != nil {
		t.Fatal(err)
	}
	a.recordings(t)
	o, err := a.Open(session.String(), "a test")
	if err != nil || !o.Complete || o.More == 0 {
		t.Fatalf("%v, %v, %d", err, o.Complete, o.More)
	}
	names := map[string]bool{}
	see := func(marks []Mark) {
		for _, m := range marks {
			if m.File != nil && m.File.Over {
				names[m.File.Path] = true
			}
		}
	}
	see(o.Marks)
	if uint64(len(names))+o.More != small+2 { // and the end
		t.Errorf("%d are there, and it says that %d are missing", len(names), o.More)
	}
	for next := 0; ; {
		f, err := a.MoreMarks(o.ID, next)
		if err != nil {
			t.Fatal(err)
		}
		if see(f.Marks); f.Next == 0 {
			break
		}
		next = f.Next
	}
	if len(names) != small+1 || !names[secret] {
		t.Error(len(names), names[secret])
	}
	a.ClosePlayer(o.ID)
	if _, err := a.MoreMarks(o.ID, 0); code(err) != codeGone {
		t.Error(err)
	}
}

// A long recording opens without being loaded, and a jump loads only what is needed there.
func TestLongRecording(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	session, kept, w := s.records(d)
	const megabytes = 40
	noise := make([]byte, 1<<20)
	random := rand.NewChaCha8([32]byte{1})
	for i := range megabytes {
		_, _ = random.Read(noise)
		w.Output(fmt.Appendf(noise[:0:0], "<%02d>", i))
		w.Output(noise)
		if i == megabytes/2 {
			w.File(files.Fact{Do: files.From, Path: "/etc/report\u202e.pdf", Size: 7, Over: true, Came: 7, Sum: [32]byte{0xab}}.Bytes(), true)
		}
	}
	if err := w.End("exit"); err != nil {
		t.Fatal(err)
	}
	loads := func() int { kept.mu.Lock(); defer kept.mu.Unlock(); n := kept.loaded; kept.loaded = 0; return n }

	a.recordings(t)
	o, err := a.Open(session.String(), "a test")
	if err != nil || !o.Complete {
		t.Fatalf("%+v %v", o, err)
	}
	if n := loads(); n > recording.MaxPiece {
		t.Errorf("opening has loaded %d bytes", n)
	}
	if len(o.Marks) != 2 || o.Marks[0].File == nil || o.Marks[0].File.Path != `/etc/report\u202e.pdf` || o.Marks[0].File.Do != "from" || o.Marks[0].File.Came != 7 || !strings.HasPrefix(o.Marks[0].File.Sum, "ab00") || o.Marks[1].Note != "end exit" {
		t.Errorf("%+v", o.Marks)
	}
	// To the end. Nobody asks for the last answers, so nothing more is loaded.
	if err := a.Play(o.ID, o.Until-o.Began); err != nil {
		t.Fatal(err)
	}
	var out []byte
	for first := true; ; first = false {
		list, err := a.Shown(o.ID)
		if err != nil {
			t.Fatal(err)
		}
		if first && (len(list) == 0 || list[0].Cols != 100) {
			t.Error("it doesn't begin with the size of the terminal")
		}
		if len(list) == 0 {
			break
		}
		for _, x := range list {
			out = append(out, x.Output...)
		}
	}
	if n := loads(); n > 14<<20 || !bytes.Contains(out, []byte("<39>")) || bytes.Contains(out, []byte("<10>")) {
		t.Errorf("a jump to the end has loaded %d bytes, and shows %d", n, len(out))
	}
	// From the beginning, and nobody looks at it: it waits.
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := loads(); n > 2*recording.MaxLoad {
		t.Errorf("%d bytes have come although nobody has shown them", n)
	}

	// Somebody jumps while a part is still loading: nobody waits for that one.
	loading, goOn := make(chan struct{}), make(chan struct{})
	s.mu.Lock()
	s.Load = func() { s.Load = nil; s.mu.Unlock(); close(loading); <-goOn; s.mu.Lock() }
	s.mu.Unlock()
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	before := make(chan int, 1)
	go func() { list, _ := a.Shown(o.ID); before <- len(list) }()
	<-loading
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	if n := <-before; n != 0 {
		t.Error("an answer of the time before the jump")
	}
	close(goOn)
	if list, err := a.Shown(o.ID); err != nil || len(list) == 0 {
		t.Error(len(list), err)
	}
}

// Somebody else signs in while a recording is being checked, or while it plays. It belongs to the one who has
// opened it, and the next person sees nothing of it.
func TestSignedOutWhileOpening(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	if err := a.Input(id, []byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	a.last(id)
	s.quiet()
	r := a.recordings(t).Recordings[0]
	before := a.in.Client
	signsIn := func(c *managed.Client) {
		a.inMu.Lock()
		defer a.inMu.Unlock()
		a.in.Client = c
	}
	s.Load = func() { signsIn(managed.NewClient(s.URL, "other token")) }
	if o, err := a.Open(r.ID, "a test"); code(err) != codeSignedOut || len(a.players) != 0 {
		t.Errorf("%+v %v, %d players", o, err, len(a.players))
	}
	s.Load = nil
	signsIn(before)
	o, err := a.Open(r.ID, "a test")
	if err != nil {
		t.Fatal(err)
	}
	signsIn(managed.NewClient(s.URL, "other token"))
	if err := a.Play(o.ID, 0); code(err) != codeGone {
		t.Error("the next person plays it:", err)
	}
}

// What the device has signed must be there.
func TestMissingRecording(t *testing.T) {
	s := newStandIn(t)
	d, other := s.add("SRV-WEB01", "web01", "", true), s.add("SRV-DB01", "db01", "", true)
	a := s.app(t, "anna")
	now := uint64(time.Now().Unix())
	missing := papers.NewID()
	list := func(d *device, made uint64, sessions ...text.RecordedSession) text.Signed {
		return must(d.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: d.ID, Made: made, Number: s.number(), Version: "0.1.0", Access: s.list.Number, Step: s.list.Hash, Sessions: sessions}))
	}
	old := list(d, now-600)
	// Nothing yet: the page says so.
	if got := a.recordings(t); !slices.Equal(got.Lists, []DeviceList{{Name: "SRV-DB01"}, {Name: "SRV-WEB01"}}) || len(got.Doubtful) != 0 {
		t.Errorf("%+v", got)
	}
	s.sessions[d.ID] = list(d, now, text.RecordedSession{Session: missing, Began: now - 3600, Ended: now - 3000},
		text.RecordedSession{Session: papers.NewID(), Began: now - 100*86400}, text.RecordedSession{Session: papers.NewID(), Began: now - 5})
	got := a.recordings(t)
	if r := got.Recordings; len(r) != 1 || r[0].ID != missing.String() || r[0].State != stateMissing || r[0].Name != "SRV-WEB01" || r[0].Began != int64(now-3600) || len(got.Doubtful) != 0 ||
		!slices.Equal(got.Lists, []DeviceList{{Name: "SRV-DB01"}, {"SRV-WEB01", int64(now), false}}) {
		t.Errorf("%+v", got)
	}
	s.Stored = func(r *papers.Recordings) { r.Cleared = []text.ID{missing} }
	if r := a.recordings(t).Recordings; len(r) != 1 || r[0].State != stateCleared {
		t.Errorf("deleted for space, says the server: %+v", r)
	}
	s.Stored = nil
	for name, spoil := range map[string]func(){
		"an older list": func() { s.sessions[d.ID] = old },
		"no list":       func() { delete(s.sessions, d.ID) },
		"signed by somebody else": func() {
			s.sessions[d.ID] = must(other.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: d.ID, Made: now + 1, Number: s.number(), Version: "0.1.0", Access: s.list.Number, Step: s.list.Hash}))
		},
		"a number twice": func() {
			x := text.RecordedSession{Session: papers.NewID(), Began: now - 5}
			s.sessions[d.ID] = list(d, now+1, x, x)
		},
	} {
		spoil()
		if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{"SRV-WEB01"}) {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// The server leaves out the other device, which has never shown a list. The signed list knows it.
	s.lie = func(l []papers.Device) []papers.Device {
		return slices.DeleteFunc(l, func(x papers.Device) bool { return x.ID == other.ID })
	}
	delete(s.sessions, d.ID)
	if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{text.ShortCode(must(text.Sum(other.keys))), "SRV-WEB01"}) && !slices.Equal(got.Doubtful, []string{"SRV-WEB01", text.ShortCode(must(text.Sum(other.keys)))}) {
		t.Errorf("nobody notices the device that is left out: %+v", got)
	}
	s.lie = nil

	// The server keeps showing a list from before the session that it hides.
	delete(s.sessions, d.ID)
	s.sessions[other.ID] = list(other, now-3*3600)
	if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{"SRV-DB01", "SRV-WEB01"}) || !slices.Equal(got.Lists, []DeviceList{{"SRV-DB01", int64(now - 3*3600), false}}) {
		t.Errorf("%+v", got)
	}
	s.mu.Lock()
	other.Connected = false // then it can't sign a new one
	s.mu.Unlock()
	if got := a.recordings(t); !slices.Equal(got.Doubtful, []string{"SRV-WEB01"}) || len(got.Lists) != 1 {
		t.Errorf("%+v", got)
	}
}

// What a hacked server says to hide a recording: that the device isn't connected, so its old list looks right, or that a
// recording of another device is this one.
func TestHiddenRecording(t *testing.T) {
	now := uint64(time.Now().Unix())
	for name, c := range map[string]struct {
		made     uint64
		recorded bool // the device has recorded something just now
		same     bool // both devices name the session that only the other one has recorded
		nameless bool // the server names neither of them
		doubtful int
		old      bool
		missing  int
	}{
		"switched off since the morning":         {made: now - 5*3600},
		"switched off since yesterday":           {made: now - 25*3600, old: true},
		"switched off, but it has just recorded": {made: now - 5*3600, recorded: true, doubtful: 1},
		"one session of two devices":             {made: now, same: true, doubtful: 2, missing: 1},
		"one session of two without a name":      {made: now, same: true, nameless: true, doubtful: 2, missing: 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			d, other := s.add("SRV-WEB01", "web01", "", false), s.add("SRV-DB01", "db01", "", false)
			a := s.app(t, "anna")
			sessions := []text.RecordedSession{}
			if c.recorded {
				s.records(d)
			}
			if c.same {
				id, _, _ := s.records(other)
				sessions = append(sessions, text.RecordedSession{Session: id, Began: now - 3600, Ended: now - 3000})
			}
			for _, x := range []*device{d, other} {
				made := now
				if x == d {
					made = c.made
				}
				s.sessions[x.ID] = must(x.way.Key.Sign(text.RecordingSessions{MainKey: s.Working.MainKey, Agent: x.ID, Made: made, Number: s.number(), Version: "0.1.0", Access: s.list.Number, Step: s.list.Hash, Sessions: sessions}))
			}
			names := map[*device]string{d: "SRV-WEB01", other: "SRV-DB01"}
			if c.nameless {
				s.lie = func([]papers.Device) []papers.Device { return nil }
				for _, x := range []*device{d, other} {
					x.Name, names[x] = "", text.ShortCode(must(text.Sum(x.keys)))
				}
			}
			doubtful := slices.Sorted(slices.Values([]string{names[d], names[other]}[:c.doubtful]))
			got := a.recordings(t)
			missing := slices.DeleteFunc(got.Recordings, func(r Recording) bool { return r.State != stateMissing })
			if !slices.Equal(got.Doubtful, doubtful) || len(missing) != c.missing || c.missing > 0 && missing[0].Name != names[d] {
				t.Errorf("%q instead of %q, %+v", got.Doubtful, doubtful, missing)
			}
			if i := slices.IndexFunc(got.Lists, func(l DeviceList) bool { return l.Name == names[d] }); i < 0 || got.Lists[i].Old != c.old {
				t.Errorf("%+v", got.Lists)
			}
		})
	}
}

// Somebody else watches: the person who works sees the name, and nothing can be typed.
func TestWatch(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a, jana := s.app(t, "anna"), s.app(t, "jana")
	id := a.terminal(t, d)
	a.input(t, id, "before\r", "you: before")

	mine, hers := a.running(t), jana.running(t)
	if len(mine) != 1 || !mine[0].Mine || mine[0].Username != "anna" || mine[0].Name != "SRV-WEB01" || !mine[0].Watch || hers[0].Mine || hers[0].Watch {
		t.Fatalf("%+v %+v", mine, hers)
	}
	if _, err := jana.Watch(papers.NewID().String(), false, ""); code(err) != codeGone {
		t.Error("a session that the list doesn't have:", err)
	}
	if _, err := jana.Watch(hers[0].ID, false, ""); code(err) != codeNoRight || jana.touches != 0 {
		t.Error("watched without the right:", err)
	}

	// She gets the right, only to watch.
	s.may("jana", text.SessionWatch)
	if hers = jana.running(t); !hers[0].Watch {
		t.Fatalf("%+v", hers)
	}
	if now := jana.devices(t); len(now) != 1 || now[0].Terminal || !now[0].Watch {
		t.Errorf("%+v", now)
	}
	id2, err := jana.Connect(a.idOf(d), Login{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, jana.Next(id2), doEnd, codeNoRight)
	w, err := jana.Watch(hers[0].ID, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if st := jana.Next(w); st.Do != doApprove || st.Approve.Kind != "watch" || st.Approve.Device != "SRV-WEB01" {
		t.Fatalf("%+v", st)
	}
	expect(t, jana.Next(w), doApproved, "")
	if jana.touches != 1 {
		t.Error("a live view needs", jana.touches, "touches")
	}
	expect(t, jana.Next(w), doReady, "")
	var seen bytes.Buffer
	sizes := [][2]int{}
	for !strings.Contains(seen.String(), "you: before") {
		switch st := jana.Next(w); st.Do {
		case doOutput:
			seen.Write(st.Output)
		case doSize:
			sizes = append(sizes, [2]int{st.Cols, st.Rows})
		default:
			t.Fatalf("%+v", st)
		}
	}
	if len(sizes) == 0 || sizes[len(sizes)-1] != [2]int{100, 30} {
		t.Error(sizes)
	}
	if st := a.skipTo(id, doWatched); st.Do != doWatched || !slices.Equal(st.Watchers, []string{"jana"}) {
		t.Errorf("%+v", st)
	}
	if err := jana.Input(w, []byte("rm -rf /\r")); err == nil {
		t.Error("somebody who watches can type")
	}
	if err := jana.Resize(w, 10, 10); err == nil {
		t.Error("somebody who watches can change the size")
	}
	if got := a.running(t); !slices.Equal(got[0].Watchers, []string{"jana"}) {
		t.Errorf("%+v", got)
	}
	a.input(t, id, "live\r", "you: live")
	jana.until(t, w, "you: live")
	if err := jana.Close(w); err != nil {
		t.Fatal(err)
	}
	if st := a.skipTo(id, doWatched); st.Do != doWatched || len(st.Watchers) != 0 {
		t.Errorf("%+v", st)
	}

	// The person who works closes it.
	if w, err = jana.Watch(hers[0].ID, false, ""); err != nil {
		t.Fatal(err)
	}
	expect(t, jana.after(w), doReady, "")
	if err := a.Close(id); err != nil {
		t.Fatal(err)
	}
	expect(t, jana.last(w), doEnd, whyLeft)
}

func TestEnd(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	a, jana := s.app(t, "anna"), s.app(t, "jana")
	id := a.terminal(t, d)
	if err := jana.End("../devices"); code(err) != codeGone {
		t.Error(err)
	}
	running := jana.running(t)[0].ID
	if err := jana.End(running); err != nil {
		t.Fatal(err)
	}
	if st := a.last(id); st.Why != terminal.WhyEnded || st.Detail != "jana" {
		t.Errorf("%+v", st)
	}
	s.quiet()
	if err := jana.End(running); code(err) != codeGone {
		t.Error(err)
	}
}

// A hacked server asks for something else than the person wants, or makes a ticket for something
// else than was approved. The app stops before anything is signed, or before a password is asked.
func TestOnlyWhatThePersonWants(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	s.add("SRV-DB01", "db01", "", true)
	a := s.app(t, "anna")
	a.terminal(t, d)
	running, other := a.running(t)[0].ID, papers.NewID()
	ends := func(what, why string, touches int, start func() (string, error)) {
		t.Helper()
		before := a.touches
		id, err := start()
		if err != nil {
			t.Fatal(err)
		}
		if st := a.after(id); st.Do != doEnd || st.Why != why || a.touches != before+touches {
			t.Errorf("%s: %+v, touched %d times", what, st, a.touches-before)
		}
	}
	terminal := func() (string, error) { return a.Connect(a.idOf(d), Login{User: "root"}) }
	watch := func() (string, error) { return a.Watch(running, false, "") }
	for what, change := range map[string]func(*text.ApprovalConnection){
		"another device":   func(v *text.ApprovalConnection) { v.Agent = text.Hash{1} },
		"another name":     func(v *text.ApprovalConnection) { v.Device = "SRV-DB01" },
		"another computer": func(v *text.ApprovalConnection) { v.App = text.Hash{1} },
		"another person":   func(v *text.ApprovalConnection) { v.Person = "id-jana" },
		"another kind":     func(v *text.ApprovalConnection) { v.Kind, v.Watched = text.SessionWatch, &other },
		"nine hours":       func(v *text.ApprovalConnection) { v.Until = v.Asked + 9*3600 },
	} {
		s.Ask = change
		ends(what, codeAsks, 0, terminal)
	}
	s.Ask = func(v *text.ApprovalConnection) { v.Watched = &other }
	ends("another session to watch", codeAsks, 0, watch)
	s.Ask = nil

	// The keys that the server names now aren't the confirmed ones, or it changes name or group.
	entry, id := d.Entry, a.idOf(d)
	for what, change := range map[string]func(*text.AccessDevice){
		"another device in its place": func(e *text.AccessDevice) { e.KeyAgent = s.devices[1].keys },
		"a new name":                  func(e *text.AccessDevice) { e.Name = "SRV-PRODUCTION" },
		"another group":               func(e *text.AccessDevice) { e.Group = text.ID{1} },
	} {
		e := must(text.Read[text.AccessDevice](entry))
		change(&e)
		d.Entry = must(text.Bytes(e))
		if list, err := s.app(t, "anna").Devices(); err != nil || slices.ContainsFunc(list.Devices, func(x Device) bool { return x.Name == d.Name && (x.OK || x.Terminal) }) {
			t.Errorf("%s: %+v %v", what, list, err)
		}
		a.Service.list[id] = d.Device
		ends(what, codeDevice, 0, terminal)
	}
	d.Entry = entry
	a.devices(t)

	// Everything was approved, but the ticket is another one. The stand-in lets the device refuse it.
	s.Sign = func(k *text.TicketSession) { k.Until += 3600 }
	ends("a longer ticket", papers.CodeNotAllowed, 1, terminal)
	s.Sign = nil
	a.use(s.people["anna"].Token, securitykey.ErrCancelled)
	ends("no touch", codeKeyCancelled, 1, terminal)
	a.use(s.people["jana"].Token, nil)
	ends("somebody else's key", codeKeyUnknown, 1, terminal)
}

// A connection that breaks says why in words of its own, and never "EOF".
func TestWhyItBroke(t *testing.T) {
	for _, x := range []struct {
		why string
		do  func(*standIn, *device)
	}{
		{whyLost, func(*standIn, *device) {}},
		{whyLostDevice, func(_ *standIn, d *device) { d.Connected = false }},
		{whyLostRemoved, func(s *standIn, _ *device) { s.devices = nil }},
		{terminal.WhyWithdrawn, func(s *standIn, _ *device) { clear(s.apps); s.No = true }},
		{whyLostServer, func(s *standIn, _ *device) { s.Control = nil }},
	} {
		s := newStandIn(t)
		d := s.add("SRV-WEB01", "web01", "", true)
		a := s.app(t, "anna")
		id := a.terminal(t, d)
		s.mu.Lock()
		x.do(s, d)
		for _, r := range s.open {
			r.mu.Lock()
			r.conn.Close()
			r.mu.Unlock()
		}
		s.mu.Unlock()
		if x.why == whyLostServer {
			a.link.conn.Close()
		}
		if st := a.last(id); st.Why != x.why || strings.Contains(st.Detail, "EOF") {
			t.Errorf("%+v, expected %q", st, x.why)
		}
	}
	if st := (&Service{}).reason(&session{}, &terminal.Ended{Why: terminal.WhyError, Detail: "read: EOF"}); st.Detail != "" {
		t.Errorf("%+v", st)
	}

}
