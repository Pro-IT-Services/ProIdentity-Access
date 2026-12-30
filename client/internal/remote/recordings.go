package remote

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wg-client/internal/managed"

	"proidentity/remote/appside"
	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

const (
	codeTooLarge  = "too-large"     // the index of the recording: weeks
	codeChanged   = "part-changed"  // a part of it isn't what the device has signed
	codeReason    = "reason"        // too short or too long
	codeUnproven  = "unproven"      // nothing of the recording could be proven
	codeLocked    = "locked"        // with a key that nobody has any more
	stateMissing  = "missing"       // beside papers.Recording…: the device had this session, but the server has no recording
	stateCleared  = "cleared"       // the same, and the server says that it has deleted it because space was short
	onItsWay      = 2 * time.Minute // so long a new recording may take to get to the server
	oldList       = 2 * time.Hour   // a connected device signs its list anew every hour
	mostShown     = 2000            // events for one call of the page
	mostShownSize = 256 << 10
	partsAhead    = 4 // so many such answers wait, so the next few MB are loaded while these play
)

// Recording is one line of the list. Whether it is complete and true, only opening it shows.
type Recording struct {
	ID       string `json:"id"`
	OK       bool   `json:"ok"`      // somebody has confirmed its device
	Name     string `json:"name"`    // of the device
	Through  string `json:"through"` // the one that reaches it and has recorded it, if it has no program of ours
	Kind     string `json:"kind"`
	Username string `json:"username"` // "" if it is missing: the device names only the time
	Computer string `json:"computer"`
	Began    int64  `json:"began"`
	Until    int64  `json:"until"`
	Size     int64  `json:"size"`
	State    string `json:"state"`
	// Nothing: the device has signed that nobody could see anything in this session, or do anything, and this is why it has ended. The page
	// doesn't show it among the others.
	Nothing string `json:"nothing,omitempty"`
}

type Recordings struct {
	Recordings []Recording `json:"recordings"`
	// Doubtful names devices whose own list of sessions the server doesn't show any more, shows
	// in an older version than before or than it should be by now, or changed, and those that it
	// leaves out although they stand in the signed list. Recordings of them may be missing unnoticed.
	Doubtful []string `json:"doubtful"`
	// Lists says how old the lists of the other devices are.
	Lists []DeviceList `json:"lists"`
}

// DeviceList is one device's own list of its sessions.
type DeviceList struct {
	Name string `json:"name"`
	Made int64  `json:"made"` // when the device has signed it. 0: there is none yet
	Old  bool   `json:"old"`  // more than a day ago, whatever the server says about the device
}

// Recordings lists what the server has, and what it should have by the devices' own word. A device
// counts if somebody has ever confirmed its keys, also if it is gone by now.
func (s *Service) Recordings() (Recordings, error) {
	ctx, out := context.Background(), Recordings{Recordings: []Recording{}, Doubtful: []string{}, Lists: []DeviceList{}}
	r, devices, err := s.devices(ctx)
	if err != nil {
		return out, err
	}
	var got papers.Recordings
	if _, err := s.ask(ctx, "GET", "/v1/app/recordings", nil, &got); err != nil {
		return out, err
	}
	names, connected, records := map[string]string{}, map[string]bool{}, map[string]bool{} // by keys hash, as all of these
	for _, d := range devices {
		if v := r.device(d); v.OK {
			h := keysName(v.hash)
			names[h], connected[h], records[h] = v.Name, d.Connected, v.target == nil
		}
	}
	list, have := map[string]papers.Recording{}, map[string][]text.ID{} // have: by the device that has recorded them
	last := map[string]int64{}                                          // when it was there the last time, by its recordings
	marks := map[string]text.SeenSession{}                              // by the device and the session
	for _, x := range got.Recordings {
		id := x.Session.String()
		_, h, ok := r.known.device(x.Keys)
		list[id], have[h], last[h] = x, append(have[h], x.Session), max(last[h], x.Until)
		name, through := cmp.Or(names[h], x.Device), ""
		if x.Through != "" {
			name, through = x.Device, cmp.Or(names[h], x.Through)
		}
		out.Recordings = append(out.Recordings, Recording{ID: id, OK: ok, Name: name, Through: through, Kind: x.Kind,
			Username: x.Username, Computer: x.Computer, Began: x.Began, Until: x.Until, Size: x.Size, State: x.State})
	}
	s.mu.Lock()
	s.recordings = list
	s.mu.Unlock()

	lists, shown, whose := map[string]text.RecordingSessions{}, map[string]string{}, map[text.ID]string{} // shown: the name
	now := time.Now()
	for _, d := range got.Sessions {
		keys, h, ok := r.known.device(d.Keys)
		name := cmp.Or(names[h], d.Device, codeOf(h), d.Agent.String())
		shown[h] = name
		var sessions text.RecordingSessions
		err := errors.New("nobody has confirmed this device")
		if ok {
			sessions, err = signedSessions(keys, d.Agent, r.known.Lists[h], d.Signed)
		}
		if err != nil {
			out.Doubtful = append(out.Doubtful, name)
			continue
		}
		lists[h] = sessions
		if d.Seen != nil { // without it all of them count as seen, as in 0.8.0
			if l, err := sign.Open[text.RecordingSeen](keys.Keys, *d.Seen); err == nil && l.MainKey == keys.MainKey && l.Agent == d.Agent {
				for _, m := range l.Sessions {
					marks[h+m.Session.String()] = m
				}
			}
		}
		for _, x := range sessions.Sessions { // two devices never have the same session, so one of them lies
			if other, ok := whose[x.Session]; ok && other != h {
				out.Doubtful = append(out.Doubtful, shown[other], name)
			}
			whose[x.Session] = h
		}
		for _, x := range recording.Missing(sessions, have[h]) {
			began := time.Unix(int64(x.Began), 0)
			if now.Sub(began) < onItsWay {
				continue
			}
			state := stateMissing
			if slices.Contains(got.Cleared, x.Session) {
				state = stateCleared
			}
			out.Recordings = append(out.Recordings, Recording{ID: x.Session.String(), OK: true, Name: name, Kind: text.SessionTerminal,
				Began: int64(x.Began), Until: int64(max(x.Ended, x.Began)), State: state})
		}
		at := time.Unix(int64(sessions.Made), 0)
		out.Lists = append(out.Lists, DeviceList{name, int64(sessions.Made), now.Sub(at) > 24*time.Hour})
		// What the server says about the device can only add a warning.
		if connected[h] {
			last[h] = now.Unix()
		}
		if time.Unix(last[h], 0).Sub(at) > oldList || at.Sub(now) > silentAfter { // from the future: nobody sees how old it is
			out.Doubtful = append(out.Doubtful, name)
		}
	}
	signed := map[string]bool{} // which devices there are says the signed list, not the server
	for _, d := range r.list.Devices {
		signed[keysName(d.Keys)] = true
	}
	for h, at := range r.known.Confirmed {
		name, present := names[h]
		switch {
		case shown[h] != "", present && !records[h]: // named above, or another one records it
		case signed[h] && !present, at > 0 && now.Sub(time.Unix(int64(at), 0)) < recording.Keep:
			out.Doubtful = append(out.Doubtful, cmp.Or(name, codeOf(h)))
		case signed[h]:
			out.Lists = append(out.Lists, DeviceList{Name: name})
		}
	}
	for i := range out.Recordings {
		x := &out.Recordings[i]
		_, h, _ := r.known.device(list[x.ID].Keys)
		m, ok := marks[h+x.ID]
		switch {
		case !ok || x.State == stateMissing || x.State == stateCleared:
		case m.At > 0: // its length counts from there
			x.Began = max(x.Began, int64(m.At))
			x.Until = max(x.Until, x.Began)
		case m.Why != nil:
			x.Nothing = *m.Why
		}
	}
	slices.Sort(out.Doubtful)
	out.Doubtful = slices.Compact(out.Doubtful)
	slices.SortFunc(out.Lists, func(a, b DeviceList) int {
		return cmp.Or(cmp.Compare(a.Made, b.Made), strings.Compare(a.Name, b.Name))
	})
	slices.SortStableFunc(out.Recordings, func(a, b Recording) int { return int(b.Began - a.Began) })
	return out, s.memory.sessionsSeen(r.Address, lists)
}

// codeOf is what the device itself shows, for one whose name this app doesn't know any more.
func codeOf(keysName string) string {
	b, err := hex.DecodeString(keysName)
	if err != nil || len(b) != len(text.Hash{}) {
		return keysName
	}
	return text.ShortCode(text.Hash(b))
}

// device reads the keys of a device, and says whether somebody has ever confirmed them.
func (k *knownServer) device(b []byte) (keys text.KeyAgent, name string, ok bool) {
	keys, err := text.Read[text.KeyAgent](b)
	if err != nil {
		return keys, "", false
	}
	h, err := text.Sum(keys)
	if err != nil {
		return keys, "", false
	}
	_, ok = k.Confirmed[keysName(h)]
	return keys, keysName(h), ok
}

// signedSessions opens the list that a device has signed itself. It isn't older than one that was
// seen before.
func signedSessions(keys text.KeyAgent, id text.ID, seen uint64, signed text.Signed) (l text.RecordingSessions, err error) {
	if l, err = sign.Open[text.RecordingSessions](keys.Keys, signed); err != nil {
		return l, err
	}
	if l.MainKey != keys.MainKey || l.Agent != id || l.Number < seen {
		return l, errors.New("the list of sessions is of another device or older than a known one")
	}
	// Then one recording could stand for both.
	for i, x := range l.Sessions {
		if slices.ContainsFunc(l.Sessions[:i], func(o text.RecordedSession) bool { return o.Session == x.Session }) {
			return l, errors.New("the device has had two sessions with the same number")
		}
	}
	return l, nil
}

// Opened is a recording that can be played. Everything but Problem is proven by the device.
type Opened struct {
	ID       string `json:"id"` // for Play, Shown and ClosePlayer
	Kind     string `json:"kind"`
	Device   string `json:"device"`
	Through  string `json:"through"` // as in Recording
	Username string `json:"username"`
	Computer string `json:"computer"`
	Differs  bool   `json:"differs"` // the server's list says something else
	Began    int64  `json:"began"`   // milliseconds
	Until    int64  `json:"until"`   // end of the last proven piece
	Complete bool   `json:"complete"`
	Problem  string `json:"problem"` // why not, in English, for support
	Marks    []Mark `json:"marks"`   // of an incomplete one they come while it plays
	More     uint64 `json:"more"`    // so many lines are missing in Marks: see MoreMarks
	Why      string `json:"why"`     // of a critical device: what the person had said, and the others had agreed to
}

// Further are some of the marks that are missing in Opened.
type Further struct {
	Marks []Mark `json:"marks"` // some of them may stand there, too
	Next  int    `json:"next"`  // for the next call. 0: these were the last ones
}

// Mark is something that happened.
type Mark struct {
	At   int64  `json:"at"`   // milliseconds since the beginning
	Note string `json:"note"` // from the device: "login USER", "watching NAME", "saving", "saved" and "unsaved SIZE FILE", "end WHY" and others
	// With a gap: so many bytes couldn't be recorded, from one time to another.
	Gap  int64 `json:"gap"`
	From int64 `json:"from"`
	To   int64 `json:"to"`
	File *Fact `json:"file,omitempty"`
}

// Fact is a file that was copied, or something that was changed on the device. There are two of each:
// before its first byte, and when it was over.
type Fact struct {
	Do   string `json:"do"` // files.To, files.From, "folder", "rename", "delete", "bin", files.Checking
	Path string `json:"path"`
	Name string `json:"name"` // the new one, with "rename"
	Size uint64 `json:"size"`
	Over bool   `json:"over"`
	Came uint64 `json:"came"` // with Over: so many bytes, also if it was broken off
	Sum  string `json:"sum"`  // SHA-256
	Why  string `json:"why"`  // it has come to nothing: files.Why…
	// With files.Checking what a scanner has said: scan.Verdict.
	Result string `json:"result"`
	Word   string `json:"word"`
}

// Shown is one thing that the screen has shown.
type Shown struct {
	At     int64  `json:"at"` // milliseconds since the beginning
	Output []byte `json:"output,omitempty"`
	Cols   int    `json:"cols,omitempty"` // a new size
	Rows   int    `json:"rows,omitempty"`
	// Only of a screen. After a gap it shows nothing until the next whole picture.
	Picture *Picture `json:"picture,omitempty"`
	Gap     bool     `json:"gap,omitempty"`
	Mark    *Mark    `json:"mark,omitempty"`
}

// player is an open recording. Only the few MB that are shown next lie in the memory, and nothing of
// it goes to the disk.
type player struct {
	signIn *managed.Client
	screen bool // shows pictures, and nothing else
	*recording.Recording
	from time.Duration // when there was something to see. All times on the page count from there

	mu   sync.Mutex
	stop context.CancelFunc
	run  context.Context
	next <-chan part
}

// part is what one call of Shown gives.
type part struct {
	list []Shown
	err  error
}

// onServer is where the pieces of a recording come from.
type onServer struct {
	s      *Service
	signIn *managed.Client
	path   string
}

func (o onServer) Index(context.Context) ([]byte, error) { return o.get(o.path + "/index") }

// Load isn't given up when the person jumps elsewhere meanwhile: that would break the link.
func (o onServer) Load(ctx context.Context, at, size uint64) ([]byte, error) {
	if waits, ok := ctx.Value(beforeLoad{}).(func()); ok {
		waits()
	}
	return o.get(fmt.Sprintf("%s?at=%d&size=%d", o.path, at, size))
}

// once loads the index of a recording only the first time.
type once struct {
	onServer
	index []byte
}

func (o *once) Index(ctx context.Context) (_ []byte, err error) {
	if o.index == nil {
		o.index, err = o.onServer.Index(ctx)
	}
	return o.index, err
}

// beforeLoad is called while playing before more is loaded, which may take a while.
type beforeLoad struct{}

func (o onServer) get(path string) (b []byte, err error) {
	if in, ok := o.s.host.SignIn(); !ok || in.Client != o.signIn {
		return nil, problem(codeSignedOut, nil)
	}
	_, err = o.s.ask(context.Background(), "GET", path, nil, &b)
	return b, gone(err)
}

// ofCritical says whether a recording shows a device that is critical now, by the signed list, or was at any time since then, by the server's word.
// There a code from the phone isn't enough. Names say nothing, because they change. If the server doesn't know any more what it shows, every
// critical device could be it.
func (r *rights) ofCritical(x papers.Recording, recorder text.KeyAgent) bool {
	h, err := text.Sum(recorder)
	return x.Critical || slices.ContainsFunc(r.list.Critical, func(d text.AccessCritical) bool {
		return err != nil || d.Device == h || x.Through != "" && (x.Shows == nil || *x.Shows == d.Device)
	})
}

// Open checks a recording that Recordings has listed, by its index. One touch approves the reason, for which the server gives its half of the key, and opens the person's own key for the
// other half.
func (s *Service) Open(id, reason string) (Opened, error) {
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n < 3 || n > 200 {
		return Opened{}, problem(codeReason, nil)
	}
	s.mu.Lock()
	r, listed := s.recordings[id]
	s.mu.Unlock()
	if !listed {
		return Opened{}, problem(codeGone, nil)
	}
	ctx := context.Background()
	rights, err := s.rights(ctx)
	if err != nil {
		return Opened{}, err
	}
	if !rights.me.Recordings {
		return Opened{}, problem(papers.CodeNotAllowed, nil)
	}
	device, _, ok := rights.known.device(r.Keys)
	if !ok {
		return Opened{}, problem(codeDevice, nil)
	}
	var asked papers.Asked
	l, err := s.ask(ctx, "POST", "/v1/app/recordings/ask", papers.AskRecording{Session: r.Session, Reason: reason}, &asked)
	if err != nil {
		return Opened{}, gone(err)
	}
	v, err := read[text.ApprovalOpenRecording](asked)
	if err != nil {
		return Opened{}, err
	}
	if v != (text.ApprovalOpenRecording{MainKey: rights.list.MainKey, Session: r.Session, Person: rights.me.ID, Username: rights.me.Username, App: l.keys, Reason: reason, OneTimeValue: v.OneTimeValue}) {
		return Opened{}, problem(codeAsks, errors.New("the server asks for something else than this recording and reason"))
	}
	rights.onlyKey = rights.ofCritical(r, device)
	if rights.onlyKey && len(rights.me.Keys) == 0 {
		return Opened{}, problem(papers.CodeOnlyKey, nil)
	}
	yes, own, err := s.approve(ctx, rights, v, true)
	if err != nil {
		return Opened{}, err
	}
	all := appside.AllRecordings(rights.list, rights.me, own, rights.got)
	if len(all) == 0 {
		return Opened{}, problem(codeOwnKey, errors.New("no recordings key opens"))
	}
	var half papers.Opened
	if err := s.withCode(ctx, yes, func(ctx context.Context) error {
		_, err := s.askOnce(ctx, "POST", "/v1/app/recordings/open", papers.ApprovedRecording{Text: asked.Text, Approval: yes}, &half)
		return err
	}); err != nil {
		return Opened{}, gone(err)
	}
	if len(half.Half) != len(text.Random{}) {
		return Opened{}, problem(codeServer, errors.New("this isn't half a key"))
	}
	from := &once{onServer: onServer{s, rights.Client, "/v1/app/recordings/" + id}}
	var got *recording.Recording
	for _, k := range all { // it is locked for one of them: the present one, or one from before
		if got, err = recording.Open(ctx, from, device, r.Session, &recording.Keys{List: k.Viewers, Private: k.Private, Half: text.Random(half.Half), Server: rights.papers}); err != nil || !got.Locked {
			break
		}
	}
	switch {
	case err != nil:
		return Opened{}, problem(codeServer, err)
	case got.Locked:
		return Opened{}, problem(codeLocked, nil)
	case got.Pieces == 0:
		return Opened{}, problem(codeUnproven, errors.New(got.Problem))
	}
	t := got.Ticket
	p := &player{signIn: rights.Client, screen: ofScreen(t.Kind), Recording: got}
	if i := slices.IndexFunc(got.Marks, func(e recording.Event) bool { return e.Kind == recording.Seen }); i >= 0 {
		p.from = got.Marks[i].At
	}
	name, through := t.Device, ""
	if t.Target != nil {
		name, through = t.Target.Name, t.Device
	}
	out := Opened{ID: papers.NewID().String(), Kind: t.Kind, Device: name, Through: through, Username: t.Username, Computer: t.Computer,
		Differs: name != r.Device || through != r.Through || t.Username != r.Username || t.Computer != r.Computer,
		Began:   got.Began.Add(p.from).UnixMilli(), Until: got.Until.UnixMilli(), Complete: got.Complete, Problem: got.Problem, Marks: p.marks(got.Marks), More: got.More}
	if t.Why != nil {
		out.Why = *t.Why
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	// Whoever has signed out meanwhile has nothing open any more, see SignedOut.
	if in, ok := s.host.SignIn(); !ok || in.Client != rights.Client {
		return Opened{}, problem(codeSignedOut, nil)
	}
	s.players[out.ID] = p
	return out, nil
}

// MoreMarks loads what had no place at the end of a recording with very many files, first with 0. So
// somebody who copies many small files doesn't hide the one after them.
func (s *Service) MoreMarks(id string, from int) (Further, error) {
	p := s.player(id)
	if p == nil {
		return Further{}, problem(codeGone, nil)
	}
	list, next, err := p.Recording.MoreMarks(context.Background(), from)
	if errors.Is(err, recording.ErrChanged) {
		return Further{}, problem(codeChanged, nil)
	}
	if err != nil {
		return Further{}, problem(codeServer, err)
	}
	return Further{p.marks(list), next}, nil
}

func (p *player) marks(list []recording.Event) []Mark {
	out := []Mark{}
	for _, e := range list {
		if m := p.mark(e); m != nil {
			out = append(out, *m)
		}
	}
	return out
}

func (p *player) mark(e recording.Event) *Mark {
	m := &Mark{At: max(e.At-p.from, 0).Milliseconds()}
	switch e.Kind {
	case recording.Note:
		m.Note = escaped(string(e.Data))
	case recording.Gap:
		if len(e.Data) != 24 {
			return nil
		}
		n := func(i int) int64 { return int64(binary.BigEndian.Uint64(e.Data[i:])) }
		began := p.Began.UnixMilli()
		m.Gap, m.From, m.To = n(0), began+n(8), began+n(16)
	case recording.File:
		f, err := files.ReadFact(e.Data)
		if err != nil {
			return nil
		}
		m.File = &Fact{f.Do, escaped(f.Path), escaped(f.Name), f.Size, f.Over, f.Came, "", f.Why, f.Result, escaped(f.Word)}
		if f.Over && f.Why == "" && f.Sum != [32]byte{} {
			m.File.Sum = hex.EncodeToString(f.Sum[:])
		}
	default:
		return nil
	}
	return m
}

func (p *player) shown(e recording.Event) (x Shown, ok bool) {
	x.At, x.Mark = max(e.At-p.from, 0).Milliseconds(), p.mark(e)
	switch {
	case p.screen && e.Kind == recording.Picture:
		if v, err := screen.ReadPicture(e.Data); err == nil {
			v.Data = slices.Clone(v.Data)
			x.Picture = (*Picture)(&v)
		} else {
			x.Gap = true
		}
	case p.screen && e.Kind == recording.Gap:
		x.Gap = true
	case !p.screen && e.Kind == recording.Output:
		x.Output = slices.Clone(e.Data)
	case !p.screen && e.Kind == recording.Resize:
		x.Cols, x.Rows = sizeOf(e.Data)
	default:
		return x, x.Mark != nil
	}
	return x, true
}

// play puts what comes from this time on into out, until ctx ends.
func (p *player) play(ctx context.Context, at time.Duration, out chan<- part) {
	defer close(out)
	var list []Shown
	size := 0
	send := func(x part) bool {
		select {
		case out <- x:
			return true
		case <-ctx.Done():
			return false
		}
	}
	flush := func() bool {
		x := part{list: list}
		list, size = nil, 0
		return x.list == nil || send(x)
	}
	err := p.From(context.WithValue(ctx, beforeLoad{}, func() { flush() }), at, func(e recording.Event) error {
		x, ok := p.shown(e)
		if !ok {
			return nil
		}
		list = append(list, x)
		if size += len(x.Output); x.Picture != nil {
			size += len(x.Picture.Data)
		}
		if (len(list) >= mostShown || size >= mostShownSize) && !flush() {
			return ctx.Err()
		}
		return ctx.Err()
	})
	if flush() && err != nil {
		if errors.Is(err, recording.ErrChanged) {
			err = problem(codeChanged, nil)
		}
		send(part{err: problem(codeServer, err)})
	}
}

func (p *player) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop != nil {
		p.stop()
	}
	p.next, p.stop, p.run = nil, nil, nil
}

func (s *Service) player(id string) *player {
	in, ok := s.host.SignIn()
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if p := s.players[id]; p != nil && ok && in.Client == p.signIn {
		return p
	}
	return nil
}

// Play begins at this time, in milliseconds since the beginning, also if it is playing already. First
// comes what was shown before it: without that the picture wouldn't be right.
func (s *Service) Play(id string, at int64) error {
	p := s.player(id)
	if p == nil {
		return problem(codeGone, nil)
	}
	p.close()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(chan part, partsAhead)
	p.run, p.stop = context.WithCancel(context.Background())
	p.next = out
	go p.play(p.run, p.from+time.Duration(at)*time.Millisecond, out)
	return nil
}

// Shown gives what comes next, as much as fits into one answer. Nothing: that was all, or somebody has
// called Play meanwhile.
func (s *Service) Shown(id string) ([]Shown, error) {
	p := s.player(id)
	if p == nil {
		return nil, problem(codeGone, nil)
	}
	p.mu.Lock()
	next, run := p.next, p.run
	p.mu.Unlock()
	if next == nil {
		return []Shown{}, nil
	}
	select {
	case x := <-next:
		return append([]Shown{}, x.list...), x.err
	case <-run.Done():
		return []Shown{}, nil
	}
}

// ClosePlayer forgets an open recording.
func (s *Service) ClosePlayer(id string) {
	s.sessionsMu.Lock()
	p := s.players[id]
	delete(s.players, id)
	s.sessionsMu.Unlock()
	if p != nil {
		p.close()
	}
}
