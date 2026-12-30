package recording

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// memory is a store that can be full.
type memory struct {
	pieces [][]byte
	half   text.Random
	full   bool
}

func (m *memory) Begin(b []byte, half text.Random) error { m.half = half; return m.Piece(0, b) }

func (m *memory) Piece(n uint64, b []byte) error {
	if m.full {
		return errors.New("disk full")
	}
	if n != uint64(len(m.pieces)) {
		return fmt.Errorf("piece %d instead of %d", n, len(m.pieces))
	}
	m.pieces = append(m.pieces, b)
	return nil
}

var (
	// Its working keys were renewed after these recordings.
	ours   = papers.Server{MainKey: vectors.Pair("main key"), Papers: []text.Signed{workingKeys(1, "ticket key"), workingKeys(2, "newer ticket key")}}
	device = text.KeyAgent{MainKey: vectors.Fingerprint("main key"), Keys: vectors.Pair("agent"), HPKE: lock.Public(hpkeKey("agent")), WireGuard: vectors.Seed("tunnel")}
)

func workingKeys(number uint64, tickets string) text.Signed {
	_, p, err := papers.NewPrivate(vectors.Fingerprint("main key"), vectors.ID("server"), number, vectors.Seed("tunnel"), time.Now())
	if err != nil {
		panic(err)
	}
	p.Tickets = vectors.Pair(tickets)
	return vectors.Must(vectors.Key("main key").Sign(p))
}

func hpkeKey(name string) hpke.PrivateKey {
	s := vectors.Seed(name)
	return vectors.Must(lock.ParseKey(s[:]))
}

func viewersOf(key string) text.RecordingViewers {
	return text.RecordingViewers{MainKey: device.MainKey, Server: vectors.ID("server"), Key: lock.Public(hpkeKey(key))}
}

func ticket(session string) text.Signed {
	return vectors.Must(vectors.Key("ticket key").Sign(text.TicketSession{MainKey: device.MainKey, List: 1, Session: vectors.ID(session), AgentValue: vectors.Seed("value"), Agent: vectors.ID("agent"),
		AgentKeys: vectors.Must(text.Sum(device)), Device: "SRV-DB01", App: vectors.ID("app"), AppKeys: vectors.Seed("app"), Computer: "PC-1", Person: "1", Username: "admin",
		Kind: text.SessionTerminal, Made: 1, Until: 2}))
}

type lab struct {
	*Writer
	memory
	keys *Keys
	time time.Duration
}

func record(t *testing.T, session string, list text.RecordingViewers) *lab {
	t.Helper()
	l := &lab{}
	var err error
	if l.Writer, err = newWriter(&l.memory, vectors.Key("agent"), list, ticket(session), func() time.Duration { return l.time }); err != nil {
		t.Fatal(err)
	}
	l.keys = &Keys{list, hpkeKey("recordings"), l.memory.half, ours}
	return l
}

func (l *lab) say(words ...string) *lab {
	for _, w := range words {
		l.Output([]byte(w))
		l.time += PieceAge
		l.Tick()
	}
	return l
}

func (l *lab) play(pieces [][]byte, keys *Keys) (shown string, r *Report) {
	r = Play(bytes.NewReader(slices.Concat(pieces...)), device, vectors.ID("session"), keys, func(e Event) error {
		if e.Kind == Output {
			shown += string(e.Data)
		}
		return nil
	})
	return shown, r
}

func TestRecording(t *testing.T) {
	l := record(t, "session", viewersOf("recordings"))
	l.Resize(80, 24)
	l.say("\x1b[31mred \xe4", "\xb8\xad", "green") // a character cut apart
	if err := l.End("closed"); err != nil {
		t.Fatal(err)
	}
	l.say("after the end")
	shown, r := l.play(l.pieces, l.keys)
	if !r.Complete || shown != "\x1b[31mred 中green" || r.Ticket.Username != "admin" || r.Pieces != 6 {
		t.Errorf("%v %q", r, shown)
	}
	// Without keys the signatures can still be checked, but nothing is seen.
	if shown, r := l.play(l.pieces, nil); !r.Complete || shown != "" {
		t.Errorf("%v %q", r, shown)
	}
}

// marked is a memory that notes whether there was something to see.
type marked struct {
	memory
	seen    int
	nothing string
}

func (m *marked) Seen()              { m.seen++ }
func (m *marked) Nothing(why string) { m.nothing = why }

// Whether anybody could see something stands in the recording, once, and the device hears of it. In doubt it was seen.
func TestSeen(t *testing.T) {
	x := []byte("x")
	for what, c := range map[string]struct {
		does func(*Writer)
		seen int
	}{
		"nothing": {func(*Writer) {}, 0}, "notes and a size": {func(w *Writer) { w.Note("login anna"); w.Resize(80, 24); w.NoteNow("watching petra") }, 0},
		"an empty window": {func(w *Writer) { w.Blank(); w.Whole(x); w.Picture(x) }, 0}, "the same, and then something": {func(w *Writer) { w.Blank(); w.Whole(x); w.Seen(); w.Picture(x); w.Seen() }, 1},
		"a picture": {func(w *Writer) { w.Picture(x) }, 1}, "a whole one": {func(w *Writer) { w.Whole(x) }, 1}, "two lines": {func(w *Writer) { w.Output(x); w.Output(x) }, 1},
		"a file": {func(w *Writer) { w.File(x, false) }, 1}, "a cut": {(*Writer).Cut, 1},
	} {
		m := &marked{}
		w, err := newWriter(m, vectors.Key("agent"), viewersOf("recordings"), ticket("session"), func() time.Duration { return 0 })
		if err != nil {
			t.Fatal(err)
		}
		c.does(w)
		if w.WasSeen() != (c.seen > 0) || m.nothing != "" {
			t.Errorf("%s: seen: %v, %q", what, w.WasSeen(), m.nothing)
		}
		_ = w.End("login")
		w.Seen()
		if m.seen != c.seen || (m.nothing == "login") != (c.seen == 0) {
			t.Errorf("%s: seen %d times, %q", what, m.seen, m.nothing)
		}
		marks := 0
		Play(bytes.NewReader(slices.Concat(m.pieces...)), device, vectors.ID("session"), &Keys{viewersOf("recordings"), hpkeKey("recordings"), m.half, ours}, func(e Event) error {
			if e.Kind == Seen {
				marks++
			}
			return nil
		})
		if marks != c.seen {
			t.Errorf("%s: %d times in the recording", what, marks)
		}
	}
}

// Each protection by itself, with and without the keys: what is behind the damage is never
// shown, and it never counts as complete.
func TestDamage(t *testing.T) {
	list := viewersOf("recordings")
	l, other := record(t, "session", list), record(t, "other session", list)
	for _, x := range []*lab{l, other} {
		if err := x.say("one ", "two ", "three ").End("closed"); err != nil {
			t.Fatal(err)
		}
	}
	p := l.pieces // start, one, two, three, note, end
	last := len(p) - 1
	with := func(i int, b ...[]byte) [][]byte { return slices.Replace(slices.Clone(p), i, i+1, b...) }
	// forged is a piece of a device that lies in exactly one place and signs it correctly.
	forged := func(i int, key sign.Key, change func(*text.RecordingPiece)) []byte {
		s, contents, err := split(p[i])
		if err != nil {
			t.Fatal(err)
		}
		h := vectors.Must(text.Read[text.RecordingPiece](s.Text))
		change(&h)
		return join(vectors.Must(key.Sign(h)), contents)
	}
	agent := vectors.Key("agent")
	changed := bytes.Clone(p[2])
	changed[len(changed)-1] ^= 1
	for name, c := range map[string]struct {
		pieces [][]byte
		shown  string
	}{
		"nothing":                     {nil, ""},
		"without the end":             {p[:last], "one two three "},
		"cut within a piece":          {append(slices.Clone(p[:2]), p[2][:100]), "one "},
		"start missing":               {p[1:], ""},
		"one missing":                 {with(2), "one "},
		"one twice":                   {with(2, p[2], p[2]), "one two "},
		"changed places":              {with(1, p[2], p[1]), ""},
		"contents changed":            {with(2, changed), "one "},
		"something behind the end":    {append(slices.Clone(p), p[1]), "one two three "},
		"a piece of another session":  {with(2, other.pieces[2]), "one "},
		"all of another session":      {other.pieces, ""},
		"signed by somebody else":     {with(2, forged(2, vectors.Key("jana"), func(*text.RecordingPiece) {})), "one "},
		"only the number is wrong":    {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.Number = 3 })), "one "},
		"only the session is wrong":   {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.Session = vectors.ID("other session") })), "one "},
		"only the server is wrong":    {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.MainKey = vectors.Fingerprint("other") })), "one "},
		"only the chain is wrong":     {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.Previous = (*text.Hash)(new(vectors.Seed("x"))) })), "one "},
		"only the contents are wrong": {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.Contents = vectors.Seed("x") })), "one "},
		"a second start":              {with(2, forged(2, agent, func(h *text.RecordingPiece) { h.Start = start(t, p[0]) })), "one "},
	} {
		t.Run(name, func(t *testing.T) {
			if shown, r := l.play(c.pieces, l.keys); r.Complete || r.Problem == "" || shown != c.shown {
				t.Errorf("%v %q", r, shown)
			}
			if shown, r := l.play(c.pieces, nil); r.Complete || shown != "" {
				t.Errorf("without keys: %v %q", r, shown)
			}
		})
	}
}

// The ticket says who has worked. A device or a server that was hacked can't put another name there: the working keys
// of that time have signed it.
func TestFalseName(t *testing.T) {
	for name, c := range map[string]struct {
		key  string
		list uint64
	}{"signed by the device": {"agent", 1}, "with the newer keys, but of the older list": {"newer ticket key", 1}, "with the older keys, but of the newer list": {"ticket key", 2}} {
		l := &lab{}
		untrue := vectors.Must(text.Read[text.TicketSession](ticket("session").Text))
		untrue.Username, untrue.List = "jana", c.list
		w, err := NewWriter(&l.memory, vectors.Key("agent"), viewersOf("recordings"), vectors.Must(vectors.Key(c.key).Sign(untrue)))
		if err != nil {
			t.Fatal(err)
		}
		w.Output([]byte("x"))
		if err := w.End("closed"); err != nil {
			t.Fatal(err)
		}
		keys := &Keys{viewersOf("recordings"), hpkeKey("recordings"), l.memory.half, ours}
		if shown, r := l.play(l.pieces, keys); shown != "" || r.Pieces != 0 || r.Ticket.Username != "" {
			t.Errorf("%s: %q %v %q", name, shown, r, r.Ticket.Username)
		}
		if r, err := Open(t.Context(), l.server(t), device, vectors.ID("session"), keys); err != nil || r.Report.Pieces != 0 || r.Ticket.Username != "" {
			t.Errorf("%s, by its index: %v %q", name, err, r.Ticket.Username)
		}
	}
}

func start(t *testing.T, b []byte) *text.RecordingStart {
	s, _, err := split(b)
	if err != nil {
		t.Fatal(err)
	}
	return vectors.Must(text.Read[text.RecordingPiece](s.Text)).Start
}

// Neither half of the key opens anything alone.
func TestHalves(t *testing.T) {
	list := viewersOf("recordings")
	l := record(t, "session", list).say("secret")
	for name, k := range map[string]*Keys{
		"another half of the server": {list, l.keys.Private, vectors.Seed("x"), ours},
		"another recordings key":     {list, vectors.Must(lock.NewKey()), l.memory.half, ours},
		"another list":               {viewersOf("others"), l.keys.Private, l.memory.half, ours},
	} {
		if shown, r := l.play(l.pieces, k); shown != "" || r.Pieces != 0 || r.Locked != (name == "another list") {
			t.Errorf("%s: %q %v", name, shown, r)
		}
	}
}

// Nothing can be stored for a while. The session goes on, the gap is marked with its size,
// and what is stored later is proven like the rest.
func TestFull(t *testing.T) {
	l := record(t, "session", viewersOf("recordings")).say("before ")
	l.full = true
	flood := strings.Repeat("x", PieceSize/2)
	l.say("kept ", flood, flood, flood, flood)
	if l.Trouble() == nil {
		t.Error("nobody notices")
	}
	l.full = false
	l.Tick() // the agent does it every second
	if l.say("after").Trouble() != nil {
		t.Error(l.Trouble())
	}
	if err := l.End("closed"); err != nil {
		t.Fatal(err)
	}
	var gap []byte
	r := Play(bytes.NewReader(slices.Concat(l.pieces...)), device, vectors.ID("session"), l.keys, func(e Event) error {
		if e.Kind == Gap {
			gap = e.Data
		}
		return nil
	})
	shown, _ := l.play(l.pieces, l.keys)
	if !r.Complete || len(gap) != 24 || !strings.HasPrefix(shown, "before kept ") || !strings.HasSuffix(shown, "after") {
		t.Errorf("%v %x %d", r, gap, len(shown))
	}
}

func TestMissing(t *testing.T) {
	now := uint64(time.Now().Unix())
	s := text.RecordingSessions{Sessions: []text.RecordedSession{{Session: vectors.ID("a"), Began: now}, {Session: vectors.ID("b"), Began: now},
		{Session: vectors.ID("c"), Began: now - uint64(Keep/time.Second)}}}
	if m := Missing(s, []text.ID{vectors.ID("a")}); len(m) != 1 || m[0].Session != vectors.ID("b") {
		t.Error(m)
	}
}
