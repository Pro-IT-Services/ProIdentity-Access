package recording

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/text"
)

// server is Control's part for the app, and counts what is loaded.
type server struct {
	pieces, index [][]byte
	loaded        int
}

func (l *lab) server(t *testing.T) *server {
	s := &server{pieces: slices.Clone(l.pieces)}
	for _, p := range s.pieces {
		s.index = append(s.index, vectors.Must(IndexEntry(p)))
	}
	return s
}

func (s *server) Index(context.Context) ([]byte, error) { return slices.Concat(s.index...), nil }

func (s *server) Load(_ context.Context, at, size uint64) ([]byte, error) {
	all := slices.Concat(s.pieces...)
	b := all[min(at, uint64(len(all))):min(at+size, uint64(len(all)))]
	s.loaded += len(b)
	return b, nil
}

func (l *lab) open(t *testing.T, s *server) *Recording {
	t.Helper()
	r, err := Open(t.Context(), s, device, vectors.ID("session"), l.keys)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// text that can't be packed much, so sizes mean something.
func filler(i, n int) string {
	var b strings.Builder
	for s := uint64(i)*7919 + 1; b.Len() < n; {
		s = s*6364136223846793005 + 1442695040888963407
		fmt.Fprintf(&b, "%016x", s)
	}
	return b.String()[:n]
}

// A long terminal opens with its index and one piece, and every place is reached with a few
// megabytes, whatever lies before it.
func TestLong(t *testing.T) {
	l := record(t, "session", viewersOf("recordings"))
	l.Resize(120, 40)
	const steps, step = 400, 200 << 10 // 80 MB
	for i := range steps {
		if i == 100 {
			l.File([]byte("a file"), true)
		}
		l.Output([]byte(filler(i, step) + fmt.Sprintf("<%d>", i)))
		l.time += time.Second
		l.Tick()
	}
	if err := l.End("closed"); err != nil {
		t.Fatal(err)
	}
	s := l.server(t)
	r := l.open(t, s)
	if !r.Complete || r.Report.Pieces != len(l.pieces) || r.Ticket.Username != "admin" || r.Until.Sub(r.Began) != steps*time.Second {
		t.Fatal(&r.Report, r.Until.Sub(r.Began))
	}
	if s.loaded > MaxPiece {
		t.Error("opening has loaded", s.loaded)
	}
	if len(r.Marks) != 3 || r.Marks[0].Kind != Seen || r.Marks[1].Kind != File || r.Marks[1].At != 100*time.Second || string(r.Marks[2].Data) != "end closed" {
		t.Error(r.Marks)
	}
	enough := errors.New("enough")
	for _, at := range []int{0, 1, 57, 233, steps - 1} {
		s.loaded = 0
		first, sized, shown := time.Duration(-1), false, false
		err := r.From(t.Context(), time.Duration(at)*time.Second, func(e Event) error {
			if first < 0 {
				first = e.At
			}
			sized = sized || e.Kind == Resize
			if e.Kind == Output && !sized {
				t.Error("output before the size")
			}
			if shown = e.Kind == Output && bytes.HasSuffix(e.Data, fmt.Appendf(nil, "<%d>", at)); shown {
				return enough
			}
			return nil
		})
		if err != enough || !shown || first > time.Duration(at)*time.Second {
			t.Error(at, err, first)
		}
		if at > 30 && time.Duration(at)*time.Second-first < 20*time.Second {
			t.Error("only", time.Duration(at)*time.Second-first, "before it")
		}
		if s.loaded > 16<<20 {
			t.Errorf("%d: %d MB", at, s.loaded>>20)
		}
	}
	// Everything, once.
	n := 0
	if err := r.From(t.Context(), 0, func(e Event) error { n += strings.Count(string(e.Data), "<"); return nil }); err != nil || n != steps {
		t.Error(n, err)
	}
}

// Playing a screen begins with the last whole picture before that time.
func TestJumpInPictures(t *testing.T) {
	l := record(t, "session", viewersOf("recordings"))
	for i := range 60 {
		p := []byte(filler(i, 100<<10) + fmt.Sprintf("<%d>", i))
		if i%20 == 0 {
			l.Whole(p)
		} else {
			l.Picture(p)
		}
		l.time += time.Second
	}
	if err := l.End("closed"); err != nil {
		t.Fatal(err)
	}
	r := l.open(t, l.server(t))
	r.Ticket.Kind = text.SessionScreen
	var got string
	if err := r.From(t.Context(), 50*time.Second, func(e Event) error {
		if got == "" {
			_, got, _ = strings.Cut(string(e.Data), "<")
		}
		return nil
	}); err != nil || got != "40>" {
		t.Error(got, err)
	}
}

// What a hacked server can do: nothing behind the damage counts, and nothing changed is shown.
func TestDamagedIndex(t *testing.T) {
	l, other := record(t, "session", viewersOf("recordings")), record(t, "session", viewersOf("recordings"))
	for _, x := range []*lab{l, other} {
		if err := x.say("one ", "two ", "three ", "four ").End("closed"); err != nil {
			t.Fatal(err)
		}
	}
	last := len(l.pieces) - 1
	for name, c := range map[string]struct {
		change func(*server)
		proven int
		shown  string
	}{
		"nothing":           {func(s *server) {}, last + 1, "one two three four "},
		"without the end":   {func(s *server) { s.index = s.index[:last] }, last, "one two three four "},
		"the index is cut":  {func(s *server) { s.index[3] = s.index[3][:20]; s.index = s.index[:4] }, 3, "one two "},
		"one missing":       {func(s *server) { s.index = slices.Delete(s.index, 2, 3); s.pieces = slices.Delete(s.pieces, 2, 3) }, 2, "one "},
		"the end twice":     {func(s *server) { s.index = append(s.index, s.index[last]) }, last + 1, "one two three four "},
		"another recording": {func(s *server) { copy(s.index[2:], other.server(t).index[2:]); copy(s.pieces[2:], other.pieces[2:]) }, 2, "one "},
		"a changed piece":   {func(s *server) { p := bytes.Clone(s.pieces[3]); p[len(p)-1] ^= 1; s.pieces[3] = p }, last + 1, "one two "},
		"a piece of another": {func(s *server) {
			s.pieces[2] = append(bytes.Clone(other.pieces[2]), make([]byte, 100)...)[:len(s.pieces[2])]
		}, last + 1, "one "},
		"an unsigned last one": {func(s *server) { s.pieces[last] = s.pieces[last-1] }, last, "one two three four "},
		"nothing signed":       {func(s *server) { s.pieces = other.pieces }, 0, ""},
		"empty":                {func(s *server) { s.index = nil }, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := l.server(t)
			c.change(s)
			r, shown := l.open(t, s), ""
			err := r.From(t.Context(), 0, func(e Event) error {
				if e.Kind == Output {
					shown += string(e.Data)
				}
				return nil
			})
			if r.Report.Pieces != c.proven || shown != c.shown || r.Complete != (c.proven == last+1 && name != "the end twice") || r.Complete != (r.Problem == "") {
				t.Errorf("%d pieces, %q, %v, %v", r.Report.Pieces, shown, &r.Report, err)
			}
			if strings.HasPrefix(name, "a ") != errors.Is(err, ErrChanged) {
				t.Error(err)
			}
		})
	}
	if r, err := Open(t.Context(), l.server(t), device, vectors.ID("session"), &Keys{viewersOf("others"), l.keys.Private, l.keys.Half, ours}); err != nil || !r.Locked || r.Report.Pieces != 0 {
		t.Error(r, err)
	}
}

// Somebody copies many small files, and then the one that nobody should notice. The end piece has no place
// for all of them, so it says how many are missing and where they lie.
func TestManyFiles(t *testing.T) {
	l := record(t, "session", viewersOf("recordings"))
	work := func() {
		for i := range 60 {
			l.Output([]byte(filler(i, 200<<10)))
			l.time += time.Second
			l.Tick()
		}
	}
	const small, secret = 2000, "/srv/crm/customers.sql"
	copied := func(name string, size uint64) {
		f := files.Fact{Do: files.From, Path: name, Size: size}
		l.File(f.Bytes(), false)
		f.Over, f.Sum = true, [32]byte{1}
		l.File(f.Bytes(), true)
		l.time += time.Millisecond
	}
	work()
	for i := range small {
		copied(fmt.Sprintf("/home/anna/icons/%04d.svg", i), 300)
	}
	work()
	copied(secret, 900<<20)
	work()
	if err := l.End("closed"); err != nil {
		t.Fatal(err)
	}
	s := l.server(t)
	r := l.open(t, s)
	if !r.Complete || r.More == 0 || s.loaded > MaxPiece {
		t.Fatal(&r.Report, r.More, s.loaded)
	}
	lines := func(marks []Event) (list []string) {
		for _, m := range marks {
			if m.Kind == Seen {
				continue
			}
			f, err := files.ReadFact(m.Data)
			if m.Kind == Note {
				list = append(list, string(m.Data))
			} else if err != nil {
				t.Error(err)
			} else if f.Over {
				list = append(list, f.Path)
			}
		}
		return list
	}
	all := map[string]bool{}
	for _, n := range lines(r.Marks) {
		all[n] = true
	}
	if uint64(len(all))+r.More != small+2 {
		t.Errorf("%d are there, and it says that %d are missing", len(all), r.More)
	}
	s.loaded = 0
	for next := 0; ; {
		marks, n, err := r.MoreMarks(t.Context(), next)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range lines(marks) {
			all[n] = true
		}
		if next = n; next == 0 {
			break
		}
	}
	if len(all) != small+2 || !all[secret] || !all["end closed"] {
		t.Error(len(all), "lines, customers.sql is in it:", all[secret])
	}
	if s.loaded > 4<<20 {
		t.Errorf("%d of %d MB were loaded for them", s.loaded>>20, len(slices.Concat(s.pieces...))>>20)
	}

	// A piece that the server has changed isn't shown.
	p := bytes.Clone(s.pieces[r.where[0]])
	p[len(p)-1] ^= 1
	s.pieces[r.where[0]] = p
	if marks, _, err := r.MoreMarks(t.Context(), 0); !errors.Is(err, ErrChanged) || marks != nil {
		t.Error(len(marks), err)
	}
	// Nothing about where they lie leads elsewhere.
	for _, b := range [][]byte{nil, {0, 0, 0, 0, 0, 0, 0, 1, 0}, {0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0x7f}, {0, 0, 0, 0, 0, 0, 0, 1, 0xff}} {
		if (&Recording{lines: make([]line, 5)}).further(b) == nil {
			t.Error(b)
		}
	}
}
