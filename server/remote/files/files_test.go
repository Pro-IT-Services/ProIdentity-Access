package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// device is a folder that plays a server: its paths begin with /.
type device struct {
	folder string
	mu     sync.Mutex
	facts  []Fact
	begun  []papers.Copying
	check  *Check
}

func (d *device) real(p string) string { return filepath.Join(d.folder, filepath.FromSlash(p)) }

func (d *device) Look(_ context.Context, p string) (string, []Entry, error) {
	list, err := os.ReadDir(d.real(p))
	var all []Entry
	for _, e := range list {
		all = append(all, Entry{Name: e.Name(), Kind: AFile})
	}
	return "/" + strings.Trim(p, "/"), all, plain(err)
}

func (d *device) Change(_ context.Context, c Change) error {
	switch c.Do {
	case NewFolder:
		return plain(os.Mkdir(filepath.Join(d.real(c.Path), c.Name), 0o755))
	case Rename:
		return plain(os.Rename(d.real(c.Path), filepath.Join(filepath.Dir(d.real(c.Path)), c.Name)))
	}
	return plain(os.RemoveAll(d.real(c.Path)))
}

func (d *device) Source(_ context.Context, paths []string) (Source, error) {
	var list []string
	for _, p := range paths {
		list = append(list, d.real(p))
	}
	return Choose(list)
}

func (d *device) Place(_ context.Context, p Put, names []string, shut bool) (Place, error) {
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(d.real(p.Where), n)); err == nil && !slices.Contains(vectors.Must(Unpack(p.Replace)), n) {
			return nil, &Stop{WhyExists, n}
		}
	}
	a, err := Arrive(d.real(p.Where), p.Key)
	if err == nil {
		a.Shut = shut
	}
	return pasting{a}, err
}

// pasting says what a PC does with the files.
type pasting struct{ *Arriving }

func (p pasting) Release(names []string) (string, error) {
	_, err := p.Arriving.Release(names)
	return Pasted, err
}

func (d *device) note(f Fact) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.facts = append(d.facts, vectors.Must(ReadFact(f.Bytes())))
	return nil
}

func (d *device) begin(_ context.Context, to bool, files uint32, bytes uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.begun = append(d.begun, papers.Copying{To: to, Files: files, Bytes: bytes})
	return nil
}

// session is a link between both, over a relay on this computer.
type session struct {
	s      *waytest.Server
	app    *App
	raw    *link.Messages // the device's end
	c      *link.Conn     // the app's end
	refuse chan error     // with which the device has ended it
	went   atomic.Int64   // bytes of Data that have come to the device or have left it
	after  int64          // cut the line after so many. 0: never
}

// connect plays the device, or leaves its end to the test if d is nil.
func connect(t *testing.T, d *device, after int64, abilities ...string) *session {
	t.Helper()
	s := waytest.New(t)
	app, sum := s.App("PC-1")
	agent, keys := s.Agent()
	ticket := s.Ticket(app, sum, agent, keys, text.Random{1})
	got := make(chan *link.Conn, 1)
	go func() { c, _ := agent.ToApp(context.Background(), ticket); got <- c }()
	a, err := app.ToAgent(t.Context(), ticket, keys)
	b := <-got
	if err != nil || b == nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	ma, _, e1 := a.Channel()
	mb, _, e2 := b.Channel()
	if err := errors.Join(e1, e2); err != nil {
		t.Fatal(err)
	}
	x := &session{s: s, raw: mb, c: a, refuse: make(chan error, 1), after: after}
	x.app = NewApp(ma.Send)
	go func() {
		defer x.app.Close()
		for {
			k, body, err := ma.Receive()
			if err != nil || x.app.Handle(k, body) != nil {
				a.Close()
				return
			}
		}
	}()
	if d == nil {
		return x
	}
	count := func(k link.Type, body []byte) {
		if k == link.FilesData && x.went.Add(int64(len(body))) > x.after && x.after > 0 {
			a.Close()
		}
	}
	dev := &Device{Abilities: abilities, There: d, Begin: d.begin, Note: d.note, Check: d.check}
	dev.Start(t.Context(), func(k link.Type, body []byte) error { count(k, body); return mb.Send(k, body) })
	go func() {
		defer dev.Close()
		for {
			k, body, err := mb.Receive()
			if err != nil {
				return
			}
			count(k, body)
			if err := dev.Handle(k, body); err != nil {
				x.refuse <- err
				b.Close()
				return
			}
		}
	}()
	return x
}

var both = []string{text.AbilityCopyTo, text.AbilityCopyFrom}

func write(t *testing.T, folder, name string, b []byte) {
	t.Helper()
	p := filepath.Join(folder, filepath.FromSlash(name))
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, b, 0o644)); err != nil {
		t.Fatal(err)
	}
}

// noise can't be packed, and is the same for the same number.
func noise(seed uint64, n int) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewPCG(seed, 1))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// tree is everything in a folder, with the contents.
func tree(t *testing.T, folder string) map[string]string {
	t.Helper()
	all := map[string]string{}
	err := filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
		n := filepath.ToSlash(strings.TrimPrefix(p, folder))
		if err != nil || n == "" {
			return err
		}
		if all[n] = "folder"; !d.IsDir() {
			all[n] = fmt.Sprintf("%x", sha256.Sum256(vectors.Must(os.ReadFile(p))))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func into(folder string, key text.ID) func(Offer, []string) (Place, error) {
	return func(Offer, []string) (Place, error) { return Arrive(folder, key) }
}

func same2(a, b map[string]string) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

func TestThereAndBack(t *testing.T) {
	here, back, d := t.TempDir(), t.TempDir(), &device{folder: t.TempDir()}
	write(t, here, "Účtovníctvo/2026/empty.txt", nil)
	write(t, here, "Účtovníctvo/2026/large.bin", noise(1, 5<<20+17))
	write(t, here, "Účtovníctvo/a, b.txt", []byte("small"))
	write(t, here, "report.pdf", noise(2, 100<<10))
	if err := os.Mkdir(filepath.Join(here, "Účtovníctvo", "nothing"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(here, "report.pdf"), old, old); err != nil {
		t.Fatal(err)
	}
	s := connect(t, d, 0, both...)
	var last Progress
	from := vectors.Must(Choose([]string{filepath.Join(here, "Účtovníctvo"), filepath.Join(here, "report.pdf")}))
	defer from.Close()
	if how, err := s.app.Put(t.Context(), Copy{Key: papers.NewID(), Tell: func(p Progress) { last = p }}, Put{Where: "/"}, from); err != nil || how != Pasted {
		t.Fatal(how, err)
	}
	if last.Bytes != last.Total || last.Total != 5<<20+17+5+100<<10 || last.Of != 7 {
		t.Error(last)
	}
	key := papers.NewID()
	var o Offer
	err := s.app.Get(t.Context(), Copy{Key: key}, []string{"/report.pdf", "/Účtovníctvo"}, func(x Offer, _ []string) (Place, error) { o = x; return Arrive(back, key) })
	if err != nil {
		t.Fatal(err)
	}
	want := tree(t, here)
	if !same2(tree(t, d.folder), want) || !same2(tree(t, back), want) || o.Files != 7 || o.Bytes != last.Total {
		t.Errorf("%v\n%v\n%v\n%v", want, tree(t, d.folder), tree(t, back), o)
	}
	i := vectors.Must(os.Stat(filepath.Join(back, "report.pdf")))
	if !i.ModTime().Equal(old) {
		t.Error("the time is", i.ModTime())
	}
	if runtime.GOOS == "windows" {
		for _, n := range []string{"report.pdf", "Účtovníctvo/2026/large.bin", "Účtovníctvo/2026/empty.txt"} {
			for _, f := range []string{back, d.folder} {
				if b, err := os.ReadFile(filepath.Join(f, n) + ":Zone.Identifier"); err != nil || !bytes.Contains(b, []byte("ZoneId=3")) || bytes.Contains(b, []byte("Url")) {
					t.Errorf("%s isn't marked: %q %v", n, b, err)
				}
			}
		}
	}
	// Two lines for each file: before its first byte, and afterwards with its SHA-256.
	for _, do := range []string{To, From} {
		sum := sha256.Sum256(noise(2, 100<<10))
		first := Fact{Do: do, Path: "/report.pdf", Size: 100 << 10}
		over := first
		over.Over, over.Came, over.Sum = true, over.Size, sum
		if a, b := slices.Index(d.facts, first), slices.Index(d.facts, over); a < 0 || b != a+1 {
			t.Errorf("%s: %d %d in %+v", do, a, b, d.facts)
		}
	}
	if len(d.begun) != 2 || d.begun[0] != (papers.Copying{To: true, Files: 7, Bytes: last.Total}) || d.begun[1].To {
		t.Error(d.begun)
	}

	// The file view.
	if err := s.app.Change(t.Context(), Change{Do: Rename, Path: "/report.pdf", Name: "old.pdf"}); err != nil {
		t.Error(err)
	}
	if err := s.app.Change(t.Context(), Change{Do: Delete, Path: "/Účtovníctvo"}); err != nil {
		t.Error(err)
	}
	if full, all, err := s.app.Look(t.Context(), ""); err != nil || full != "/" || len(all) != 1 || all[0].Name != "old.pdf" {
		t.Error(full, all, err)
	}
	if _, _, err := s.app.Look(t.Context(), "/missing"); why(err) != WhyNotFound {
		t.Error(err)
	}
}

// What isn't a plain file with a good name is left out, and the person hears how many.
func TestLeftOut(t *testing.T) {
	d := &device{folder: t.TempDir()}
	write(t, d.folder, "f/a.txt", []byte("a"))
	write(t, d.folder, "f/evil.lnk", []byte("x"))
	write(t, d.folder, "secret/key", []byte("secret"))
	left := uint32(1)
	if os.Symlink(filepath.Join(d.folder, "secret"), filepath.Join(d.folder, "f", "link")) == nil { // Windows wants a right for it
		left = 2
	}
	back, key := t.TempDir(), papers.NewID()
	var o Offer
	err := connect(t, d, 0, both...).app.Get(t.Context(), Copy{Key: key}, []string{"/f"}, func(x Offer, _ []string) (Place, error) { o = x; return Arrive(back, key) })
	if err != nil || o.Left != left || len(tree(t, back)) != 2 {
		t.Error(err, o, tree(t, back))
	}
}

// The line breaks in the middle. In the next session only the rest travels, and never two halves of
// different files.
func TestGoesOn(t *testing.T) {
	const size = 12 << 20
	for _, to := range []bool{true, false} {
		for _, changed := range []bool{false, true} {
			t.Run(fmt.Sprintf("to the device %v, changed %v", to, changed), func(t *testing.T) {
				here, d, key := t.TempDir(), &device{folder: t.TempDir()}, papers.NewID()
				source, target := here, d.folder
				if !to {
					source, target = target, source
				}
				write(t, source, "f/first.bin", noise(1, 2<<20))
				write(t, source, "f/image.iso", noise(3, size))
				run := func(s *session) error {
					if !to {
						return s.app.Get(t.Context(), Copy{Key: key}, []string{"/f"}, into(here, key))
					}
					from := vectors.Must(Choose([]string{filepath.Join(here, "f")}))
					defer from.Close()
					_, err := s.app.Put(t.Context(), Copy{Key: key}, Put{Where: "/"}, from)
					return err
				}
				if err := run(connect(t, d, size, both...)); why(err) != WhyBroken {
					t.Fatal(err)
				}
				for n := range tree(t, target) {
					if !strings.HasPrefix(n, "/.pi-") {
						t.Error("half of a copy shows as", n)
					}
				}
				if changed { // and what isn't there any more doesn't arrive either
					write(t, source, "f/image.iso", noise(4, size))
					if err := os.Remove(filepath.Join(source, "f", "first.bin")); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(200 * time.Millisecond) // the device notices the end
				s := connect(t, d, 0, both...)
				if err := run(s); err != nil {
					t.Fatal(err)
				}
				if !same2(tree(t, target), tree(t, source)) {
					t.Error(tree(t, target), tree(t, source))
				}
				if all := s.went.Load(); !changed && all > size/2 { // 14 MB in all, and at most 2 were on their way
					t.Errorf("%d bytes came again", all)
				}
			})
		}
	}
}

func TestCancelAndExists(t *testing.T) {
	here, d := t.TempDir(), &device{folder: t.TempDir()}
	write(t, here, "a.bin", noise(5, 8<<20))
	write(t, here, "report.pdf", []byte("mine"))
	write(t, d.folder, "a.bin", noise(5, 8<<20))
	write(t, d.folder, "report.pdf", []byte("new"))
	s := connect(t, d, 0, both...)
	ctx, stop := context.WithCancel(t.Context())
	key := papers.NewID()
	err := s.app.Get(ctx, Copy{Key: key, Tell: func(p Progress) {
		if p.Bytes > 2<<20 {
			stop()
		}
	}}, []string{"/a.bin"}, into(here, key))
	if why(err) != WhyCancelled {
		t.Error(err)
	}
	// Right afterwards the next one runs. It never replaces a file that is here already.
	key = papers.NewID()
	if err := s.app.Get(t.Context(), Copy{Key: key}, []string{"/report.pdf"}, into(here, key)); err != nil {
		t.Error(err)
	}
	d.mu.Lock()
	if !slices.ContainsFunc(d.facts, func(f Fact) bool {
		return f.Over && f.Path == "/a.bin" && f.Why == WhyCancelled && f.Came > 2<<20 && f.Came < f.Size
	}) {
		t.Errorf("nobody can read later that it was cancelled, and how much had come: %+v", d.facts)
	}
	d.mu.Unlock()
	if b := vectors.Must(os.ReadFile(filepath.Join(here, "report (2).pdf"))); string(b) != "new" {
		t.Errorf("%q", b)
	}
	if b := vectors.Must(os.ReadFile(filepath.Join(here, "report.pdf"))); string(b) != "mine" || len(tree(t, here)) != 3 {
		t.Errorf("%q %v", b, tree(t, here))
	}
	from := vectors.Must(Choose([]string{filepath.Join(here, "report.pdf")}))
	defer from.Close()
	if _, err := s.app.Put(t.Context(), Copy{Key: papers.NewID()}, Put{Where: "/"}, from); why(err) != WhyExists {
		t.Error(err)
	}
	if len(tree(t, d.folder)) != 2 {
		t.Error(tree(t, d.folder))
	}
}

// Nothing happens that wasn't approved, whatever a hacked app asks for.
func TestNoRight(t *testing.T) {
	names := Pack([]string{"x"})
	put := func(m link.Type, v any) func(*session) error {
		return func(s *session) error { return s.app.send.say(m, v) }
	}
	for name, x := range map[string]struct {
		has []string
		ask func(*session) error
	}{
		"look":                         {nil, put(link.FilesLook, Look{1, "/"})},
		"put":                          {nil, put(link.FilesPut, Put{Number: 1, Key: text.ID{1}, Where: "/", Names: names, Files: 1})},
		"get":                          {nil, put(link.FilesGet, Get{1, text.ID{1}, Pack([]string{"/x"})})},
		"put with the right to get":    {both[1:], put(link.FilesPut, Put{Number: 1, Key: text.ID{1}, Where: "/", Names: names, Files: 1})},
		"delete with the right to get": {both[1:], put(link.FilesChange, Change{1, Delete, "/x", ""})},
		"get with the right to put":    {both[:1], put(link.FilesGet, Get{1, text.ID{1}, Pack([]string{"/x"})})},
		"data that nobody waits for":   {both, put(link.FilesData, Data{1, 0, []byte("x")})},
		"a path with ..":               {both, put(link.FilesGet, Get{1, text.ID{1}, Pack([]string{"/x/../../etc"})})},
		"delete everything":            {both, put(link.FilesChange, Change{1, Delete, "/", ""})},
		"rename to elsewhere":          {both, put(link.FilesChange, Change{1, Rename, "/x", "../y"})},
	} {
		t.Run(name, func(t *testing.T) {
			d := &device{folder: t.TempDir()}
			write(t, d.folder, "x", []byte("secret"))
			s := connect(t, d, 0, x.has...)
			if err := x.ask(s); err != nil {
				t.Fatal(err)
			}
			select {
			case <-s.refuse:
			case <-time.After(5 * time.Second):
				t.Error("the session goes on")
			}
			if len(d.facts)+len(d.begun) > 0 || len(tree(t, d.folder)) != 1 {
				t.Error("something has happened", d.facts)
			}
		})
	}
}

// A hacked device answers a Get for "a.txt" (or for a folder "f") with whatever it likes. In the
// chosen folder nothing appears, and nothing outside of it.
func TestHackedDevice(t *testing.T) {
	good := []byte("good")
	sum := sha256.Sum256(good)
	file := func(p string) []any { return []any{File{1, p, false, 4, 0}, Data{1, 0, good}, Sent{1, sum}} }
	folder := func(p string) any { return File{1, p, true, 0, 0} }
	offer := func(files uint32, bytes uint64, names ...string) Offer { return Offer{1, Pack(names), files, bytes, 0} }
	end := any(End{Number: 1})
	type say = []any
	cases := map[string]struct {
		ask  string
		o    Offer
		says say
		why  string
	}{
		"another file":               {"/a.txt", offer(1, 4, "a.exe"), append(file("a.exe"), end), WhyOther},
		"one more file":              {"/a.txt", offer(2, 8, "a.txt", "b.txt"), append(append(file("a.txt"), file("b.txt")...), end), WhyOther},
		"another one than offered":   {"/a.txt", offer(1, 4, "a.txt"), append(file("b.txt"), end), WhyOther},
		"more files than offered":    {"/f", offer(2, 4, "f"), append(append(say{folder("f")}, append(file("f/a"), file("f/b")...)...), end), WhyOther},
		"fewer files than offered":   {"/f", offer(3, 8, "f"), append(append(say{folder("f")}, file("f/a")...), end), WhyOther},
		"larger than offered":        {"/a.txt", offer(1, 3, "a.txt"), append(file("a.txt"), end), WhyOther},
		"larger than announced":      {"/a.txt", offer(1, 3, "a.txt"), say{File{1, "a.txt", false, 3, 0}, Data{1, 0, good}, Sent{1, sum}, end}, WhyOther},
		"smaller than announced":     {"/a.txt", offer(1, 5, "a.txt"), say{File{1, "a.txt", false, 5, 0}, Data{1, 0, good}, Sent{1, sum}, end}, WhyOther},
		"with another SHA-256":       {"/a.txt", offer(1, 4, "a.txt"), say{File{1, "a.txt", false, 4, 0}, Data{1, 0, []byte("evil")}, Sent{1, sum}, end}, WhyOther},
		"parts in another order":     {"/a.txt", offer(1, 4, "a.txt"), say{File{1, "a.txt", false, 4, 0}, Data{1, 2, good[2:]}, Data{1, 0, good[:2]}, Sent{1, sum}, end}, WhyOther},
		"the same file twice":        {"/f", offer(3, 8, "f"), append(append(say{folder("f")}, append(file("f/a"), file("f/a")...)...), end), WhyName},
		"twice in small and capital": {"/f", offer(3, 8, "f"), append(append(say{folder("f")}, append(file("f/a"), file("f/A")...)...), end), WhyName},
		"twice, spelled otherwise":   {"/f", offer(3, 8, "f"), append(append(say{folder("f")}, append(file("f/\u00e9"), file("f/e\u0301")...)...), end), WhyName},
		"a folder nobody announced":  {"/f", offer(2, 4, "f"), append(append(say{folder("f")}, file("f/g/a")...), end), WhyOther},
		"a file as a folder":         {"/f", offer(3, 8, "f"), append(append(say{folder("f")}, append(file("f/a"), file("f/a/b")...)...), end), WhyOther},
		"too many files":             {"/f", offer(MaxFiles+1, 0, "f"), nil, WhyTooMany},
		"more than the disk has":     {"/f", offer(2, 1<<50, "f"), nil, WhyFull},
		"more than anybody copies":   {"/f", offer(2, 1<<62, "f"), nil, WhyTooMany},
		"no such number of names":    {"/a.txt", offer(0, 0), nil, WhyOther},
		"it says there is one":       {"/f", offer(2, 4, "f"), say{folder("f"), End{1, WhyExists, "f"}}, WhyExists},
		"words of its own":           {"/f", offer(2, 4, "f"), say{folder("f"), End{1, "call us\nnow", "f"}}, WhyError},
	}
	for _, bad := range badNames {
		cases[fmt.Sprintf("%.40q", bad)] = struct {
			ask  string
			o    Offer
			says say
			why  string
		}{"/f", offer(2, 4, "f"), append(append(say{folder("f")}, file("f/"+bad)...), end), WhyName}
	}
	for name, x := range cases {
		t.Run(name, func(t *testing.T) {
			outside := t.TempDir()
			here := filepath.Join(outside, "chosen")
			write(t, here, "mine.txt", []byte("mine"))
			before := tree(t, outside)
			s := connect(t, nil, 0)
			go func() {
				for went := false; ; {
					k, _, err := s.raw.Receive()
					switch {
					case err != nil:
						return
					case k == link.FilesGet:
						_ = Send(s.raw.Send).say(link.FilesOffer, x.o)
					case k == link.FilesGo && !went:
						went = true
						for _, v := range x.says {
							_ = s.raw.Send(map[string]link.Type{"File": link.FilesFile, "Data": link.FilesData, "Sent": link.FilesSent, "End": link.FilesEnd}[strings.TrimPrefix(fmt.Sprintf("%T", v), "files.")], ssh.Marshal(v))
						}
					}
				}
			}()
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			key := papers.NewID()
			if err := s.app.Get(ctx, Copy{Key: key}, []string{x.ask}, into(here, key)); why(err) != x.why {
				t.Error("expected", x.why, "and got", err)
			}
			if after := tree(t, outside); !same2(before, after) {
				t.Error(after)
			}
		})
	}
}

// A device can't begin anything by itself.
func TestUnasked(t *testing.T) {
	s := connect(t, nil, 0)
	if err := Send(s.raw.Send).say(link.FilesFile, File{1, "a.txt", false, 4, 0}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.raw.Receive(); err == nil {
		t.Error("the session goes on")
	}
}

var badNames = []string{"", ".", "..", "../x", "..\\x", "/etc/passwd", "C:x", "a.txt:stream", "a?", "a*", `a"`, "a<", "a>", "a|", "a\x00b", "a\nb", "\xff",
	"invoice.pdf" + strings.Repeat("\u00a0", 40) + ".exe", "a    b", "a\u202egpj.exe", "a\u200b", "a\u3164", "a\u2800", "a\ufe0f", "a\u2003b", " a", "-rf", "a.", "a ", "a\u00a0",
	"CON", "nul.txt", "com1", "LPT\u00b9.txt", "CON .txt", "a.lnk", "a.URL", "Desktop.ini", "autorun.inf", "._set-up.command", "x.desktop", "Reports.{20D04FE0-3AEA-1069-A2D8-08002B30309D}", "a.txt.{3050f4d8-98b5-11cf-bb82-00aa00bdce0b}", strings.Repeat("a", 251), strings.Repeat("ž", 126)}

// A folder whose names are longer than any system has them would fill the memory of the app.
func TestLongNames(t *testing.T) {
	s := connect(t, nil, 0)
	go func() {
		_, _, _ = s.raw.Receive()
		_ = s.raw.Send(link.FilesFolder, ssh.Marshal(Folder{ID: 1, Path: "/", More: true, Entries: ssh.Marshal(Entry{Name: strings.Repeat("x", 500<<10), Kind: AFile})}))
	}()
	if _, all, err := s.app.Look(t.Context(), ""); err == nil || why(err) != WhyOther {
		t.Error(len(all), err)
	}
}

func TestNames(t *testing.T) {
	for _, n := range badNames {
		if CheckName(n) == nil && !strings.Contains(n, "/") {
			t.Errorf("%q counts as a name", n)
		}
	}
	for _, n := range []string{"a", ".bashrc", "invoice (2).pdf", "Účtovná závierka 2026.xlsx", "smlouva\u00a0č.\u00a05.docx", "e\u0301.txt", "報告.txt", "📷.jpg", "com10", "console.log", "notes.{draft}", "{20D04FE0-3AEA-1069-A2D8-08002B30309D}", "a, b & c;d'e", strings.Repeat("a", 250)} {
		if err := CheckName(n); err != nil {
			t.Error(err)
		}
	}
}

// A file that goes on and is cancelled again: what has come earlier counts, too, in both directions.
func TestSoMuchHasCome(t *testing.T) {
	const size = 12 << 20
	for _, to := range []bool{true, false} {
		here, d, key := t.TempDir(), &device{folder: t.TempDir()}, papers.NewID()
		source := here
		if !to {
			source = d.folder
		}
		write(t, source, "a.bin", noise(1, size))
		run := func(s *session, tell func(Progress), ctx context.Context) error {
			if !to {
				return s.app.Get(ctx, Copy{Key: key, Tell: tell}, []string{"/a.bin"}, into(here, key))
			}
			from := vectors.Must(Choose([]string{filepath.Join(here, "a.bin")}))
			defer from.Close()
			_, err := s.app.Put(ctx, Copy{Key: key, Tell: tell}, Put{Where: "/"}, from)
			return err
		}
		if err := run(connect(t, d, size/2, both...), nil, t.Context()); why(err) != WhyBroken {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // the device notices the end
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		s := connect(t, d, 0, both...)
		if err := run(s, func(p Progress) {
			if p.Bytes > size*3/4 {
				stop()
			}
		}, ctx); why(err) != WhyCancelled {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			d.mu.Lock()
			f := d.facts[len(d.facts)-1]
			n := len(d.facts)
			d.mu.Unlock()
			if n == 4 {
				if f.Why != WhyCancelled || f.Came < size*5/8 || f.Came > size || uint64(s.went.Load()) >= f.Came {
					t.Errorf("to the device %v: %+v, and %d travelled", to, f, s.went.Load())
				}
				break
			}
			if time.Now().After(end) {
				t.Fatal(d.facts)
			}
		}
	}
}

// The same if it is over before the first new byte: here the other side says something that doesn't belong there.
func TestSoMuchHadCome(t *testing.T) {
	here, there, key := t.TempDir(), t.TempDir(), papers.NewID()
	part := noise(1, 2<<20)
	write(t, here, "a.bin", noise(1, 3<<20))
	write(t, there, PartName(key)+"/1", part)
	from, to := vectors.Must(Choose([]string{filepath.Join(here, "a.bin")})), vectors.Must(Arrive(there, key))
	defer from.Close()
	defer to.Close()
	_, all, _, err := from.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var last Fact
	copying := func(says ...message) *copying {
		c := begin(t.Context(), func(link.Type, []byte) error { return nil }, 1)
		c.note = func(f Fact) error { last = f; return nil }
		for _, m := range append(says, message{link.FilesOffer, nil}) {
			c.in <- m
		}
		return c
	}
	if _, err := copying(message{link.FilesHave, ssh.Marshal(Have{1, uint64(len(part)), sha256.Sum256(part)})}).give(from, all); why(err) != WhyOther || last.Came != uint64(len(part)) {
		t.Errorf("%v %+v", err, last)
	}
	c := copying(message{link.FilesFile, ssh.Marshal(File{1, "a.bin", false, 3 << 20, 0})})
	if err := c.collect(to, vectors.Must(checkOffer(Pack([]string{"a.bin"}), 1, 3<<20))); why(err) != WhyOther || last.Came != uint64(len(part)) {
		t.Errorf("%v %+v", err, last)
	}
}

// After Ctrl+C a PC says soon what was copied there. What comes later could take the place of something that
// the person has copied meanwhile.
func TestLateOffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, paths := range [][]string{nil, {"/etc/hosts"}} {
			a := NewApp(func(link.Type, []byte) error { return nil })
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			begun := time.Now()
			err := a.Get(ctx, Copy{}, paths, nil)
			cancel()
			want, after := WhyLate, 10*time.Second
			if paths != nil { // a large folder on a server may take longer, and the list shows it
				want, after = WhyCancelled, time.Minute
			}
			if why(err) != want || time.Since(begun) != after {
				t.Error(paths, err, time.Since(begun))
			}
		}
	})
}
