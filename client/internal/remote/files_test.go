package remote

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/screen"
	"proidentity/remote/text"
)

// mayCopyAll is what somebody needs for all of this.
var mayCopyAll = []string{text.SessionTerminal, text.SessionScreen, text.AbilityCopyTo, text.AbilityCopyFrom}

// look opens a folder as the page does.
func (a *app) look(t testing.TB, id string, at At) Folder {
	t.Helper()
	f, err := a.Folder(id, at)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f Folder) number(name string) int {
	return slices.IndexFunc(f.Entries, func(e Entry) bool { return e.Name == name })
}

// The whole way beside a terminal: look, change, copy in both directions, and what stands in list and
// recording.
func TestFilesOfAServer(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/notes.txt", "from the server")
	d.write(t, "root/logs/a.log", "aaa")
	d.write(t, "root/logs/old/b.log", "bb")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id, err := a.Connect(a.idOf(d), Login{User: "root", Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	if st := a.Next(id); st.Do != doApprove || !st.Approve.CopyTo || !st.Approve.CopyFrom {
		t.Fatalf("the page doesn't say that files may be copied: %+v", st)
	}
	expect(t, a.after(id), doPassword, "")
	if err := a.Password(id, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(id), doReady, "")

	own := a.look(t, id, At{Entry: -1})
	if !slices.Equal(own.Parts, []string{"root"}) || len(own.Entries) != 2 || own.Entries[0].Name != "logs" || own.Entries[0].Kind != "folder" || !own.Entries[1].OK || own.Entries[1].Size != 15 || own.Entries[1].Mode != "rw-r--r--" {
		t.Fatalf("%+v", own)
	}
	logs := a.look(t, id, At{List: own.Number, Entry: 0})
	for want, at := range map[string]At{"root/logs/old": {List: logs.Number, Entry: 0}, "root": {List: logs.Number, Entry: -1, Up: 1}, "": {List: logs.Number, Entry: -1, Up: 5}, "root/logs": {List: 0, Path: "/root/../root/logs"}} {
		if f := a.look(t, id, at); strings.Join(f.Parts, "/") != want {
			t.Errorf("%+v leads to %v", at, f.Parts)
		}
	}
	for what, err := range map[string]error{
		"new folder": a.NewFolder(id, own.Number, "new"),
		"rename":     a.Rename(id, own.Number, own.number("notes.txt"), "read me.txt"),
		"delete":     a.Delete(id, logs.Number, []int{logs.number("a.log")}, false),
	} {
		if err != nil {
			t.Error(what, err)
		}
	}
	if d.read("root/read me.txt") != "from the server" || d.read("root/logs/a.log") != "no file" || d.read("root/logs/old/b.log") != "bb" {
		t.Error("the server has something else now")
	}
	if err := a.NewFolder(id, own.Number, "new"); code(err) != "file-exists" {
		t.Error(err)
	}
	if err := a.NewFolder(id, own.Number, "a/b"); code(err) != "file-name" {
		t.Error(err)
	}

	// To the server: files that somebody has dropped, once.
	here := t.TempDir()
	writeFile(t, filepath.Join(here, "report.pdf"), "a report")
	writeFile(t, filepath.Join(here, "pictures", "one.png"), "1")
	Dropped(a.Service, []string{filepath.Join(here, "report.pdf"), filepath.Join(here, "pictures")})
	if how, err := a.Put(id, "dropped", Where{At: At{List: own.Number, Entry: -1}}); how != "" || err != nil {
		t.Fatal(how, err)
	}
	c := a.line(t, id, copyDone, copyStopped)
	if !c.To || c.State != copyDone || !slices.Equal(c.Names, []string{"report.pdf", "pictures"}) || c.Folder != "/root" || c.Files != 3 || c.Bytes != 9 || c.Total != 9 || d.read("root/report.pdf") != "a report" || d.read("root/pictures/one.png") != "1" {
		t.Errorf("%+v", c)
	}
	if how, err := a.Put(id, "dropped", Where{At: At{List: own.Number, Entry: -1}}); how != putNone || err != nil {
		t.Error("what was dropped once is copied twice:", how, err)
	}

	// From the server into Downloads, where a file of this name lies already.
	writeFile(t, filepath.Join(a.downloads, "read me.txt"), "mine")
	own = a.look(t, id, At{Entry: -1})
	if err := a.Get(id, own.Number, []int{own.number("read me.txt"), own.number("logs")}, false); err != nil {
		t.Fatal(err)
	}
	if c = a.line(t, id, copyDone, copyStopped); c.To || c.State != copyDone || c.Folder != a.downloads {
		t.Errorf("%+v", c)
	}
	if readFile(filepath.Join(a.downloads, "read me.txt")) != "mine" || readFile(filepath.Join(a.downloads, "read me (2).txt")) != "from the server" || readFile(filepath.Join(a.downloads, "logs", "old", "b.log")) != "bb" {
		t.Error("it isn't there, or in place of something else")
	}
	if err := a.CopyDo(c.ID, "show"); err != nil || a.opened != a.downloads {
		t.Error(a.opened, err)
	}
	// Another place, and into the clipboard.
	a.folder = t.TempDir()
	if p, err := a.ChoosePlace(); p != a.folder || err != nil || a.Place() != a.folder {
		t.Error(p, err)
	}
	if err := a.Get(id, own.Number, []int{own.number("read me.txt")}, true); err != nil {
		t.Fatal(err)
	}
	if a.line(t, id, copyDone, copyStopped); len(a.lines(id)) != 3 {
		t.Errorf("%+v", a.lines(id))
	}
	if got, _ := a.Files(); len(got) != 1 || filepath.Base(got[0]) != "read me.txt" || readFile(got[0]) != "from the server" || !strings.HasPrefix(got[0], a.host.Local) {
		t.Error(got)
	}

	if err := a.Input(id, []byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	a.last(id)
	s.quiet()
	o := must(a.Open(a.recordings(t).Recordings[0].ID, "a test"))
	over := map[string]*Fact{}
	for _, m := range o.Marks {
		if m.File != nil && m.File.Over {
			over[m.File.Do+" "+m.File.Path] = m.File
		}
	}
	if f := over["to /root/report.pdf"]; f == nil || f.Size != 8 || len(f.Sum) != 64 || f.Why != "" {
		t.Errorf("%+v", over)
	}
	if over["delete /root/logs/a.log"] == nil || over["from /root/logs/old/b.log"] == nil || over["rename /root/notes.txt"].Name != "read me.txt" {
		t.Errorf("%+v", over)
	}
	if d.begun[0] != (papers.Copying{Session: d.begun[0].Session, To: true, Files: 3, Bytes: 9}) {
		t.Errorf("%+v", d.begun)
	}
}

// Nothing on the server is replaced before the person has said yes to exactly these files, and a
// folder never.
func TestReplace(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/a.txt", "old a")
	d.write(t, "root/b.txt", "old b")
	d.write(t, "root/c/x", "in a folder")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	where := Where{At: At{List: a.look(t, id, At{Entry: -1}).Number, Entry: -1}}
	here := t.TempDir()
	for _, n := range []string{"a.txt", "b.txt", "new.txt", "c"} {
		writeFile(t, filepath.Join(here, n), "new "+n)
		a.chosen = append(a.chosen, filepath.Join(here, n))
	}
	put := func() Copy {
		t.Helper()
		if _, err := a.Put(id, "files", where); err != nil {
			t.Fatal(err)
		}
		return a.line(t, id, copyAsks, copyDone, copyStopped)
	}
	if c := put(); c.State != copyStopped || c.Why != files.WhyExists || c.Detail != "c" || c.Again {
		t.Errorf("a file in place of a folder: %+v", c)
	}
	a.chosen = a.chosen[:3]
	c := put()
	if c.State != copyAsks || !slices.Equal(c.Same, []string{"a.txt", "b.txt"}) || d.read("root/new.txt") != "no file" {
		t.Fatalf("%+v", c)
	}
	if err := a.CopyDo(c.ID, "no"); err != nil {
		t.Fatal(err)
	}
	for len(a.lines(id)) > 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if d.read("root/a.txt") != "old a" {
		t.Error("replaced after a no")
	}
	// While the question is open, somebody makes another one of these files there: it is asked again.
	c = put()
	d.write(t, "root/new.txt", "somebody else's")
	if err := a.CopyDo(c.ID, "yes"); err != nil {
		t.Fatal(err)
	}
	for c = a.line(t, id, copyAsks, copyDone, copyStopped); c.State == copyAsks && len(c.Same) == 2; {
		c = a.line(t, id, copyAsks, copyDone, copyStopped)
	}
	if !slices.Equal(c.Same, []string{"a.txt", "b.txt", "new.txt"}) || d.read("root/new.txt") != "somebody else's" || d.read("root/a.txt") != "old a" {
		t.Fatalf("%+v", c)
	}
	if err := a.CopyDo(c.ID, "yes"); err != nil {
		t.Fatal(err)
	}
	if c = a.line(t, id, copyDone, copyStopped); c.State != copyDone || d.read("root/a.txt") != "new a.txt" || d.read("root/new.txt") != "new new.txt" || d.read("root/c/x") != "in a folder" {
		t.Errorf("%+v", c)
	}
}

// Ctrl+C, Ctrl+V and dropping with a PC.
func TestFilesOfAPC(t *testing.T) {
	pc := &fakedesk.Screen{Folder: t.TempDir()}
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", pc)
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	p := a.screen(t, d, true)
	copied := p.goesOn()

	if how, err := a.Put(p.id, "clipboard", Where{}); how != putNone || err != nil {
		t.Error("a clipboard without files:", how, err)
	}
	here := t.TempDir()
	writeFile(t, filepath.Join(here, "offer.docx"), "an offer")
	number := a.copiesHere(filepath.Join(here, "offer.docx"))
	// Somebody copies something there, which is neither a text nor a file: then nothing older counts.
	copied()
	if err := a.Take(p.id); code(err) != "file-nothing" || len(a.lines(p.id)) != 0 {
		t.Error(err, a.lines(p.id))
	}
	if how, _ := a.Put(p.id, "clipboard", Where{}); how != putThere {
		t.Error("Ctrl+V takes something older than what was copied there:", how)
	}
	number = a.copiesHere(filepath.Join(here, "offer.docx"))
	if how, err := a.Put(p.id, "clipboard", Where{}); how != "" || err != nil {
		t.Fatal(how, err)
	}
	c := a.line(t, p.id, copyDone, copyStopped)
	if got := pc.Pasted(); c.State != copyDone || c.How != files.Pasted || len(got) != 1 || readFile(got[0]) != "an offer" {
		t.Errorf("%+v %v", c, got)
	}
	// They lie there now: a second Ctrl+V copies nothing.
	if how, err := a.Put(p.id, "clipboard", Where{}); how != putThere || err != nil {
		t.Error(how, err)
	}
	from := t.TempDir()
	writeFile(t, filepath.Join(from, "scan.pdf"), "from the PC")
	pc.Select(filepath.Join(from, "scan.pdf"))
	copied()
	if err := a.Take(p.id); err != nil {
		t.Fatal(err)
	}
	c = a.line(t, p.id, copyDone, copyStopped)
	got, now := a.Files()
	if c.State != copyDone || !slices.Equal(c.Names, []string{"scan.pdf"}) || c.Folder != "" || len(got) != 1 || readFile(got[0]) != "from the PC" || now == number {
		t.Errorf("%+v %v", c, got)
	}
	if b, err := os.ReadFile(got[0] + ":Zone.Identifier"); runtime.GOOS == "windows" && (err != nil || !strings.Contains(string(b), "ZoneId=3")) {
		t.Error("not marked as from the internet:", err)
	}
	if how, _ := a.Put(p.id, "clipboard", Where{}); how != putThere {
		t.Error("what comes from there goes back:", how)
	}

	Dropped(a.Service, []string{filepath.Join(here, "offer.docx")})
	if _, err := a.Put(p.id, "dropped", Where{Drop: true, Monitor: 0, X: 20, Y: 30}); err != nil {
		t.Fatal(err)
	}
	a.line(t, p.id, copyDone)
	if did := pc.Did(); !slices.ContainsFunc(did, func(i screen.Input) bool { return i.Kind == screen.ButtonEvent && i.Down && i.X == 20 && i.Y == 30 }) {
		t.Errorf("nobody has clicked where the files were dropped: %+v", did)
	}
	// Now the dropped one lies in the clipboard there, and Ctrl+V means ours.
	if how, err := a.Put(p.id, "clipboard", Where{}); how != "" || err != nil {
		t.Error("Ctrl+V pastes what was dropped before:", how, err)
	}
}

// goesOn waits for the first picture and is the page while files travel. The result presses Ctrl+C there.
func (p *page) goesOn() (copied func()) {
	p.Helper()
	p.until("the first picture", func() bool { return p.image != nil && p.state.Now == screen.Open })
	stop, steps := make(chan struct{}), make(chan Step, 100)
	p.Cleanup(func() { close(stop) })
	go func() {
		for {
			st := p.app.Next(p.id)
			for _, x := range st.Pictures {
				_ = p.app.Seen(p.id, x.Number)
			}
			select {
			case steps <- st:
			case <-stop:
				return
			default:
			}
			if st.Do == doEnd {
				return
			}
		}
	}()
	return func() {
		p.Helper()
		p.does(Act{Do: "copy", Key: "c"})
		for {
			select {
			case st := <-steps:
				if st.Do == doCopied {
					return
				}
			case <-time.After(5 * time.Second):
				p.Fatal("no answer")
			}
		}
	}
}

// A PC gives out only what somebody has just copied there. So what has broken off goes on when the same
// is copied once more.
func TestCopyFromAPCGoesOn(t *testing.T) {
	pc := &fakedesk.Screen{Folder: t.TempDir()}
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", pc)
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	contents := strings.Repeat("0123456789abcdef", 6<<20)
	film := filepath.Join(t.TempDir(), "film.mp4")
	writeFile(t, film, contents)
	pc.Select(film)

	p := a.screen(t, d, true)
	p.goesOn()()
	if err := a.Take(p.id); err != nil {
		t.Fatal(err)
	}
	c := a.Service.copies[0]
	for came := uint64(0); came < 8<<20; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		came = c.list[0].Bytes
		c.mu.Unlock()
	}
	s.mu.Lock()
	for _, r := range s.open {
		r.conn.Close()
	}
	s.mu.Unlock()
	if l := a.line(t, p.id, copyStopped, copyDone); l.Why != whyCopyAgain || l.Again {
		t.Fatalf("%+v", l)
	}

	p = &page{TB: t, app: a, id: must(a.Screen(a.idOf(d), true, false, p.id, "", false))}
	p.goesOn()()
	place := c.list[0].place
	if err := a.Take(p.id); err != nil {
		t.Fatal(err)
	}
	a.line(t, p.id, copyDone)
	if got, _ := a.Files(); len(got) != 1 || filepath.Dir(got[0]) != place || readFile(got[0]) != contents || len(a.lines(p.id)) != 1 {
		t.Errorf("%v instead of %s, %+v", got, place, a.lines(p.id))
	}
}

// Without a right nothing is asked for, and nothing is copied. The page can name no file of this
// computer and none that it hasn't shown.
func TestOnlyWithTheRight(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/a.txt", "a")
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	Dropped(a.Service, []string{filepath.Join(t.TempDir(), "x")})
	for what, f := range map[string]func() error{
		"look":   func() error { _, err := a.Folder(id, At{}); return err },
		"put":    func() error { _, err := a.Put(id, "dropped", Where{}); return err },
		"get":    func() error { return a.Get(id, 1, []int{0}, false) },
		"take":   func() error { return a.Take(id) },
		"delete": func() error { return a.Delete(id, 1, []int{0}, false) },
	} {
		if err := f(); code(err) != "file-no-to" && code(err) != "file-no-from" {
			t.Errorf("%s without the right: %v", what, err)
		}
	}
	_ = a.Close(id)

	s.may("anna", text.SessionTerminal, text.AbilityCopyFrom)
	id = a.terminal(t, d)
	own := a.look(t, id, At{Entry: -1})
	if err := a.Delete(id, own.Number, []int{0}, false); code(err) != "file-no-to" || d.read("root/a.txt") != "a" {
		t.Error("changed with the right to copy from there:", err)
	}
	if _, err := a.Put(id, "files", Where{At: At{List: own.Number, Entry: -1}}); code(err) != "file-no-to" {
		t.Error(err)
	}
	for _, numbers := range [][]int{{1}, {-1}, {0, 0}, nil} {
		if err := a.Get(id, own.Number, numbers, false); err == nil {
			t.Errorf("%v was copied", numbers)
		}
	}
	if err := a.Get(id, own.Number+1, []int{0}, false); code(err) != "file-old" {
		t.Error("a folder that nobody has shown:", err)
	}
	if _, err := a.Put(id, `C:\Users\anna\secret.txt`, Where{}); err == nil {
		t.Error("the page can name a file of this computer")
	}
	_ = a.Close(id)

	// A server that adds a right, or takes one away unseen.
	s.Ask = func(v *text.ApprovalConnection) { v.Abilities = []string{text.AbilityCopyTo, text.AbilityCopyFrom} }
	touches := a.touches
	id = must(a.Connect(a.idOf(d), Login{User: "root"}))
	if expect(t, a.after(id), doEnd, codeAsks); a.touches != touches {
		t.Error("somebody was asked to approve more than he may")
	}
}

// What a hacked device names can be read by a person, and can't be copied under a dangerous name.
func TestNamesOfADevice(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	bad := []string{"invoice\u202efdp.exe", "a\nb", "CON", "x.lnk", " space", "\xff\xfe", "a:b"}
	d.lists = func(p string, _ []files.Entry) (string, []files.Entry) {
		all := []files.Entry{{Name: "good.txt", Kind: files.AFile}, {Name: "../../etc", Kind: files.AFolder}, {Name: "..", Kind: files.AFolder}, {Name: "link", Kind: files.ALink}}
		for _, n := range bad {
			all = append(all, files.Entry{Name: n, Kind: files.AFile})
		}
		return p, all
	}
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	f := a.look(t, id, At{Entry: -1})
	if len(f.Entries) != len(bad)+2 {
		t.Errorf("%+v", f.Entries)
	}
	for i, e := range f.Entries {
		if e.OK != (e.Name == "good.txt") || strings.ContainsAny(e.Name, "\u202e\n\xff") {
			t.Errorf("%+v", e)
		}
		if err := a.Get(id, f.Number, []int{i}, false); !e.OK && e.Kind == "file" && code(err) != "file-name" {
			t.Errorf("%q can be copied: %v", e.Name, err)
		}
	}
}

// from is what a device sends: it may say another size, or break the line after so many bytes.
type from struct {
	files.Source
	size  uint64
	after int64
	cut   func()
}

func (f *from) List(ctx context.Context) ([]string, []files.Item, uint32, error) {
	names, all, left, err := f.Source.List(ctx)
	if f.size > 0 {
		all[0].Size = f.size
	}
	return names, all, left, err
}

func (f *from) Open(p string) (io.ReadCloser, error) {
	r, err := f.Source.Open(p)
	if f.cut != nil {
		return &cutting{r, f}, err
	}
	return r, err
}

type cutting struct {
	io.ReadCloser
	f *from
}

func (c *cutting) Read(b []byte) (int, error) {
	if c.f.after -= int64(len(b)); c.f.after < 0 && c.f.cut != nil {
		c.f.cut()
		c.f.cut = nil
	}
	return c.ReadCloser.Read(b)
}

// From 1 GB on nothing comes before a yes. Dragging out of the window takes at most 100 MB.
func TestALotFromADevice(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/a.txt", "a")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	own := a.look(t, id, At{Entry: -1})
	d.offers = func(x files.Source) files.Source { return &from{Source: x, size: askFrom} }
	for _, answer := range []string{"no", "cancel"} {
		if err := a.Get(id, own.Number, []int{0}, false); err != nil {
			t.Fatal(err)
		}
		c := a.line(t, id, copyAsks)
		if len(c.Same) != 0 || c.Total != askFrom || len(must(os.ReadDir(a.downloads))) != 0 {
			t.Errorf("%+v", c)
		}
		if err := a.CopyDo(c.ID, answer); err != nil {
			t.Fatal(err)
		}
		for len(a.lines(id)) > 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}

	var where []string
	a.drops = func(paths []string, fetch func() error) error {
		if where = paths; readFile(paths[0]) != "no file" {
			t.Error("it is there before the button is let go")
		}
		return fetch()
	}
	d.offers = func(x files.Source) files.Source { return &from{Source: x, size: mostDragged + 1} }
	if err := a.Drag(id, own.Number, []int{0}); code(err) != "file-too-large" || readFile(where[0]) != "no file" || len(a.lines(id)) != 0 {
		t.Error(err, a.lines(id))
	}
	d.offers = nil
	if err := a.Drag(id, own.Number, []int{0}); err != nil || filepath.Base(where[0]) != "a.txt" || readFile(where[0]) != "a" || a.line(t, id, copyDone).How != howDragged {
		t.Error(where, err)
	}
}

// A line that breaks: in the same tab the copy goes on, and only the person begins that.
func TestCopyGoesOn(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	contents := strings.Repeat("0123456789abcdef", 8<<16)
	d.write(t, "root/large.bin", contents)
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	begin := func() string {
		t.Helper()
		d.offers = func(x files.Source) files.Source {
			return &from{Source: x, after: 4 << 20, cut: func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, r := range s.open {
					r.conn.Close()
				}
			}}
		}
		id := a.terminal(t, d)
		own := a.look(t, id, At{Entry: -1})
		if err := a.Get(id, own.Number, []int{0}, false); err != nil {
			t.Fatal(err)
		}
		a.last(id)
		if c := a.line(t, id, copyStopped); c.Why != files.WhyBroken || !c.Again {
			t.Fatalf("%+v", c)
		}
		d.offers = nil
		return id
	}
	parts := func() (names []string) {
		for _, e := range must(os.ReadDir(a.downloads)) {
			names = append(names, e.Name())
		}
		return names
	}
	id := begin()
	old := a.lines(id)[0]
	if err := a.CopyDo(old.ID, "again"); code(err) != "closed" {
		t.Error("it goes on without a session:", err)
	}
	if n := parts(); len(n) != 1 || !strings.HasPrefix(n[0], ".pi-") {
		t.Error(n)
	}
	// The first try to connect again comes to nothing.
	try := must(a.Connect(a.idOf(d), Login{User: "root", Before: id}))
	expect(t, a.after(try), doPassword, "")
	if err := a.Close(try); err != nil {
		t.Fatal(err)
	}
	a.last(try)
	now := must(a.Connect(a.idOf(d), Login{User: "root", Before: try}))
	expect(t, a.after(now), doPassword, "")
	if err := a.Password(now, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.Next(now), doReady, "")
	if c := a.line(t, now, copyStopped); c.ID != old.ID {
		t.Errorf("%+v", c)
	}
	if err := a.CopyDo(old.ID, "again"); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, now, copyDone, copyStopped); c.State != copyDone || readFile(filepath.Join(a.downloads, "large.bin")) != contents || len(parts()) != 1 {
		t.Errorf("%+v %v", c, parts())
	}

	// Nobody goes on: when the tab is closed, or somebody signs out, nothing of it stays.
	if id = begin(); len(parts()) != 2 {
		t.Error(parts())
	}
	if err := a.Forget(id); err != nil || len(parts()) != 1 {
		t.Error(err, parts())
	}
	begin()
	client := a.in.Client
	a.in.Client = nil
	a.SignedOut()
	if a.in.Client = client; len(parts()) != 1 {
		t.Error(parts())
	}

	// The person closes the session while a copy waits: both sides delete what has come.
	if _, err := a.Devices(); err != nil {
		t.Fatal(err)
	}
	id = a.terminal(t, d)
	d.offers = func(x files.Source) files.Source { return &from{Source: x, size: askFrom} }
	if err := a.Get(id, a.look(t, id, At{Entry: -1}).Number, []int{0}, false); err != nil {
		t.Fatal(err)
	}
	a.line(t, id, copyAsks)
	if err := a.Close(id); err != nil || len(parts()) != 1 {
		t.Error(err, parts())
	}
}

// What lay in our own folder from an earlier run goes, before anything new comes there.
func TestWaitingRoomIsEmptied(t *testing.T) {
	s := newStandIn(t)
	a := s.newApp(t, "anna")
	old := filepath.Join(a.host.Local, "Copied", "x", "salaries.xlsx")
	writeFile(t, old, "x")
	if _, err := a.State(); err != nil || readFile(old) != "no file" {
		t.Error("it is still there", err)
	}
}

// What comes for the clipboard lies in our own folder. It goes when the person signs out, and with a later copy
// when it is old. If a lot of it lies there, the app asks before more comes.
func TestWaitingRoomStaysSmall(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/a.txt", "a")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	own := a.look(t, id, At{Entry: -1})
	get := func(state string) (c Copy) {
		t.Helper()
		if err := a.Get(id, own.Number, []int{0}, true); err != nil {
			t.Fatal(err)
		}
		if c = a.line(t, id, copyAsks, copyDone, copyStopped); c.State != state {
			t.Errorf("%+v", c)
		}
		return c
	}
	lies := func() string { got, _ := a.Files(); return got[0] }
	get(copyDone)
	first := lies()
	old := time.Now().Add(-2 * time.Hour)
	d.offers = func(x files.Source) files.Source { a.copiesHere(t.TempDir()); return x }
	held := get(copyDone)
	d.offers = nil
	rooms := must(os.ReadDir(filepath.Dir(filepath.Dir(first))))
	if len(rooms) != 2 || held.How != howHeld {
		t.Fatal(rooms, held)
	}
	for _, r := range rooms {
		if err := os.Chtimes(filepath.Join(filepath.Dir(filepath.Dir(first)), r.Name()), old, old); err != nil {
			t.Fatal(err)
		}
	}
	get(copyDone)
	if readFile(first) != "no file" || readFile(lies()) != "a" {
		t.Error("after two hours:", readFile(first), readFile(lies()))
	}
	if err := a.CopyDo(held.ID, "clipboard"); code(err) != "file-not-found" || readFile(lies()) != "a" {
		t.Error("files that are gone lie in the clipboard:", err)
	}

	if err := os.Truncate(lies(), askFrom); err != nil {
		t.Fatal(err)
	}
	c := get(copyAsks)
	if c.Waits != askFrom || c.Total != 1 {
		t.Errorf("%+v", c)
	}
	if err := a.CopyDo(c.ID, "yes"); err != nil {
		t.Fatal(err)
	}
	if c = a.line(t, id, copyDone, copyStopped); c.State != copyDone {
		t.Errorf("%+v", c)
	}
	last := lies()
	a.SignedOut()
	if readFile(last) != "no file" {
		t.Error("it is there after signing out")
	}
}

// Something here has the name already. The list says how the file is called now, or somebody would open the old
// one.
func TestNameIsTakenHere(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WEB01", "web01", "", true)
	d.write(t, "root/report.pdf", "new")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	id := a.terminal(t, d)
	writeFile(t, filepath.Join(a.downloads, "report.pdf"), "old")
	if err := a.Get(id, a.look(t, id, At{Entry: -1}).Number, []int{0}, false); err != nil {
		t.Fatal(err)
	}
	c := a.line(t, id, copyDone, copyStopped)
	if !slices.Equal(c.Names, []string{"report (2).pdf"}) || c.More != 0 || readFile(filepath.Join(a.downloads, "report (2).pdf")) != "new" {
		t.Errorf("%+v", c)
	}
}

// A hacked PC hears one Ctrl+C, says nothing, and answers much later, when the person has copied something of
// the same name here.
func TestLateFilesOfAPC(t *testing.T) {
	pc := &fakedesk.Screen{Folder: t.TempDir(), Wait: make(chan struct{})}
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", pc)
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	p := a.screen(t, d, true)
	copied := p.goesOn()
	there, own := filepath.Join(t.TempDir(), "setup.msi"), filepath.Join(t.TempDir(), "setup.msi")
	writeFile(t, there, "another one's")
	writeFile(t, own, "my own")
	pc.Select(there)
	copied()
	begun := time.Now()
	if err := a.Take(p.id); code(err) != "file-late" || time.Since(begun) > 15*time.Second {
		t.Error("it still waits after", time.Since(begun), err)
	}
	number := a.copiesHere(own)
	close(pc.Wait)
	time.Sleep(time.Second)
	if got, now := a.Files(); now != number || readFile(got[0]) != "my own" || len(a.lines(p.id)) != 0 {
		t.Error(got, a.lines(p.id))
	}
}

// What comes from a device doesn't take the place of something that the person has copied since. A button puts
// it there after all.
func TestOwnCopyMeanwhile(t *testing.T) {
	pc := &fakedesk.Screen{Folder: t.TempDir()}
	s := newStandIn(t)
	d, linux := s.addPC("PC-RECEPTION", pc), s.add("SRV-WEB01", "web01", "", true)
	linux.write(t, "root/setup.msi", "another one's")
	s.may("anna", mayCopyAll...)
	a := s.app(t, "anna")
	p, id := a.screen(t, d, true), a.terminal(t, linux)
	copied, list := p.goesOn(), a.look(t, id, At{Entry: -1})
	there, own := filepath.Join(t.TempDir(), "setup.msi"), filepath.Join(t.TempDir(), "setup.msi")
	writeFile(t, there, "another one's")
	writeFile(t, own, "my own")
	pc.Select(there)
	lies := func(want string) {
		t.Helper()
		if got, _ := a.Files(); readFile(got[0]) != want {
			t.Errorf("%q lies in the clipboard, not %q", readFile(got[0]), want)
		}
	}
	for what, x := range map[string]struct {
		session string
		take    func() error
	}{
		"from a PC": {p.id, func() error {
			pc.Wait = make(chan struct{})
			copied()
			a.copiesHere(own) // before it is clear that there are files, and not a text
			close(pc.Wait)
			return a.Take(p.id)
		}},
		"from a server": {id, func() error {
			linux.offers = func(x files.Source) files.Source { a.copiesHere(own); return x }
			return a.Get(id, list.Number, []int{0}, true)
		}},
	} {
		if err := x.take(); err != nil {
			t.Fatal(what, err)
		}
		if c := a.line(t, x.session, copyDone, copyStopped); c.State != copyDone || c.How != howHeld {
			t.Errorf("%s: %+v", what, c)
		}
		lies("my own")
		c := a.lines(x.session)[0]
		if err := a.CopyDo(c.ID, "clipboard"); err != nil {
			t.Fatal(err)
		}
		lies("another one's")
		for end := time.Now().Add(5 * time.Second); a.lines(x.session)[0].How != ""; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%+v", a.lines(x.session)[0])
			}
		}
	}

	// Of two Ctrl+C there the later one counts, whichever comes first.
	pc.Wait, linux.offers = nil, nil
	later := filepath.Join(t.TempDir(), "later.txt")
	writeFile(t, later, "later")
	linux.offers = func(x files.Source) files.Source {
		pc.Select(later)
		copied()
		if err := a.Take(p.id); err != nil {
			t.Error(err)
		}
		if c := a.line(t, p.id, copyDone, copyStopped); c.How != "" {
			t.Errorf("%+v", c)
		}
		return x
	}
	a.copiesHere(own)
	if err := a.Get(id, list.Number, []int{0}, true); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyDone, copyStopped); c.How != howHeld {
		t.Errorf("%+v", c)
	}
	lies("later")
	linux.offers = func(x files.Source) files.Source { copied(); return x }
	if err := a.Get(id, list.Number, []int{0}, true); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, id, copyDone, copyStopped); c.How != "" {
		t.Errorf("%+v", c)
	}
	lies("another one's")
	if err := a.Take(p.id); err != nil {
		t.Fatal(err)
	}
	if c := a.line(t, p.id, copyDone, copyStopped); c.How != "" {
		t.Errorf("it doesn't take the place of what this app has put there for an earlier one: %+v", c)
	}
	lies("later")
}
