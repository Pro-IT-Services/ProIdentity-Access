package remote

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/text"
)

// disk is a folder that plays the disk of a Linux server: files.There, with paths that begin with /. A
// PC has its own in fakedesk.
type disk struct {
	folder string
	mu     sync.Mutex
	facts  []files.Fact
	begun  []papers.Copying

	// What a hacked device does.
	lists  func(string, []files.Entry) (string, []files.Entry)
	offers func(files.Source) files.Source

	holds chan struct{} // the last one of several files waits for it
}

func newDisk(t testing.TB) *disk { return &disk{folder: t.TempDir()} }

func (d *disk) real(p string) string { return filepath.Join(d.folder, filepath.FromSlash(p)) }

func stopped(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &files.Stop{Why: files.WhyNotFound}
	case errors.Is(err, fs.ErrExist):
		return &files.Stop{Why: files.WhyExists}
	}
	return err
}

func (d *disk) Look(_ context.Context, p string) (string, []files.Entry, error) {
	if p == "" {
		p = "/root"
		_ = os.MkdirAll(d.real(p), 0o755)
	}
	list, err := os.ReadDir(d.real(p))
	var all []files.Entry
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".pi-") {
			continue
		}
		i := must(e.Info())
		x := files.Entry{Name: e.Name(), Kind: files.AFile, Size: uint64(i.Size()), Time: uint64(i.ModTime().Unix()), Mode: 0o644}
		if e.IsDir() {
			x.Kind, x.Size, x.Mode = files.AFolder, 0, 0o755
		}
		all = append(all, x)
	}
	if d.lists != nil {
		p, all = d.lists(p, all)
	}
	return p, all, stopped(err)
}

func (d *disk) Change(_ context.Context, c files.Change) error {
	switch c.Do {
	case files.NewFolder:
		return stopped(os.Mkdir(filepath.Join(d.real(c.Path), c.Name), 0o755))
	case files.Rename:
		to := filepath.Join(filepath.Dir(d.real(c.Path)), c.Name)
		if _, err := os.Lstat(to); err == nil {
			return &files.Stop{Why: files.WhyExists}
		}
		return stopped(os.Rename(d.real(c.Path), to))
	}
	if _, err := os.Lstat(d.real(c.Path)); err != nil {
		return stopped(err)
	}
	return os.RemoveAll(d.real(c.Path))
}

func (d *disk) Source(_ context.Context, paths []string) (files.Source, error) {
	var list []string
	for _, p := range paths {
		list = append(list, d.real(p))
	}
	from, err := files.Choose(list)
	if err == nil && d.offers != nil {
		return d.offers(from), nil
	}
	return from, err
}

func (d *disk) Place(_ context.Context, p files.Put, names []string, shut bool) (files.Place, error) {
	for _, n := range names {
		if i, err := os.Lstat(filepath.Join(d.real(p.Where), n)); err == nil && (!slices.Contains(must(files.Unpack(p.Replace)), n) || i.IsDir()) {
			return nil, &files.Stop{Why: files.WhyExists, Detail: n}
		}
	}
	a, err := files.Arrive(d.real(p.Where), p.Key)
	if err == nil {
		a.Shut = shut
	}
	return &arriving{a, d, p, d.holds}, err
}

type arriving struct {
	*files.Arriving
	d *disk
	p files.Put

	holds chan struct{}
}

func (a *arriving) File(i files.Item) (files.Part, error) {
	if a.holds != nil && strings.HasSuffix(i.Path, "/last") {
		<-a.holds
	}
	return a.Arriving.File(i)
}

func (a *arriving) Release(names []string) (string, error) {
	for _, n := range must(files.Unpack(a.p.Replace)) {
		_ = os.Remove(filepath.Join(a.d.real(a.p.Where), n))
	}
	return a.Arriving.Release(names)
}

// files is what the agent makes for a session that may copy.
func (d *disk) files(t papers.Ticket, rec *recording.Writer) *files.Device {
	if len(t.Abilities) == 0 && t.Kind != text.SessionWeb {
		return nil
	}
	f := &files.Device{Abilities: t.Abilities, There: d,
		Begin: func(_ context.Context, to bool, n uint32, bytes uint64) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.begun = append(d.begun, papers.Copying{Session: t.Session, To: to, Files: n, Bytes: bytes})
			return nil
		},
		Note: func(f files.Fact) error {
			d.mu.Lock()
			d.facts = append(d.facts, f)
			d.mu.Unlock()
			if !rec.File(f.Bytes(), f.Over) {
				return &files.Stop{Why: files.WhyNoRecording}
			}
			return nil
		}}
	if t.Kind == text.SessionWeb {
		f.Begin = nil
	}
	return f
}

// write puts a file on the device.
func (d *disk) write(t testing.TB, name, contents string) {
	t.Helper()
	writeFile(t, d.real(name), contents)
}

func writeFile(t testing.TB, p, contents string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(contents), 0o644)); err != nil {
		t.Fatal(err)
	}
}

func (d *disk) read(name string) string { return readFile(d.real(name)) }

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "no file"
	}
	return string(b)
}

// computer is the one of the person in the app: folders, clipboard, and what the page hears.
type computer struct {
	downloads, folder, opened string
	chosen                    []string // in the system's dialog

	busy   sync.Mutex
	number uint32 // of the clipboard
	lies   []string
	lists  map[string][]Copy // by session, the newest one
	over   map[string]bool
	drops  func(paths []string, fetch func() error) error
}

func newComputer(t testing.TB) *computer {
	return &computer{downloads: t.TempDir(), number: 1, lists: map[string][]Copy{}, over: map[string]bool{}}
}

func (c *computer) Number() uint32 {
	_, n := c.Files()
	return n
}

func (c *computer) Files() ([]string, uint32) {
	c.busy.Lock()
	defer c.busy.Unlock()
	return c.lies, c.number
}

func (c *computer) SetFiles(paths []string, over func(uint32) bool) (uint32, error) {
	c.busy.Lock()
	defer c.busy.Unlock()
	if !over(c.number) {
		return 0, nil
	}
	c.lies, c.number = paths, c.number+1
	return c.number, nil
}

// copiesHere is Ctrl+C in another program of this computer.
func (c *computer) copiesHere(paths ...string) (number uint32) {
	return must(c.SetFiles(paths, func(uint32) bool { return true }))
}

func (c *computer) drag(paths []string, fetch func() error) error { return c.drops(paths, fetch) }

func (c *computer) tell(event string, data any) {
	if event != "remote.copies" {
		return
	}
	var got struct {
		Session string
		Copies  []Copy
	}
	b := must(json.Marshal(data))
	if err := json.Unmarshal(b, &got); err != nil {
		panic(err)
	}
	c.busy.Lock()
	defer c.busy.Unlock()
	c.lists[got.Session] = got.Copies
}

func (c *computer) lines(session string) []Copy {
	c.busy.Lock()
	defer c.busy.Unlock()
	return slices.Clone(c.lists[session])
}

// line waits until the last copy of the list is in one of these states. Each one that is over it
// gives only once.
func (c *computer) line(t testing.TB, session string, states ...string) Copy {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		list := c.lines(session)
		if n := len(list) - 1; n >= 0 && slices.Contains(states, list[n].State) && !c.over[session+list[n].ID+list[n].State] {
			c.over[session+list[n].ID+list[n].State] = list[n].State != copyAsks
			return list[n]
		}
		if time.Now().After(end) {
			t.Fatalf("no copy is %v: %+v", states, list)
		}
	}
}
