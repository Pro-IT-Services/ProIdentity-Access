package remote

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/text"
)

// This file is the folders of a device, beside its terminal, its screen or its Remote Desktop, and what somebody can copy.
// copies.go has the copies themselves.
//
// The page gets names of a device only escaped, and says which one it means by its number in the
// folder that it shows. It never names a file of this computer: those the person has dropped, chosen
// in the system's own dialog or put into the clipboard, and the page only says where they go.

const (
	lookTime   = 30 * time.Second
	changeTime = 5 * time.Minute // deleting a large folder
	keptLists  = 8               // folders of a session that the page may still show, for example below a question

	// Beside the words in package files, all with fileCode before them.
	fileCode    = "file-"
	whyNoTo     = "no-to"     // no right to copy to the device
	whyNoFrom   = "no-from"   // and from it
	whyTooLarge = "too-large" // to drag it out
	// A copy from a PC has broken off. When somebody copies the same there again, it goes on.
	whyCopyAgain = "copy-again"

	howDragged = "dragged" // out of the window: it lies where the person has let it go. Files of a page, too: there is nothing left to do
	howHeld    = "held"    // it is here, but the person has copied something else since. It gets into the clipboard with "clipboard"
	whyOwn     = "own"     // the person here has cancelled it, in Explorer there
	whyOld     = "old"     // the page shows a folder that nobody remembers any more
)

// fileProblem is an error of package files for the page.
func fileProblem(err error) error {
	if s, ok := errors.AsType[*files.Stop](err); ok {
		return &Problem{fileCode + s.Why, escaped(s.Detail)}
	}
	if err == nil {
		return nil
	}
	return problem(fileCode+files.WhyError, err)
}

// escaped shows a name as it is, unless it has something in it that nobody can see.
func escaped(name string) string {
	if q := strconv.Quote(name); strings.ContainsFunc(name, func(r rune) bool { return !strconv.IsPrint(r) }) || strings.Contains(q, `\x`) {
		return q[1 : len(q)-1]
	}
	return name
}

// At is a place on a device, by a folder that the page shows. Paths of Windows look as on Linux (files.OnWindows).
type At struct {
	List  int    `json:"list"`  // Folder.Number. 0: the person's own folder
	Entry int    `json:"entry"` // in it. -1: the folder itself
	Up    int    `json:"up"`    // so many folders above it
	Path  string `json:"path"`  // as the person has typed it, on a PC also as Windows writes it. Then only List counts beside it
}

// Folder is what the page shows of one.
type Folder struct {
	Number  int      `json:"number"`
	Parts   []string `json:"parts"` // of its path
	Entries []Entry  `json:"entries"`
	Full    bool     `json:"full"` // there is more in it than can be shown
}

// Entry is one line. Its number is its place in Folder.Entries.
type Entry struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // "file", "folder", "link", "other"
	Size uint64 `json:"size"`
	Time uint64 `json:"time"` // Unix seconds
	Mode string `json:"mode"` // rwxr-xr-x
	OK   bool   `json:"ok"`   // can be copied. Not: a link, or a name that not every system takes
}

// folder is the same in Go, with the names as they are.
type folder struct {
	number  int
	path    string
	entries []files.Entry
}

var entryKinds = map[uint32]string{files.AFile: "file", files.AFolder: "folder", files.ALink: "link"}

// withFiles gives a session what it needs for copying, if the person has approved that. Without it
// nothing about files may come from the device. The result is called when the session is over.
func (s *Service) withFiles(x *session, of func() copier) (over func()) {
	if len(x.abilities) == 0 {
		return func() {}
	}
	app := of()
	gone, end := context.WithCancel(x.ended)
	x.copies.Store(s.copiesOf(x, gone, app))
	return func() {
		end()
		app.Close()
	}
}

// canCopy is with, for a session that may copy to or from the device.
func (s *Service) canCopy(id string, abilities ...string) (*session, *copies, error) {
	x := s.session(id)
	if x == nil {
		return nil, nil, errNoSession
	}
	c := x.copies.Load()
	if c == nil || !slices.ContainsFunc(abilities, func(a string) bool { return slices.Contains(x.abilities, a) }) {
		return nil, nil, &Problem{fileCode + map[bool]string{true: whyNoTo, false: whyNoFrom}[abilities[0] == text.AbilityCopyTo], ""}
	}
	return x, c, nil
}

// folders are what somebody can look at and change: files.App.
type folders interface {
	Look(ctx context.Context, there string) (full string, all []files.Entry, err error)
	Change(ctx context.Context, c files.Change) error
}

// folders is with, for a session that shows folders.
func (s *Service) folders(id string, abilities ...string) (*session, folders, error) {
	x, c, err := s.canCopy(id, abilities...)
	if err != nil {
		return nil, nil, err
	}
	app, ok := c.app.(folders)
	if !ok || !x.folders.Load() {
		return nil, nil, problem(codeRequest, nil)
	}
	return x, app, nil
}

// folderOf gives a list that the page shows or has just shown.
func (x *session) folderOf(number int) (folder, error) {
	x.listsMu.Lock()
	defer x.listsMu.Unlock()
	if i := slices.IndexFunc(x.lists, func(f folder) bool { return f.number == number }); i >= 0 {
		return x.lists[i], nil
	}
	return folder{}, &Problem{fileCode + whyOld, ""}
}

// chosen gives the entries with these numbers, each once.
func (f folder) chosen(numbers []int) (list []files.Entry, err error) {
	for i, n := range numbers {
		if n < 0 || n >= len(f.entries) || slices.Contains(numbers[:i], n) {
			return nil, &Problem{fileCode + whyOld, ""}
		}
		list = append(list, f.entries[n])
	}
	if len(list) == 0 {
		return nil, &Problem{fileCode + files.WhyNothing, ""}
	}
	return list, nil
}

func (f folder) pathOf(e files.Entry) string { return strings.TrimSuffix(f.path, "/") + "/" + e.Name }

func (x *session) path(at At) (string, error) {
	if at.List == 0 && at.Path == "" {
		return "", nil
	}
	f := folder{path: "/"}
	if at.List != 0 {
		var err error
		if f, err = x.folderOf(at.List); err != nil {
			return "", err
		}
	}
	p := f.path
	typed := at.Path
	if ofScreen(x.kind) {
		typed = files.TypedOnWindows(typed)
	}
	switch {
	case path.IsAbs(typed):
		p = path.Clean(typed)
	case at.Path != "":
		p = path.Join(p, typed)
	case at.Entry >= 0:
		list, err := f.chosen([]int{at.Entry})
		if err != nil {
			return "", err
		}
		p = f.pathOf(list[0])
	default:
		for range min(at.Up, 1000) {
			p = path.Dir(p)
		}
	}
	if err := files.CheckThere(p); err != nil {
		return "", &Problem{fileCode + files.WhyNotFound, escaped(p)}
	}
	return p, nil
}

// Folder looks into one.
func (s *Service) Folder(id string, at At) (Folder, error) {
	x, app, err := s.folders(id, text.AbilityCopyTo, text.AbilityCopyFrom)
	if err != nil {
		return Folder{}, err
	}
	p, err := x.path(at)
	if err != nil {
		return Folder{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookTime)
	defer cancel()
	full, all, err := app.Look(ctx, p)
	if err != nil {
		return Folder{}, fileProblem(err)
	}
	f, out := folder{path: full}, Folder{Parts: []string{}, Entries: []Entry{}, Full: len(all) == files.MaxShown}
	for _, e := range all {
		if !strings.ContainsAny(e.Name, "/\x00") && e.Name != "" && e.Name != "." && e.Name != ".." { // others are no names
			f.entries = append(f.entries, e)
		}
	}
	isFile := func(e files.Entry) int {
		if e.Kind == files.AFolder {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(f.entries, func(a, b files.Entry) int {
		return cmp.Or(isFile(a)-isFile(b), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name))
	})
	for _, e := range f.entries {
		out.Entries = append(out.Entries, Entry{escaped(e.Name), cmp.Or(entryKinds[e.Kind], "other"), e.Size, min(e.Time, 1<<40), fs.FileMode(e.Mode & 0o777).String()[1:], e.Kind <= files.AFolder && files.CheckName(e.Name) == nil})
	}
	for part := range strings.SplitSeq(strings.Trim(full, "/"), "/") {
		if part != "" {
			out.Parts = append(out.Parts, escaped(part))
		}
	}
	x.listsMu.Lock()
	defer x.listsMu.Unlock()
	x.listed++
	f.number, out.Number = x.listed, x.listed
	x.lists = append(x.lists[max(0, len(x.lists)-keptLists+1):], f)
	return out, nil
}

func (s *Service) changeFiles(id string, list int, entries []int, do uint32, name string) error {
	x, app, err := s.folders(id, text.AbilityCopyTo)
	if err != nil {
		return err
	}
	f, err := x.folderOf(list)
	if err != nil {
		return err
	}
	if do == files.NewFolder || do == files.Rename {
		if err := files.CheckName(name); err != nil {
			return fileProblem(err)
		}
	}
	paths := []string{f.path}
	if do != files.NewFolder {
		all, err := f.chosen(entries)
		if err != nil {
			return err
		}
		paths = nil
		for _, e := range all {
			paths = append(paths, f.pathOf(e))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), changeTime)
	defer cancel()
	for _, p := range paths {
		if err := app.Change(ctx, files.Change{Do: do, Path: p, Name: name}); err != nil {
			return fileProblem(err)
		}
	}
	return nil
}

func (s *Service) NewFolder(id string, list int, name string) error {
	return s.changeFiles(id, list, nil, files.NewFolder, name)
}

func (s *Service) Rename(id string, list, entry int, name string) error {
	return s.changeFiles(id, list, []int{entry}, files.Rename, name)
}

// Delete is called after the person has said yes to exactly these. On a PC they go into the recycle bin, and where there is none (file-no-bin) nothing
// happens before a second yes: forGood.
func (s *Service) Delete(id string, list int, entries []int, forGood bool) error {
	if forGood {
		return s.changeFiles(id, list, entries, files.DeleteForGood, "")
	}
	return s.changeFiles(id, list, entries, files.Delete, "")
}

// Dropped notes files that the person has dropped on the window. The page can't call it: it isn't a
// method. Put takes them with "dropped", once.
func Dropped(s *Service, paths []string) {
	s.sessionsMu.Lock()
	s.dropped = paths
	s.sessionsMu.Unlock()
	s.host.Tell("remote.dropped", len(paths))
}

// Clipboard is this computer's, for files.
type Clipboard interface {
	// Number changes whenever there is something new, also a text. Nobody looks at what it is.
	Number() uint32
	// Files gives what lies there, and its number. Only when the person pastes: macOS may ask him about it.
	Files() (paths []string, number uint32)
	// SetFiles asks over with the number of what lies there now. If that says no, nothing is changed, and
	// number is 0.
	SetFiles(paths []string, over func(number uint32) bool) (number uint32, err error)
}

// ClipboardNumber tells the page whether there is something new, without anybody reading it.
func (s *Service) ClipboardNumber() uint32 { return s.host.Clipboard.Number() }

// clip is what this app has put into the clipboard last.
type clip struct {
	sync.Mutex
	number uint32
	turn   int // of the Ctrl+C for which it was
	turns  int
}

// Where is a place on the device: a folder of a Linux server, or on a PC the program that is used
// there now.
type Where struct {
	At
	Drop    bool   `json:"drop"` // on a PC: at this point. Otherwise as with Ctrl+V
	Monitor uint32 `json:"monitor"`
	X       uint32 `json:"x"`
	Y       uint32 `json:"y"`
}

const (
	putNone  = "none"  // there are no files in the clipboard, or nobody has chosen any
	putThere = "there" // they lie in the clipboard of the PC already: Ctrl+V there is enough
	putPress = "press" // in a Remote Desktop: Windows has taken the offer, and Ctrl+V has to be pressed there now
)

// Put begins to copy to the device. from is "dropped", "clipboard", "files" or "folder": the last two
// ask with the system's own dialog. The answer is "" or one of the words above.
func (s *Service) Put(id, from string, to Where) (string, error) {
	var paths []string
	var number uint32
	if from == "clipboard" {
		if paths, number = s.host.Clipboard.Files(); len(paths) == 0 {
			return putNone, nil // then it is about a text
		}
		if x := s.session(id); x != nil && ofScreen(x.kind) && to.List == 0 && number == x.level.Load() {
			return putThere, nil
		}
	}
	x, c, err := s.canCopy(id, text.AbilityCopyTo)
	if err != nil {
		return "", err
	}
	var put files.Put
	pastes := ofScreen(x.kind) && to.List == 0 // not into a folder that the page shows
	if pastes {
		put.Drop, put.Monitor, put.X, put.Y = to.Drop, to.Monitor, to.X, to.Y
	} else if put.Where, err = x.path(to.At); err != nil {
		return "", err
	} else if put.Where == "" {
		return "", &Problem{fileCode + whyOld, ""}
	}
	switch from {
	case "clipboard":
	case "dropped":
		s.sessionsMu.Lock()
		paths, s.dropped = s.dropped, nil
		s.sessionsMu.Unlock()
	case "files":
		paths, err = s.host.ChooseFiles()
	case "folder":
		var one string
		if one, err = s.host.ChooseFolder(); one != "" {
			paths = []string{one}
		}
	default:
		err = problem(codeRequest, nil)
	}
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return putNone, nil
	}
	j := &job{Copy: Copy{To: true, Folder: escaped(put.Where)}, put: put, paths: paths}
	j.called(paths)
	if pastes && x.kind == text.SessionDesktop {
		x.level.Store(0) // Windows takes each offer once, so Ctrl+V offers them again
		acted := x.acted.Load()
		j.desktop, j.press = true, make(chan bool, 1)
		c.begin(j)
		select {
		case now := <-j.press:
			if now && x.acted.Load() == acted { // a scanner may have looked at them for a while, and somebody has gone on working
				return putPress, nil
			}
		case <-j.over:
		}
		return "", nil // the list says the rest
	}
	if pastes { // what was dropped lies in the clipboard there, too: then number is 0, and Ctrl+V copies ours again
		j.then = func([]string) error { x.level.Store(number); return nil }
	}
	c.begin(j)
	return "", nil
}

// Get begins to copy these entries from a Linux server: into the folder that the person has chosen
// (Place), or into the clipboard here.
func (s *Service) Get(id string, list int, entries []int, clipboard bool) error {
	x, c, err := s.canCopy(id, text.AbilityCopyFrom)
	if err != nil {
		return err
	}
	j, err := x.wanted(list, entries)
	if err != nil {
		return err
	}
	if clipboard {
		s.intoClipboard(j, s.host.Clipboard.Number())
	} else {
		j.place, j.Folder = s.Place(), s.Place()
	}
	c.begin(j)
	return nil
}

func (x *session) wanted(list int, entries []int) (*job, error) {
	f, err := x.folderOf(list)
	if err != nil {
		return nil, err
	}
	all, err := f.chosen(entries)
	if err != nil {
		return nil, err
	}
	j := &job{}
	for _, e := range all {
		if err := files.CheckName(e.Name); err != nil {
			return nil, fileProblem(err)
		}
		j.paths, j.folders = append(j.paths, f.pathOf(e)), append(j.folders, e.Kind == files.AFolder)
		j.name(e.Name)
	}
	return j, nil
}

// intoClipboard: its files go into the clipboard here. was is the number of what lay there when the person
// has pressed Ctrl+C.
func (s *Service) intoClipboard(j *job, was uint32) {
	j.waiting(s)
	s.clip.Lock()
	defer s.clip.Unlock()
	s.clip.turns++
	j.was, j.turn = was, s.clip.turns
	j.then = func(paths []string) error {
		j.came = paths
		return s.putIntoClipboard(j, false)
	}
}

// putIntoClipboard does nothing if the person has copied something else since. Only what this app has put
// there for an earlier Ctrl+C may go. Otherwise a slow or hacked device could exchange what the person pastes
// next. anyway: the person wants it.
func (s *Service) putIntoClipboard(j *job, anyway bool) error {
	if _, err := os.Lstat(j.came[0]); err != nil { // the button is still there, but files.Tidy has been there, too
		return &Problem{fileCode + files.WhyNotFound, ""}
	}
	c := &s.clip
	c.Lock()
	defer c.Unlock()
	number, err := s.host.Clipboard.SetFiles(j.came, func(now uint32) bool {
		return anyway || now == j.was || now == c.number && c.turn < j.turn
	})
	if err != nil {
		return fileProblem(err)
	}
	how := howHeld
	if number != 0 {
		if anyway {
			c.turns++
			j.turn = c.turns
		}
		how, c.number, c.turn = "", number, j.turn
		if len(j.paths) == 0 { // the PC's own has them, too
			j.in.x.level.Store(number)
		}
	}
	j.set(func(c *Copy) { c.How = how })
	return nil
}

// Take gets the files that Ctrl+C has just put into the clipboard of a PC, and puts them into the one
// here. It returns when it is clear whether there are any.
func (s *Service) Take(id string) error {
	x, c, err := s.canCopy(id, text.AbilityCopyFrom)
	if err != nil {
		return err
	}
	j := &job{desktop: x.kind == text.SessionDesktop, offered: make(chan error, 1)}
	s.intoClipboard(j, x.copying.number.Load())
	c.begin(j)
	return fileProblem(<-j.offered)
}

// Drag lets the person drag these entries out of the window, for example into Explorer or Finder. The button of
// the mouse is down now. They are copied when it is let go.
func (s *Service) Drag(id string, list int, entries []int) error {
	x, c, err := s.canCopy(id, text.AbilityCopyFrom)
	if err != nil {
		return err
	}
	j, err := x.wanted(list, entries)
	if err != nil {
		return err
	}
	j.waiting(s)
	j.most, j.How = mostDragged, howDragged
	var paths []string
	for i, p := range j.paths {
		p = filepath.Join(j.place, path.Base(p))
		if runtime.GOOS == "darwin" && j.folders[i] {
			p += "/" // see explorer.Drag
		}
		paths = append(paths, p)
	}
	return fileProblem(s.host.Drag(paths, func() error {
		j.ended = make(chan error, 1)
		c.begin(j)
		return <-j.ended
	}))
}

// Place is the folder in which files from devices arrive.
func (s *Service) Place() string {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	return cmp.Or(s.place, s.host.Downloads)
}

// ChoosePlace lets the person choose another one, until the app ends.
func (s *Service) ChoosePlace() (string, error) {
	p, err := s.host.ChooseFolder()
	if err != nil || p == "" {
		return s.Place(), err
	}
	s.sessionsMu.Lock()
	s.place = p
	s.sessionsMu.Unlock()
	return p, nil
}

// waitingRoom is our own folder, in which files wait that lie in the clipboard or are dragged. They go when the
// person signs out, and with a later copy (files.Tidy). What is there from an earlier run goes first: the app
// never runs twice.
func (s *Service) waitingRoom() string {
	p := filepath.Join(s.host.Local, "Copied")
	s.emptied.Do(func() { _, _ = os.RemoveAll(p), os.RemoveAll(s.pages()) })
	return p
}

// pages is where the browsers for web pages have their folders, each its own. They go with the window. What an
// earlier run has left goes with the first look at the server.
func (s *Service) pages() string { return filepath.Join(s.host.Local, "Pages") }
