package remote

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/rdphelper"
	"proidentity/remote/scan"
	"proidentity/remote/text"
)

const (
	askFrom     = 1 << 30   // so much from a device only after the person has said yes
	mostDragged = 100 << 20 // Explorer waits for it, and Finder shows nothing meanwhile
	tellEvery   = 150 * time.Millisecond
	keptCopies  = 50 // lines of a list
	leaveTime   = time.Second
)

// Copy is one line in the list of what is copied. The page shows it as it is: every name in it can be
// read by a person.
type Copy struct {
	ID     string   `json:"id"`
	To     bool     `json:"to"`     // to the device
	Names  []string `json:"names"`  // the first ones of what the person has chosen
	More   int      `json:"more"`   // and so many others
	Folder string   `json:"folder"` // where they go. "": into the clipboard, or to where somebody works on a PC
	Path   string   `json:"path"`   // the present file
	Files  uint32   `json:"files"`
	Of     uint32   `json:"of"`
	Bytes  uint64   `json:"bytes"`
	Total  uint64   `json:"total"`
	Left   uint32   `json:"left"` // so many are left out: links, and names that not every system takes
	State  string   `json:"state"`
	Same   []string `json:"same"`   // with "asks": these files there would be replaced. None: it is only a lot
	Waits  uint64   `json:"waits"`  // so many bytes of earlier copies lie in our own folder, if this one goes there, too
	How    string   `json:"how"`    // with "done" on a PC: files.Pasted or files.Ready. From a device: howDragged, howHeld, or ""
	Why    string   `json:"why"`    // with "stopped": files.Why…
	Detail string   `json:"detail"` // the name that it is about, or something for support
	Again  bool     `json:"again"`  // with "stopped": it can go on where it was

	// What a scanner does with the files, while the copy waits or runs: checkWaits, checkRuns or checkPassword. "": nothing now.
	Check   string  `json:"check"`
	Checked uint64  `json:"checked"` // so many bytes of Total
	Locked  string  `json:"locked"`  // with checkPassword: the file. CopyPassword answers
	Tries   uint32  `json:"tries"`   // and so often somebody may try
	Scan    string  `json:"scan"`    // afterwards: scan.Clean, scan.Threat or scan.Unchecked. "": there is no scanner, so nobody has looked
	Found   []Found `json:"found"`   // those that aren't clean, a threat first
	Others  int     `json:"others"`  // and so many more
	Makers  []Maker `json:"makers"`  // of the programs among the chosen files
}

const (
	copyWaits   = "waits" // another one is running, or the other side is getting ready
	copyRuns    = "runs"
	copyAsks    = "asks"
	copyDone    = "done"
	copyStopped = "stopped"
)

// copier copies the files of one session: files.App, or rdphelper.Clipboard for a Remote Desktop.
type copier interface {
	Put(ctx context.Context, k files.Copy, p files.Put, from files.Source) (how string, err error)
	Get(ctx context.Context, k files.Copy, paths []string, ask func(files.Offer, []string) (files.Place, error)) error
	Close()
}

// copies are those of one tab of the page. When its session has ended, the next one goes on with them.
type copies struct {
	s    *Service
	app  copier
	x    *session
	gone context.Context // ends with the session

	mu      sync.Mutex
	session string // as the page calls it
	list    []*job
	waits   bool // the page hears of it in a moment
}

// job is one copy with all that it needs to go on later, too.
type job struct {
	Copy
	in      *copies
	key     text.ID
	put     files.Put // to the device
	paths   []string  // to the device: here. From it: there, or none for the clipboard of a PC
	folders []bool    // from a Linux server: which of them are folders
	place   string    // from the device: the folder here
	own     bool      // place is one of our own, only for this copy
	offer   []string  // what the clipboard of a PC had
	most    uint64    // more isn't copied, if it isn't 0
	agreed  uint64    // the person has said yes to so much. Going on doesn't ask again
	then    func(paths []string) error
	was     uint32 // for these see intoClipboard
	turn    int
	came    []string
	answer  chan bool
	cancel  context.CancelFunc
	over    chan struct{} // closed when nothing of it runs any more

	desktop bool      // a Remote Desktop: it never goes on where it was
	press   chan bool // hears first whether Ctrl+V has to be pressed there now (files.Copy.Offered)

	does    func(ctx context.Context, j *job) error // instead of a copier: files of a page
	scan    *scan.Carrier                           // for these see scan.go
	asking  chan struct{}
	answers chan string
	said    string            // the last password
	tried   map[string]string // the last one of each file

	offered chan error // hears once whether anything comes. Before that the list doesn't show it
	ended   chan error // hears how it has ended
	hidden  bool
}

// called is with the lock of the list, once it has the job.
func (j *job) called(names []string) {
	j.Names, j.More = nil, 0
	for _, n := range names {
		j.name(filepath.Base(n))
	}
}

func (j *job) name(n string) {
	if len(j.Names) < 3 {
		j.Names = append(j.Names, escaped(n))
	} else {
		j.More++
	}
}

// waiting: it arrives in a folder of its own, so it keeps its names.
func (j *job) waiting(s *Service) {
	j.key, j.own = papers.NewID(), true
	j.place = filepath.Join(s.waitingRoom(), j.key.String())
}

// takeOver gives the list of a session that has ended to the next one in the same tab, at once: if that
// one fails, too, the one after it still finds the list. Called with the lock of the sessions.
func (s *Service) takeOver(before, name string) {
	for _, c := range s.copies {
		c.mu.Lock()
		if c.session == before && c.gone.Err() != nil {
			c.session = name
		}
		c.mu.Unlock()
	}
}

// copiesOf gives a session its list: a new one, or the one that it has taken over. app belongs to the
// session, gone ends with it.
func (s *Service) copiesOf(x *session, gone context.Context, app copier) *copies {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	for _, c := range s.copies {
		c.mu.Lock()
		if c.session == x.name {
			c.app, c.gone, c.x = app, gone, x
			c.tell()
			c.mu.Unlock()
			return c
		}
		c.mu.Unlock()
	}
	c := &copies{s: s, app: app, gone: gone, x: x, session: x.name}
	s.copies = append(s.copies, c)
	return c
}

// tell is called with the lock.
func (c *copies) tell() {
	if c.waits {
		return
	}
	c.waits = true
	time.AfterFunc(tellEvery, func() {
		c.mu.Lock()
		c.waits = false
		out := struct {
			Session string `json:"session"`
			Copies  []Copy `json:"copies"`
		}{c.session, []Copy{}}
		for _, j := range c.list {
			if !j.hidden {
				out.Copies = append(out.Copies, j.Copy)
			}
		}
		c.mu.Unlock()
		c.s.host.Tell("remote.copies", out)
	})
}

func (j *job) set(f func(*Copy)) {
	j.in.mu.Lock()
	defer j.in.mu.Unlock()
	f(&j.Copy)
	j.in.tell()
}

func (c *copies) begin(j *job) {
	c.mu.Lock()
	defer c.mu.Unlock()
	j.in, j.ID, j.hidden = c, papers.NewID().String(), j.offered != nil
	if j.key == (text.ID{}) {
		j.key = papers.NewID()
	}
	if c.list = append(c.list, j); len(c.list) > keptCopies {
		if i := slices.IndexFunc(c.list, func(j *job) bool { return j.State == copyDone || j.State == copyStopped && !j.Again }); i >= 0 {
			c.list = slices.Delete(c.list, i, i+1)
		}
	}
	c.run(j)
}

// run is called with the lock, also to go on.
func (c *copies) run(j *job) {
	ctx, cancel := context.WithCancel(context.Background())
	app, gone := c.app, c.gone
	j.State, j.Why, j.Detail, j.Again, j.Same = copyWaits, "", "", false, nil
	j.cancel, j.answer, j.over, j.asking = cancel, make(chan bool), make(chan struct{}), make(chan struct{}, 1)
	c.tell()
	go func() {
		defer cancel()
		var err error
		if j.does != nil {
			err = j.does(ctx, j)
		} else if j.To {
			err = j.send(ctx, gone, app)
		} else {
			err = j.fetch(ctx, gone, app)
		}
		j.checked()
		j.end(err, ctx.Err() != nil)
	}()
}

// end notes how it has ended. cancelled: by the person here, so nobody has to be told.
func (j *job) end(err error, cancelled bool) {
	stop, _ := errors.AsType[*files.Stop](err)
	if err != nil && stop == nil {
		stop = &files.Stop{Why: files.WhyError, Detail: err.Error()}
	}
	j.in.mu.Lock()
	switch {
	case stop == nil && j.How == files.Some:
		j.State, j.Path = copyDone, ""
	case stop == nil:
		j.State, j.Path, j.Files, j.Bytes = copyDone, "", j.Of, j.Total
	case cancelled || j.hidden || stop.Why == whyTooLarge || errors.Is(err, rdphelper.ErrReplaced):
		j.in.list = slices.DeleteFunc(j.in.list, func(o *job) bool { return o == j })
	default:
		j.State, j.Why, j.Detail = copyStopped, stop.Why, escaped(stop.Detail)
		if j.Again = stop.Why == files.WhyBroken || stop.Why == files.WhyPaused; j.Again && j.offer != nil {
			j.Again, j.Why = false, whyCopyAgain
		} else if j.desktop && stop.Why == files.WhyCancelled { // in Explorer, by the same person
			j.Why = whyOwn
		}
	}
	j.in.tell()
	j.in.mu.Unlock()
	for _, c := range []chan error{j.offered, j.ended} {
		if c != nil {
			select {
			case c <- err:
			default: // it has heard already that something comes
			}
		}
	}
	close(j.over)
}

// ask waits for the person. same are files that would be replaced.
func (j *job) ask(ctx, gone context.Context, same []string) error {
	var shown []string
	for _, n := range same {
		shown = append(shown, escaped(n))
	}
	j.set(func(c *Copy) { c.State, c.Same = copyAsks, shown })
	defer j.set(func(c *Copy) { c.State, c.Same = copyWaits, nil })
	select {
	case yes := <-j.answer:
		if yes {
			return nil
		}
		j.cancel()
	case <-gone.Done():
		return &files.Stop{Why: files.WhyBroken}
	case <-ctx.Done():
	}
	return &files.Stop{Why: files.WhyCancelled}
}

func (j *job) progress(p files.Progress) {
	j.set(func(c *Copy) {
		c.State, c.Path, c.Files, c.Of, c.Bytes, c.Total = copyRuns, p.Path, p.Files, p.Of, p.Bytes, p.Total
		if p.Ready {
			c.State, c.How = copyWaits, files.Ready
		} else if c.How == files.Ready {
			c.How = ""
		}
	})
}

// listed notes what of the chosen files goes along.
type listed struct {
	files.Source
	names []string
	folds map[string]bool // which of them are folders
	left  uint32
}

func (l *listed) List(ctx context.Context) ([]string, []files.Item, uint32, error) {
	names, all, left, err := l.Source.List(ctx)
	l.names, l.left, l.folds = names, left, map[string]bool{}
	for _, i := range all {
		l.folds[i.Path] = i.Folder
	}
	return names, all, left, err
}

func (j *job) send(ctx, gone context.Context, app copier) error {
	chosen, err := files.Choose(j.paths)
	if err != nil {
		return err
	}
	defer chosen.Close()
	from, put := &listed{Source: chosen}, j.put
	pressed := func(now bool) {
		select {
		case j.press <- now:
		default:
		}
	}
	for {
		j.madeBy(j.paths)
		how, err := app.Put(ctx, files.Copy{Key: j.key, Tell: j.progress, Offered: pressed, Scan: j.carrier}, put, from)
		j.set(func(c *Copy) { c.How, c.Left = how, from.left })
		if err == nil && j.then != nil {
			err = j.then(nil)
		}
		stop, ok := errors.AsType[*files.Stop](err)
		if !ok || stop.Why != files.WhyExists || put.Where == "" {
			return err
		}
		// The yes counts for the names in the question. If there is another one by then, the device says so again.
		same, e := from.same(ctx, app, put.Where)
		if e != nil || bytes.Equal(files.Pack(same), put.Replace) {
			return cmp.Or(e, err)
		}
		if err := j.ask(ctx, gone, same); err != nil {
			return err
		}
		put.Replace = files.Pack(same)
	}
}

// same are the files there that would be replaced: all of them. A folder is never replaced.
func (l *listed) same(ctx context.Context, app copier, where string) (same []string, err error) {
	_, there, err := app.(folders).Look(ctx, where)
	if err != nil {
		return nil, err
	}
	for _, e := range there {
		if slices.Contains(l.names, e.Name) {
			if e.Kind != files.AFile || l.folds[e.Name] {
				return nil, &files.Stop{Why: files.WhyExists, Detail: e.Name}
			}
			same = append(same, e.Name)
		}
	}
	if len(same) == 0 { // it has just gone, or this device says one thing and then another
		return nil, &files.Stop{Why: files.WhyExists}
	}
	return same, nil
}

func (j *job) fetch(ctx, gone context.Context, app copier) error {
	var place *files.Arriving
	err := app.Get(ctx, files.Copy{Key: j.key, Tell: j.progress, Scan: j.carrier}, j.paths, func(o files.Offer, names []string) (files.Place, error) {
		waits := uint64(0)
		if j.own && j.most == 0 {
			waits = files.Tidy(j.in.s.waitingRoom())
		}
		j.set(func(c *Copy) {
			if j.hidden = false; len(j.paths) == 0 {
				if j.called(names); !j.desktop {
					j.goOn(names)
				}
			}
			c.Of, c.Total, c.Left, c.Waits = o.Files, o.Bytes, o.Left, waits
		})
		if j.offered != nil {
			select {
			case j.offered <- nil:
			default: // it goes on, and nobody waits
			}
		}
		if j.most > 0 && o.Bytes > j.most {
			return nil, &files.Stop{Why: whyTooLarge}
		}
		if o.Bytes+waits >= askFrom && o.Bytes != j.agreed {
			if err := j.ask(ctx, gone, nil); err != nil {
				return nil, err
			}
			j.agreed = o.Bytes
		}
		if j.own {
			if err := os.MkdirAll(j.place, 0o700); err != nil {
				return nil, err
			}
		}
		a, err := files.Arrive(j.place, j.key)
		if err != nil {
			return nil, err
		}
		a.Shut = j.in.x.check.Rule() != scan.Free
		place = a
		return a, nil
	})
	if err == nil {
		j.set(func(*Copy) { j.called(place.Released) }) // a name that was taken here has become another one
		j.madeBy(place.Released)
		if j.then != nil {
			err = j.then(place.Released)
		}
	}
	return err
}

// goOn takes over what has come of the same files in an earlier try. A PC gives out only what somebody
// has just copied there, so a copy from it goes on with a new Ctrl+C and not by itself. Called with the
// lock.
func (j *job) goOn(names []string) {
	j.offer = names
	if i := slices.IndexFunc(j.in.list, func(o *job) bool {
		return o.State == copyStopped && o.Why == whyCopyAgain && slices.Equal(o.offer, names)
	}); i >= 0 {
		o := j.in.list[i]
		j.key, j.place, j.agreed = o.key, o.place, o.agreed
		j.in.list = slices.Delete(j.in.list, i, i+1)
	}
}

// discard deletes what has come of a copy that nobody goes on with.
func (j *job) discard() {
	if !j.To && (j.Again || j.Why == whyCopyAgain) {
		if a, err := files.Arrive(j.place, j.key); err == nil {
			a.Discard()
			_ = a.Close()
		}
	}
}

// CopyDo is what the person does with a line of the list: "yes" or "no" to the question, "cancel",
// "again" to go on, "remove" the line, "clipboard" to put its files there after all (howHeld), and "show" the
// folder in which the files are.
func (s *Service) CopyDo(id, do string) error {
	c, j := s.job(id)
	if j == nil {
		return nil // it has just gone
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.do(j, do)
}

func (s *Service) job(id string) (*copies, *job) {
	s.sessionsMu.Lock()
	all := slices.Clone(s.copies)
	s.sessionsMu.Unlock()
	for _, c := range all {
		c.mu.Lock()
		i := slices.IndexFunc(c.list, func(j *job) bool { return j.ID == id })
		if i >= 0 {
			defer c.mu.Unlock()
			return c, c.list[i]
		}
		c.mu.Unlock()
	}
	return nil, nil
}

// do is called with the lock.
func (c *copies) do(j *job, what string) error {
	switch what {
	case "yes", "no":
		if j.State != copyAsks {
			return nil
		}
		answer := j.answer
		c.mu.Unlock()
		defer c.mu.Lock()
		select {
		case answer <- what == "yes":
		case <-j.over:
		}
	case "cancel":
		j.cancel()
	case "again":
		if c.gone.Err() != nil {
			return errNoSession
		}
		if j.State == copyStopped && j.Again {
			c.run(j)
		}
	case "remove":
		if j.State == copyDone || j.State == copyStopped {
			c.list = slices.DeleteFunc(c.list, func(o *job) bool { return o == j })
			c.tell()
			go j.discard()
		}
	case "clipboard":
		if j.State == copyDone && j.How == howHeld {
			c.mu.Unlock()
			defer c.mu.Lock()
			return c.s.putIntoClipboard(j, true)
		}
	case "show":
		if j.State == copyDone && !j.To && !j.own {
			return c.s.host.ShowFolder(j.place)
		}
	default:
		return problem(codeRequest, nil)
	}
	return nil
}

// leave cancels all that runs, before the person ends the session: then the device deletes its part,
// too.
func (c *copies) leave() {
	c.mu.Lock()
	var over []chan struct{}
	for _, j := range c.list {
		if j.State != copyDone && j.State != copyStopped {
			j.cancel()
			over = append(over, j.over)
		}
	}
	c.mu.Unlock()
	limit := time.After(leaveTime)
	for _, o := range over {
		select {
		case <-o:
		case <-limit:
			return
		}
	}
}

// Forget ends a session, if it still runs, and drops its list: its tab was closed.
func (s *Service) Forget(id string) error {
	err := s.Close(id)
	s.forgetCopies(func(c *copies) bool { c.mu.Lock(); defer c.mu.Unlock(); return c.session == id })
	return err
}

func (s *Service) forgetCopies(which func(*copies) bool) {
	var gone []*copies
	s.sessionsMu.Lock()
	s.copies = slices.DeleteFunc(s.copies, func(c *copies) bool {
		if !which(c) {
			return false
		}
		gone = append(gone, c)
		return true
	})
	s.sessionsMu.Unlock()
	for _, c := range gone {
		c.leave()
		c.mu.Lock()
		for _, j := range c.list {
			j.discard()
		}
		c.mu.Unlock()
	}
}
