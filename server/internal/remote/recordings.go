//go:build linux

package remote

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"proidentity/internal/remote/host"
	"proidentity/internal/remote/store"
	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// recordings are the pieces that the devices send, in Control's state folder. They are encrypted,
// and nobody here can open them: the first half of each key is locked with the recordings key, which
// lies only in the apps of those who see recordings, behind their security keys. The
// server's half lies in a folder of its own, so that it can be deleted first and backed up apart.
type recordings struct {
	folder string
	mu     sync.Mutex
	all    map[text.ID]*stored
	full   map[text.ID]bool // the last piece of this device had no space

	clearing sync.Mutex        // while makeRoom deletes. Before mu
	cleared  map[text.ID]int64 // deleted for space: when they began. For 90 days, so that nobody takes them for missing
	told     time.Time         // when an alert about it was last due
}

// stored is one recording. Its file .json names how much of the file .pieces counts. Whatever a
// crash has left behind that is written over.
type stored struct {
	mu sync.Mutex // while its files change
	about
}

type about struct {
	papers.Recording
	Person string `json:"person"`
	Ended  bool   `json:"ended"` // the signed end is there
	Got    int64  `json:"got"`   // when the last piece came
	Noted  bool   `json:"noted"` // the log says that the end is missing
	Index  int64  `json:"index"` // so much of the file .index counts
}

// minFree always stays free on the server's disk (D52). When a piece would go below that, the oldest finished recordings go until
// enoughFree is free. Only if there are none left the devices keep their pieces.
var (
	minFree    int64 = 15 << 30
	enoughFree int64 = 16 << 30
	aside      int64 = 2 << 30 // so much more has to be free for a device that has more than half of all recordings
)

const fileCleared = "cleared"

// refusal is an error with the answer for the app or the device.
type refusal struct {
	status int
	code   string
	why    string
}

func (r *refusal) Error() string { return r.why }

// later is a refusal that ends by itself, and the app says when.
type later struct {
	refusal
	until time.Time
}

func (l *later) Unwrap() error { return &l.refusal }

// refuseWith answers with the refusal, or with "storage" for an error of this server itself. A
// device repeats after that one, and doesn't give its recording up.
func refuseWith(w http.ResponseWriter, err error) {
	if r, ok := errors.AsType[*refusal](err); ok {
		refuse(w, r.status, r.code, err)
		return
	}
	log.Printf("ERROR: remote management: %v", err)
	refuse(w, http.StatusInternalServerError, papers.CodeStorage, errors.New("the server can't store or read it now"))
}

var (
	errNoRecording = &refusal{http.StatusNotFound, papers.CodeNotFound, "there is no such recording"}
	errOtherPiece  = &refusal{http.StatusConflict, papers.CodeOtherPiece, "another piece comes next"}
	errFull        = &refusal{http.StatusInsufficientStorage, papers.CodeFull, "the server has no space for recordings"}
)

func invalid(format string, args ...any) error {
	return &refusal{http.StatusBadRequest, papers.CodeInvalid, fmt.Sprintf(format, args...)}
}

func (r *recordings) path(parts ...string) string {
	return filepath.Join(append([]string{r.folder}, parts...)...)
}

func (r *recordings) pieces(id text.ID) string { return r.path("recordings", id.String()+".pieces") }
func (r *recordings) index(id text.ID) string  { return r.path("recordings", id.String()+".index") }
func (r *recordings) json(id text.ID) string   { return r.path("recordings", id.String()+".json") }
func (r *recordings) half(id text.ID) string   { return r.path("halves", id.String()) }

// openRecordings finds what is stored. One that can't be read is left out: then the app shows it
// as missing.
func openRecordings(folder string) *recordings {
	r := &recordings{folder: folder, all: map[text.ID]*stored{}, full: map[text.ID]bool{}, cleared: map[text.ID]int64{}}
	load(folder, fileCleared, &r.cleared)
	files, _ := filepath.Glob(r.path("recordings", "*.json"))
	for _, f := range files {
		x := &stored{}
		b, err := os.ReadFile(f)
		if err == nil {
			err = json.Unmarshal(b, &x.about)
		}
		if err == nil && strings.TrimSuffix(filepath.Base(f), ".json") != x.Session.String() {
			err = errors.New("it names another session")
		}
		if err != nil {
			log.Printf("ERROR: remote management: %s: %v", f, err)
			continue
		}
		r.all[x.Session] = x
	}
	return r
}

func (r *recordings) of(id text.ID) *stored {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.all[id]
}

func (r *recordings) about(id text.ID) (about, bool) {
	x := r.of(id)
	if x == nil {
		return about{}, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.about, true
}

func (r *recordings) space() error {
	free, err := freeSpace(r.folder)
	if err == nil && free < minFree {
		err = errFull
	}
	return err
}

// makeRoom deletes the oldest finished recordings if a piece of this device finds too little space. A running one never goes. A device
// with more than half of all never pushes out others, or somebody could wipe out traces by filling the disk: it stops earlier than
// the others, and then only its own go.
func (c *Control) makeRoom(agent text.ID) error {
	r := c.recordings
	r.clearing.Lock()
	defer r.clearing.Unlock()
	free, err := freeSpace(r.folder)
	if err != nil {
		return err
	}
	if free >= enoughFree+aside {
		return nil
	}
	c.mu.Lock()
	running := map[text.ID]bool{}
	for id := range c.sessions {
		running[id] = true
	}
	c.mu.Unlock()
	all := r.facts()
	slices.SortFunc(all, func(a, b about) int { return cmp.Compare(a.Began, b.Began) })
	of, total := map[text.ID]int64{}, int64(0)
	for _, a := range all {
		of[a.Agent] += a.Size
		total += a.Size
	}
	least, enough := minFree, enoughFree
	floods := len(of) > 1 && 2*of[agent] > total
	if floods {
		least, enough = least+aside, enough+aside
	}
	if free >= least {
		return nil
	}
	var newest int64
	for free < enough {
		// One without an end may still be on its way, after its session.
		finished := func(a about) bool {
			return !running[a.Session] && (a.Ended || time.Since(time.Unix(a.Got, 0)) > time.Hour)
		}
		n := slices.IndexFunc(all, func(a about) bool { return finished(a) && (a.Agent == agent || !floods) && 2*of[a.Agent] > total })
		if n < 0 {
			n = slices.IndexFunc(all, func(a about) bool { return finished(a) && (a.Agent == agent || !floods) })
		}
		if n < 0 {
			break // nothing that could go
		}
		a := all[n]
		err := r.delete(a.Session)
		if err == nil {
			free, err = freeSpace(r.folder)
		}
		if err != nil {
			log.Printf("ERROR: remote management: deleting a recording: %v", err)
			break
		}
		all = slices.Delete(all, n, n+1)
		of[a.Agent] -= a.Size
		total -= a.Size
		newest = max(newest, a.Began)
		r.mu.Lock()
		r.cleared[a.Session] = a.Began
		r.mu.Unlock()
		c.note(store.Event{Kind: recordingDeleted, Agent: a.Agent.String(), Device: a.Device, Through: a.Through, Session: a.Session.String(), Detail: fmt.Sprintf("because space was short. It was of %q", a.Username)})
	}
	if free < least {
		err = errFull
	}
	if newest == 0 {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := time.Now().Add(-recording.Keep).Unix()
	maps.DeleteFunc(r.cleared, func(_ text.ID, began int64) bool { return began < old })
	if err := c.store(fileCleared, r.cleared); err != nil {
		log.Printf("ERROR: remote management: %v", err)
	}
	if time.Since(r.told) > 24*time.Hour {
		r.told = time.Now()
		c.note(store.Event{Kind: papers.AlertCleared, Detail: "recordings before " + time.Unix(newest+1, 0).UTC().Format("2 January 2006") + " were deleted, because space was short. Each one stands in the log"})
	}
	return err
}

// clearedList are those that were deleted for space.
func (r *recordings) clearedList() (list []text.ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.cleared {
		list = append(list, id)
	}
	return list
}

func (r *recordings) write(x *stored, a about) error {
	b, err := json.Marshal(a)
	if err == nil {
		err = host.Write(r.json(a.Session), b, 0o600)
	}
	if err == nil {
		x.about = a
	}
	return err
}

// begin stores the first piece and the server's half, or finds the recording that begins with
// this piece. It returns the number of the piece that comes next.
func (r *recordings) begin(a about, piece, half []byte) (next uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.all[a.Session]; old != nil {
		old.mu.Lock()
		defer old.mu.Unlock()
		f, err := os.Open(r.pieces(a.Session))
		if err != nil {
			return 0, err
		}
		defer f.Close()
		if first, err := recording.ReadPiece(f); err != nil || !bytes.Equal(first, piece) {
			return 0, errors.Join(err, errOtherPiece)
		}
		return old.Pieces, nil
	}
	if err := r.space(); err != nil {
		return 0, err
	}
	if err := errors.Join(os.MkdirAll(r.path("recordings"), 0o700), os.MkdirAll(r.path("halves"), 0o700)); err != nil {
		return 0, err
	}
	entry, err := recording.IndexEntry(piece)
	if err != nil {
		return 0, err
	}
	if err := errors.Join(host.Write(r.half(a.Session), half, 0o600), host.Write(r.index(a.Session), entry, 0o600), host.Write(r.pieces(a.Session), piece, 0o600)); err != nil {
		return 0, err
	}
	a.Pieces, a.Size, a.Index = 1, int64(len(piece)), int64(len(entry))
	x := &stored{}
	if err := r.write(x, a); err != nil {
		return 0, err
	}
	r.all[a.Session] = x
	return 1, nil
}

// add stores the next piece of a recording of this device.
func (r *recordings) add(agent text.ID, h text.RecordingPiece, piece []byte) error {
	x := r.of(h.Session)
	if x == nil || x.Agent != agent {
		return errNoRecording
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.Ended || h.Number != x.Pieces {
		return errOtherPiece
	}
	if err := r.space(); err != nil {
		return err
	}
	entry, err := recording.IndexEntry(piece)
	if err != nil {
		return err
	}
	if err := r.indexed(x); err != nil {
		return err
	}
	if err := errors.Join(appendTo(r.pieces(h.Session), x.Size, piece), appendTo(r.index(h.Session), x.Index, entry)); err != nil {
		return err
	}
	a := x.about
	a.Pieces++
	a.Size += int64(len(piece))
	a.Index += int64(len(entry))
	a.Until, a.Ended, a.Got, a.Noted = int64(h.Time/1000), h.End, time.Now().Unix(), false
	return r.write(x, a)
}

// appendTo writes behind the part of a file that counts.
func appendTo(file string, at int64, b []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, at)
	return errors.Join(err, f.Truncate(at+int64(len(b))), f.Sync(), f.Close())
}

// indexed makes the index from the pieces if it isn't there. The caller holds x.mu.
func (r *recordings) indexed(x *stored) error {
	if i, err := os.Stat(r.index(x.Session)); err == nil && x.Index > 0 && i.Size() >= x.Index {
		return nil
	}
	f, err := os.Open(r.pieces(x.Session))
	if err != nil {
		return err
	}
	defer f.Close()
	var all []byte
	for in := bufio.NewReaderSize(io.LimitReader(f, x.Size), 1<<20); ; {
		piece, err := recording.ReadPiece(in)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entry, err := recording.IndexEntry(piece)
		if err != nil {
			return err
		}
		all = append(all, entry...)
	}
	if err := host.Write(r.index(x.Session), all, 0o600); err != nil {
		return err
	}
	a := x.about
	a.Index = int64(len(all))
	return r.write(x, a)
}

// list has the newest first. runs says which sessions do.
func (r *recordings) list(runs func(text.ID) bool) []papers.Recording {
	list := []papers.Recording{}
	for _, x := range r.facts() {
		p := x.Recording
		switch {
		case x.Ended:
			p.State = papers.RecordingComplete
		case runs(x.Session):
			p.State = papers.RecordingRuns
		default:
			p.State = papers.RecordingIncomplete
		}
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b papers.Recording) int { return int(b.Began - a.Began) })
	return list
}

func (r *recordings) facts() (list []about) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.all {
		x.mu.Lock()
		list = append(list, x.about)
		x.mu.Unlock()
	}
	return list
}

// delete takes the server's half first. Without it nobody can open the rest any more.
func (r *recordings) delete(id text.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range []string{r.half(id), r.pieces(id), r.index(id), r.json(id)} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	delete(r.all, id)
	return nil
}

// sessions keeps a device's own signed list of its sessions.
func (r *recordings) sessions(agent text.ID, s text.Signed) error { return r.keep("sessions", agent, s) }

func (r *recordings) sessionsOf(agent text.ID) (text.Signed, error) { return r.kept("sessions", agent) }

// keep stores what a device has signed last, in one of the two folders: sessions (text.RecordingSessions) or seen (text.RecordingSeen).
func (r *recordings) keep(folder string, agent text.ID, s text.Signed) error {
	b, err := json.Marshal(s)
	if err == nil {
		err = os.MkdirAll(r.path(folder), 0o700)
	}
	if err == nil {
		err = host.Write(r.path(folder, agent.String()), b, 0o600)
	}
	return err
}

func (r *recordings) kept(folder string, agent text.ID) (s text.Signed, err error) {
	b, err := os.ReadFile(r.path(folder, agent.String()))
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

// --- calls of the devices ------------------------------------------------------------------

func (c *Control) beginRecording(w http.ResponseWriter, r *http.Request, d *device) {
	k := c.working()
	var b papers.BeginRecording
	if k == nil || !body(w, r, &b) {
		return
	}
	err := c.makeRoom(d.ID)
	var next uint64
	if err == nil {
		next, err = c.takeRecording(k, d, b)
	}
	if err != nil {
		c.refusePiece(w, d, err)
		return
	}
	reply(w, papers.NextPiece{Next: next})
}

func (c *Control) takeRecording(k *keys, d *device, b papers.BeginRecording) (uint64, error) {
	h, err := recording.Head(d.keys.Keys, b.Piece)
	if err != nil || h.Start == nil || len(b.Half) != len(text.Random{}) {
		return 0, invalid("this isn't the begin of a recording: %v", err)
	}
	// The ticket is ours and for this device. So a recording can be completed after a new start
	// of this server, and no device can store anything else.
	t, err := papers.OpenTicket(k.Working, h.Start.Ticket)
	if err != nil || t.Session != h.Session || t.Agent != d.ID || t.AgentKeys != d.sum || t.Kind == text.SessionWatch {
		return 0, invalid("the recording has no ticket for this device: %v", err)
	}
	if time.Since(time.Unix(int64(t.Made), 0)) > recording.Keep {
		return 0, invalid("the recording is too old")
	}
	device, through, shows := t.Device, "", (*text.Hash)(nil)
	if t.Target != nil {
		device, through = t.Target.Name, t.Device
		c.mu.Lock()
		if x := c.access.target(func(x access.Target) bool { return x.Stands.Entry == t.Target.Entry }); x != nil {
			shows = new(x.Stands.Keys)
		}
		c.mu.Unlock()
	}
	return c.recordings.begin(about{Person: t.Person, Got: time.Now().Unix(), Recording: papers.Recording{Session: t.Session, Kind: t.Kind,
		Agent: d.ID, Device: device, Through: through, Shows: shows, Keys: d.Keys, Username: t.Username, Computer: t.Computer, Began: int64(t.Made), Until: int64(h.Time / 1000)}}, b.Piece, b.Half)
}

func (c *Control) addPiece(w http.ResponseWriter, r *http.Request, d *device) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, recording.MaxPiece+4))
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	h, err := recording.Head(d.keys.Keys, b)
	if err != nil || h.Session.String() != r.PathValue("session") || strconv.FormatUint(h.Number, 10) != r.PathValue("number") || h.Start != nil {
		refuseWith(w, invalid("this isn't that piece: %v", err))
		return
	}
	err = c.makeRoom(d.ID)
	if err == nil {
		err = c.recordings.add(d.ID, h, b)
	}
	if err != nil {
		c.refusePiece(w, d, err)
		return
	}
	c.space(d, false)
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) refusePiece(w http.ResponseWriter, d *device, err error) {
	if err == errFull {
		c.space(d, true)
	}
	refuseWith(w, err)
}

// space notes in the log when there is no more space for a device.
func (c *Control) space(d *device, full bool) {
	c.recordings.mu.Lock()
	before := c.recordings.full[d.ID]
	c.recordings.full[d.ID] = full
	c.recordings.mu.Unlock()
	if full && !before {
		why := fmt.Sprintf("the server keeps %d GB free, and there is no older recording that may be deleted for this device. New ones stay there for now", minFree>>30)
		log.Print("ERROR: remote management: " + why)
		c.note(store.Event{Kind: papers.AlertFull, Agent: d.ID.String(), Device: d.Name, Detail: why})
	}
}

func (c *Control) deviceSessions(w http.ResponseWriter, r *http.Request, d *device) {
	k := c.working()
	var s text.Signed
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStep)).Decode(&s); err != nil || k == nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	l, err := sign.Open[text.RecordingSessions](d.keys.Keys, s)
	if err != nil || l.MainKey != k.MainKey || l.Agent != d.ID {
		refuseWith(w, invalid("this isn't this device's list: %v", err))
		return
	}
	var before text.RecordingSessions
	if old, err := c.recordings.sessionsOf(d.ID); err == nil {
		before, _ = text.Read[text.RecordingSessions](old.Text)
	}
	if err := c.recordings.sessions(d.ID, s); err != nil {
		refuseWith(w, err)
		return
	}
	c.notRecorded(d, before, l)
	w.WriteHeader(http.StatusNoContent)
}

// deviceSeen takes the marks of a device: in which sessions there was something to see.
func (c *Control) deviceSeen(w http.ResponseWriter, r *http.Request, d *device) {
	k := c.working()
	var s text.Signed
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStep)).Decode(&s); err != nil || k == nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	l, err := sign.Open[text.RecordingSeen](d.keys.Keys, s)
	if err != nil || l.MainKey != k.MainKey || l.Agent != d.ID {
		refuseWith(w, invalid("these aren't this device's marks: %v", err))
		return
	}
	if err := c.recordings.keep("seen", d.ID, s); err != nil {
		refuseWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// panelRecordings is the list for the panel, with the marks of the devices.
func (c *Control) panelRecordings() []papers.Recording {
	type of struct { // a mark counts only for what this very device has recorded
		keys    string
		session text.ID
	}
	list, marks := c.listRecordings(), map[of]text.SeenSession{}
	for _, d := range c.signedSessions() {
		if d.Seen != nil {
			l, _ := text.Read[text.RecordingSeen](d.Seen.Text)
			for _, s := range l.Sessions {
				marks[of{string(d.Keys), s.Session}] = s
			}
		}
	}
	for i := range list {
		if m, ok := marks[of{string(list[i].Keys), list[i].Session}]; ok {
			if list[i].Seen = int64(m.At); m.Why != nil {
				list[i].Nothing = wordsOf(*m.Why)
			}
		}
	}
	return list
}

// --- calls of the apps ---------------------------------------------------------------------

func (c *Control) listRecordings() []papers.Recording {
	c.mu.Lock()
	running := map[text.ID]bool{}
	for id := range c.sessions {
		running[id] = true
	}
	c.mu.Unlock()
	return c.recordings.list(func(id text.ID) bool { return running[id] })
}

func (c *Control) appRecordings(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	list := c.listRecordings()
	for i := range list {
		list[i].Critical = c.ofCritical(list[i])
	}
	reply(w, papers.Recordings{Recordings: list, Sessions: c.signedSessions(), Cleared: c.recordings.clearedList()})
}

// signedSessions are the devices' own signed lists.
func (c *Control) signedSessions() []papers.DeviceSessions {
	list := []papers.DeviceSessions{}
	c.mu.Lock()
	var devices []device
	for _, d := range c.setup.Agents {
		if d.State != waiting {
			devices = append(devices, *d)
		}
	}
	c.mu.Unlock()
	for _, d := range devices {
		if s, err := c.recordings.sessionsOf(d.ID); err == nil {
			x := papers.DeviceSessions{Agent: d.ID, Device: d.Name, Keys: d.Keys, Signed: s}
			if m, err := c.recordings.kept("seen", d.ID); err == nil {
				x.Seen = &m
			}
			list = append(list, x)
		}
	}
	return list
}

// askRecording gives the text that somebody has to approve before a recording opens.
func (c *Control) askRecording(w http.ResponseWriter, r *http.Request, a app, _ person) {
	var o papers.AskRecording
	if !body(w, r, &o) {
		return
	}
	o.Reason = strings.TrimSpace(o.Reason)
	if n := utf8.RuneCountInString(o.Reason); n < 3 || n > 200 || !utf8.ValidString(o.Reason) || strings.ContainsFunc(o.Reason, unicode.IsControl) {
		refuseWith(w, invalid("the reason needs 3 to 200 characters in one line"))
		return
	}
	if _, ok := c.recordings.about(o.Session); !ok {
		refuseWith(w, errNoRecording)
		return
	}
	me, app, err := c.asApp(a)
	var v text.ApprovalOpenRecording
	if err == nil {
		v, err = c.oneTime.Open(func(v text.OneTimeValue) text.ApprovalOpenRecording {
			return text.ApprovalOpenRecording{MainKey: me.MainKey, Session: o.Session, Person: a.Person, Username: me.username, App: app, Reason: o.Reason, OneTimeValue: v}
		})
	}
	b, e := text.Bytes(v)
	if err := errors.Join(err, e); err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Asked{Text: b})
}

// openRecording gives the server's half of one key: for a fresh approval of exactly this, and
// never without a line in the log.
func (c *Control) openRecording(w http.ResponseWriter, r *http.Request, a app, p person) {
	var o papers.ApprovedRecording
	if !body(w, r, &o) {
		return
	}
	v, err := text.Read[text.ApprovalOpenRecording](o.Text)
	if err != nil {
		refuseWith(w, invalid("%v", err))
		return
	}
	x, ok := c.recordings.about(v.Session)
	if !ok {
		refuseWith(w, errNoRecording)
		return
	}
	me, app, err := c.asApp(a)
	if err != nil {
		refuseWith(w, err)
		return
	}
	var by text.Hash
	if v.Person != a.Person || v.App != app {
		err = errors.New("the approval is of another person or computer")
	} else {
		by, err = me.Approved(c.policy, me.person, v, o.Approval)
	}
	if err == nil && o.Approval.Computer != nil {
		if c.ofCritical(x.Recording) {
			refuseWith(w, errOnlyKey)
			return
		}
		if err := c.code(r, a, p); err != nil {
			refuseWith(w, err)
			return
		}
	}
	if err == nil {
		err = c.oneTime.Use(v) // so it is a text of ours, and counts once
	}
	if err != nil {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, err)
		return
	}
	half, err := os.ReadFile(c.recordings.half(v.Session))
	if err == nil {
		err = c.record(store.Event{Kind: recordingOpened, Person: a.Person, Username: p.Username, Computer: p.Computer,
			Agent: x.Agent.String(), Device: x.Device, Through: x.Through, Session: v.Session.String(), Detail: v.Reason + ", approved with " + with(o.Approval, by)})
	}
	if err != nil {
		refuseWith(w, err)
		return
	}
	reply(w, papers.Opened{Half: half})
}

// marked are the devices that were ever critical, with this next list: until when, by keys hash. The clock of whoever has signed the end may
// be slow (clocks), so it is taken for later.
func marked(before map[text.Hash]uint64, l access.List) map[text.Hash]uint64 {
	next := map[text.Hash]uint64{}
	for device, until := range before {
		next[device] = min(until, l.Made+uint64(clocks/time.Second))
	}
	for _, d := range l.Critical {
		next[d.Device] = math.MaxUint64
	}
	return next
}

// ofCritical says whether a recording shows a device that is critical, or was at any time since then, or has come through one. Names say nothing,
// because they change. If nobody knows any more what it shows, every critical device could be it.
func (c *Control) ofCritical(x papers.Recording) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys, err := text.Read[text.KeyAgent](x.Keys)
	recorder, e := text.Sum(keys)
	for device, until := range c.access.critical {
		if uint64(x.Began) <= until && (errors.Join(err, e) != nil || device == recorder || x.Through != "" && (x.Shows == nil || *x.Shows == device)) {
			return true
		}
	}
	return false
}

// asSigned is somebody as the newest signed list names this person.
type asSigned struct {
	access.List
	person   text.AccessPerson
	username string
}

func (c *Control) asApp(a app) (me asSigned, keys text.Hash, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() {
		return me, keys, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	}
	me.List = *c.list
	me.person, _ = c.list.Person(a.Person)
	me.username = me.person.Username
	keys, err = text.Sum(text.KeyApp{MainKey: c.keys.MainKey, Keys: a.Keys})
	return me, keys, err
}

// recordingPieces gives all pieces, or with at and size the part that the player shows next.
func (c *Control) recordingPieces(w http.ResponseWriter, r *http.Request, _ app, _ person) {
	id, err := text.ParseID(r.PathValue("session"))
	x, ok := c.recordings.about(id)
	if err != nil || !ok {
		refuseWith(w, errNoRecording)
		return
	}
	at, size := int64(0), x.Size
	if q := r.URL.Query(); q.Has("at") || q.Has("size") {
		from, e1 := strconv.ParseUint(q.Get("at"), 10, 62)
		most, e2 := strconv.ParseUint(q.Get("size"), 10, 62)
		if err := errors.Join(e1, e2); err != nil || most == 0 || most > recording.MaxLoad || int64(from+most) > x.Size {
			refuseWith(w, invalid("there is no such part: %v", err))
			return
		}
		at, size = int64(from), int64(most)
	}
	give(w, c.recordings.pieces(id), at, size)
}

// recordingIndex is what the app proves all of a recording from, before it loads any of it.
func (c *Control) recordingIndex(w http.ResponseWriter, r *http.Request, _ app, _ person) {
	id, err := text.ParseID(r.PathValue("session"))
	x := c.recordings.of(id)
	if err != nil || x == nil {
		refuseWith(w, errNoRecording)
		return
	}
	x.mu.Lock()
	err = c.recordings.indexed(x)
	size := x.Index
	x.mu.Unlock()
	if err != nil {
		refuseWith(w, err)
		return
	}
	give(w, c.recordings.index(id), 0, size)
}

func give(w http.ResponseWriter, file string, at, size int64) {
	f, err := os.Open(file)
	if err != nil {
		refuseWith(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(atOnce(w), io.NewSectionReader(f, at, size))
}

// --- every hour ----------------------------------------------------------------------------

// tidy deletes what is older than 90 days, and notes recordings that have stopped without an end.
func (c *Control) tidy() {
	c.mu.Lock()
	running := map[text.ID]bool{}
	for id := range c.sessions {
		running[id] = true
	}
	c.mu.Unlock()
	now := time.Now()
	for _, a := range c.recordings.facts() {
		e := store.Event{Agent: a.Agent.String(), Device: a.Device, Through: a.Through, Session: a.Session.String()}
		if now.Sub(time.Unix(a.Began, 0)) > recording.Keep {
			if err := c.recordings.delete(a.Session); err != nil {
				log.Printf("ERROR: remote management: deleting a recording: %v", err)
				continue
			}
			e.Kind, e.Detail = recordingDeleted, fmt.Sprintf("after 90 days. It was of %q", a.Username)
			c.note(e)
		} else if !a.Ended && !a.Noted && !running[a.Session] && now.Sub(time.Unix(a.Got, 0)) > time.Hour {
			e.Kind, e.Detail = recordingIncomplete, "the end is missing. The device may still send it"
			c.note(e)
			x := c.recordings.of(a.Session)
			x.mu.Lock()
			a := x.about
			a.Noted = true
			if err := c.recordings.write(x, a); err != nil {
				log.Printf("ERROR: remote management: %v", err)
			}
			x.mu.Unlock()
		}
	}
	// The list of a device that is gone. One that is here sends a new one with each new link.
	files, _ := filepath.Glob(c.recordings.path("sessions", "*"))
	marks, _ := filepath.Glob(c.recordings.path("seen", "*"))
	for _, f := range append(files, marks...) {
		if i, err := os.Stat(f); err == nil && now.Sub(i.ModTime()) > recording.Keep {
			_ = os.Remove(f)
		}
	}
}
