//go:build linux

package remote

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"proidentity/internal/remote/store"
	"proidentity/remote/papers"
	"proidentity/remote/scan"
	"proidentity/remote/scan/scanner"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

// Scanners check copied files for everybody (docs/internal/first-terminal.md, "The scanner"). This server only names one for each copy, passes
// their signed reports on, and has ClamAV's signatures for those without internet. It sees no file, no name and no password, and a result that
// it made up itself would count nowhere.

const (
	fileScanners = "scanners"

	maxScans     = 120            // copies of one app in a minute, as with maxCopies
	reportSilent = 24 * time.Hour // without a report, something is wrong
)

// scanners is that file.
type scanners struct {
	Reports map[string]reported `json:"reports,omitempty"` // by keys hash
	Here    scannerIs           `json:"here"`
}

// reported is the newest report of a scanner.
type reported struct {
	Signed  *text.Signed `json:"signed,omitempty"`
	At      int64        `json:"at"`                // when it came, or since when this server waits for the first one
	Number  uint64       `json:"number"`            // of it
	Threat  uint64       `json:"threat"`            // the newest one of which everybody has heard
	Trouble string       `json:"trouble,omitempty"` // of which everybody has heard
}

func (x *scanners) load(folder string) { load(folder, fileScanners, x) }

func (c *Control) saveScanners() {
	if err := c.store(fileScanners, c.scanners); err != nil {
		log.Printf("ERROR: remote management: %v", err) // the scanners say it again
	}
}

// scannerDevices are those of the signed list that are here. The caller holds c.mu.
func (c *Control) scannerDevices() (list []*device) {
	if c.list == nil || c.setup == nil {
		return nil
	}
	for _, d := range c.setup.Agents {
		if _, ok := c.list.Scanner(d.sum); ok && d.State == accepted {
			list = append(list, d)
		}
	}
	return list
}

func (c *Control) isScanner(d *device) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.scannerDevices(), d)
}

func (c *Control) scansOn(d *device) (n int) {
	for _, s := range c.sessions {
		if s.scans != nil && s.device == d {
			n++
		}
	}
	return n
}

// choose names the scanner for one copy: one that works, that hasn't just broken off, with the fewest copies, and among those the one that has
// waited longest, because after each copy a scanner needs some seconds for the next box. nil: none has room.
func (c *Control) choose(not []text.ID) *device {
	list := slices.DeleteFunc(c.scannerDevices(), func(d *device) bool { return d.events == nil || c.scansOn(d) >= maxSessions })
	if len(list) == 0 {
		return nil
	}
	last := func(d *device) (n int) {
		if slices.Contains(not, d.ID) {
			n += 2
		}
		if c.scanners.Reports[name(d.sum)].Trouble != "" {
			n++
		}
		return n
	}
	return slices.MinFunc(list, func(a, b *device) int {
		return cmp.Or(cmp.Compare(last(a), last(b)), cmp.Compare(c.scansOn(a), c.scansOn(b)), a.scanned.Compare(b.scanned))
	})
}

var errNoScanner = &refusal{http.StatusConflict, papers.CodeNoScanner, "no scanner is connected and has room now"}

// scan gives a ticket for one copy of a session. Nobody has to approve it: the session was approved with the right to copy, and a scanner has
// nothing that could be opened.
func (c *Control) scan(w http.ResponseWriter, r *http.Request, a app, p person) {
	var ask papers.AskScan
	if !body(w, r, &ask) {
		return
	}
	id, s, err := c.beginScan(a, p, r.PathValue("id"), ask)
	if err != nil {
		refuseWith(w, err)
		return
	}
	var value text.Random
	select {
	case value = <-s.value:
		var t text.Signed
		if t, err = c.grantScan(id, s, value); err == nil {
			reply(w, papers.Granted{Ticket: t})
			return
		}
	case <-time.After(valueTime):
		err = errNoScanner
	case <-r.Context().Done():
		err = errNoScanner
	}
	c.mu.Lock()
	c.end(id, "it wasn't opened")
	c.mu.Unlock()
	refuseWith(w, err)
}

func (c *Control) beginScan(a app, p person, parent string, ask papers.AskScan) (id text.ID, s *session, err error) {
	of, err := text.ParseID(parent)
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.sessions[of]
	switch {
	case !c.on():
		return id, nil, &refusal{http.StatusNotFound, papers.CodeOff, errOff.Error()}
	case err != nil || o == nil || o.app.ID != a.ID || !o.granted || o.scans != nil:
		return id, nil, &refusal{http.StatusNotFound, papers.CodeNotFound, "this session doesn't run any more"}
	case len(o.ticket.Abilities) == 0 && o.ticket.Kind != text.SessionWeb || o.still(c, p) != nil: // a page has files without a right of its own
		return id, nil, &refusal{http.StatusForbidden, papers.CodeNotAllowed, "this session may not copy files"}
	case !c.limits.ok("scan "+a.ID.String(), maxScans, time.Minute):
		return id, nil, &refusal{http.StatusTooManyRequests, papers.CodeLimit, "too many copies"}
	}
	d := c.choose(ask.Not)
	if d == nil {
		return id, nil, errNoScanner
	}
	now := time.Now()
	d.scanned = now
	id = papers.NewID()
	s = &session{app: a, person: o.person, device: d, name: d.Name, value: make(chan text.Random, 1), asked: now, until: o.until, scans: &of}
	s.ticket = text.TicketSession{MainKey: c.keys.MainKey, List: c.keys.List.Number, Session: id, Agent: d.ID, AgentKeys: d.sum, Device: d.Name, App: a.ID, AppKeys: o.ticket.AppKeys, Computer: o.ticket.Computer,
		Person: o.ticket.Person, Username: o.ticket.Username, Kind: text.SessionScan, For: &of, Access: c.list.Number, Asked: uint64(now.Unix()), Until: uint64(s.until.Unix())}
	c.sessions[id] = s
	d.events.send(papers.Event{Do: papers.DoValue, Session: id})
	return id, s, nil
}

func (c *Control) grantScan(id text.ID, s *session, value text.Random) (t text.Signed, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on() || c.sessions[id] != s || s.device.events == nil || s.still(c, s.person) != nil {
		return t, errNoScanner
	}
	s.ticket.AgentValue, s.ticket.Made = value, uint64(time.Now().Unix())
	if t, err = c.keys.tickets.Sign(s.ticket); err != nil {
		return t, err
	}
	s.granted, s.asked = true, time.Now()
	s.device.events.send(papers.Event{Do: papers.DoTicket, Session: id, Ticket: &t})
	return t, nil
}

// appScanners is for "Scanners" in the app, which believes only the signed list and the signed reports.
func (c *Control) appScanners(w http.ResponseWriter, _ *http.Request, _ app, _ person) {
	list := []papers.Scanner{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.scannerDevices() {
		list = append(list, papers.Scanner{Agent: d.ID, Device: d.Name, Keys: d.Keys, Connected: d.events != nil, Copies: c.scansOn(d), Report: c.scanners.Reports[name(d.sum)].Signed})
	}
	slices.SortFunc(list, func(a, b papers.Scanner) int {
		return strings.Compare(strings.ToLower(a.Device), strings.ToLower(b.Device))
	})
	reply(w, list)
}

// scanReport takes what a scanner says about itself, and tells everybody who manages access of threats and trouble.
func (c *Control) scanReport(w http.ResponseWriter, r *http.Request, d *device) {
	var signed text.Signed
	if !c.isScanner(d) || !c.limits.ok("report "+d.ID.String(), 120, time.Hour) {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this device isn't a scanner, or it says too much"))
		return
	}
	if !body(w, r, &signed) {
		return
	}
	x, err := sign.Open[text.ScanReport](d.keys.Keys, signed)
	c.mu.Lock()
	defer c.mu.Unlock()
	was := c.scanners.Reports[name(d.sum)]
	if err != nil || c.keys == nil || x.MainKey != c.keys.MainKey || x.Scanner != d.sum || x.Number <= was.Number || len(x.Threats) > 100 {
		refuseWith(w, invalid("this isn't a newer report of this scanner"))
		return
	}
	now := reported{Signed: &signed, At: time.Now().Unix(), Number: x.Number, Threat: was.Threat, Trouble: troubleOf(x)}
	threats := slices.DeleteFunc(slices.Clone(x.Threats), func(t text.ScanThreat) bool { return t.Number <= was.Threat })
	for _, t := range threats {
		now.Threat = max(now.Threat, t.Number)
	}
	if n := len(threats); n > 0 { // one alert, however many there are: a hacked scanner could name a hundred each time
		e := c.aboutThreat(threats[n-1])
		if e.Detail = threats[n-1].Threat + ". The copy was deleted"; n > 1 {
			e.Detail = fmt.Sprintf("%d files with threats, the last one: %s. The copies were deleted", n, threats[n-1].Threat)
		}
		c.note(e)
	}
	if now.Trouble != "" && now.Trouble != was.Trouble {
		c.note(store.Event{Kind: papers.AlertScanner, Agent: d.ID.String(), Device: d.Name, Detail: now.Trouble})
	}
	c.keepReport(d, now)
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) keepReport(d *device, now reported) {
	next := map[string]reported{name(d.sum): now}
	for _, o := range c.scannerDevices() {
		if x, ok := c.scanners.Reports[name(o.sum)]; ok && o != d {
			next[name(o.sum)] = x
		}
	}
	c.scanners.Reports = next
	c.saveScanners()
}

// aboutThreat finds out who it was. The session may be over. A hacked scanner could name any other one, so its own name for the person counts only
// if this server knows nothing better.
func (c *Control) aboutThreat(t text.ScanThreat) store.Event {
	if s := c.sessions[t.Session]; s != nil {
		return s.line(papers.AlertThreat, t.Session)
	}
	e := store.Event{Kind: papers.AlertThreat, Username: t.Username, Session: t.Session.String()}
	if x, ok := c.recordings.about(t.Session); ok {
		e.Person, e.Username, e.Computer, e.Agent, e.Device, e.Through = x.Person, x.Username, x.Computer, x.Agent.String(), x.Device, x.Through
	}
	return e
}

// troubleOf is a sentence about a report, for the alert. Empty: all is well.
func troubleOf(x text.ScanReport) string {
	why := ""
	if x.Why != nil {
		why = *x.Why
	}
	switch {
	case !x.Works && why == scan.WhyOld:
		return "the scanner's signatures are older than three days, so it checks nothing. Can it reach the internet?"
	case !x.Works && why == scan.WhyEset:
		return "ESET doesn't answer on the scanner, so nothing counts as checked. On that machine: systemctl status efs proidentity-eset"
	case !x.Works:
		return "the scanner hasn't found its own test files, so it checks nothing"
	case x.Newer != nil:
		return "there is a newer ClamAV since a month. Bring the packages of this machine up to date"
	}
	return ""
}

// scannersSilent finds those that have said nothing for a day. It also notes since when a new one is there.
func (c *Control) scannersSilent(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	const silent = "the scanner has said nothing for a day"
	for _, d := range c.scannerDevices() {
		x, ok := c.scanners.Reports[name(d.sum)]
		if !ok {
			c.keepReport(d, reported{At: now.Unix()})
		} else if now.Sub(time.Unix(x.At, 0)) > reportSilent && x.Trouble != silent {
			x.Trouble = silent
			c.note(store.Event{Kind: papers.AlertScanner, Agent: d.ID.String(), Device: d.Name, Detail: silent})
			c.keepReport(d, x)
		}
	}
}

// --- signatures for scanners without internet -------------------------------------------------------

// systemSignatures is where the freshclam of this machine puts them, if root has installed it. Another folder in tests.
var systemSignatures = "/var/lib/clamav"

// signatures knows the checksums of these files, so that not each question reads all of them.
type signatures struct {
	mu   sync.Mutex
	sums map[string]papers.SignatureFile // by path, size and time
}

// from is the folder with the newer ones: what the freshclam of this machine has loaded, or what root has put into ours.
func (c *Control) signaturesFrom() string {
	c.mu.Lock()
	own := filepath.Join(c.host.State, "signatures")
	c.mu.Unlock()
	best, made := own, time.Time{}
	for _, folder := range []string{own, systemSignatures} {
		f, err := os.Open(filepath.Join(folder, "daily.cvd")) // only these have the signature of ClamAV's makers on them
		if err != nil {
			continue
		}
		line, _ := bufio.NewReader(io.LimitReader(f, 512)).ReadBytes('\n')
		f.Close()
		if at, _, _, err := scan.Signatures(line); err == nil && at.After(made) {
			best, made = folder, at
		}
	}
	return best
}

func (c *Control) agentSignatures(w http.ResponseWriter, _ *http.Request, d *device) {
	list := []papers.SignatureFile{}
	if !c.isScanner(d) {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this device isn't a scanner"))
		return
	}
	folder := c.signaturesFrom()
	c.signatures.mu.Lock()
	defer c.signatures.mu.Unlock()
	known := map[string]papers.SignatureFile{}
	for _, file := range scanner.Files {
		path := filepath.Join(folder, file)
		i, err := os.Stat(path)
		if err != nil {
			continue
		}
		key := fmt.Sprint(path, i.Size(), i.ModTime())
		x, ok := c.signatures.sums[key]
		if !ok {
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			h := sha256.New()
			n, err := io.Copy(h, f)
			f.Close()
			if err != nil {
				continue
			}
			x = papers.SignatureFile{Name: file, Size: n, Sum: h.Sum(nil)}
		}
		known[key] = x
		list = append(list, x)
	}
	c.signatures.sums = known
	reply(w, list)
}

func (c *Control) agentSignature(w http.ResponseWriter, r *http.Request, d *device) {
	file := r.PathValue("name")
	if !c.isScanner(d) || !slices.Contains(scanner.Files, file) {
		refuse(w, http.StatusForbidden, papers.CodeNotAllowed, errors.New("this device isn't a scanner, or there is no such file"))
		return
	}
	f, err := os.Open(filepath.Join(c.signaturesFrom(), file))
	if err != nil {
		refuse(w, http.StatusNotFound, papers.CodeNotFound, errors.New("this server has no such file"))
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(atOnce(w), r, "", time.Time{}, f)
}
