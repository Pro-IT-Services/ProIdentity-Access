package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"proidentity/remote/scan"
)

// Both is a box with ClamAV and, beside it, ESET (docs/internal/first-terminal.md, "ESET beside ClamAV"). For the rest of this package it is a box
// like any other. ESET sees what this program has written itself: what goes into the box, and the parts that come out of it. So nobody who has taken
// a box over can put a link or a pipe there, or change a file after it was looked at.
type Both struct {
	Box
	line   net.Conn // to the helper (package eset). Nil: it isn't there, so nothing is clean
	hangs  bool     // ESET has once used up all its time, so the other files of this copy don't wait for it any more
	says   *json.Decoder
	folder string // only for this box

	mu    sync.Mutex // held as long as something works with the files, so that nobody deletes them
	now   *os.File   // is being written
	files []written  // the whole file first, then its parts
	size  uint64     // of all
	bad   error      // not all of them could be written
}

// written is a file as this program has left it. ESET's real-time protection may have been faster, and then it is another one, or none.
type written struct {
	path string
	size int64
	is   fs.FileInfo // nil: it had gone at once
}

// What lies in the folder of a box.
const (
	theFile = "file"   // as it has come
	opened  = "opened" // its parts out of which something has come
	rest    = "rest"   // all others
)

const esetVirus = 24 * time.Hour // between two proofs with the test virus

// Tests are faster.
var (
	esetTime   = scan.TimeFor
	helperLate = 30 * time.Second // beyond the time that it has itself
)

// NewBoth takes over the box and the line. The box has to give its parts to what comes back (box.Box.Parts).
func NewBoth(b Box, line net.Conn, folder string) (*Both, error) {
	folder, err := os.MkdirTemp(folder, "box")
	x := &Both{Box: b, line: line, folder: folder}
	if line != nil {
		x.says = json.NewDecoder(line)
	}
	if err == nil {
		err = errors.Join(os.Chmod(folder, 0o755), x.clear(0)) // the folder around it lets nobody in but the helper
	}
	if err != nil {
		x.Close()
		return nil, err
	}
	return x, nil
}

// Clear deletes what an earlier run has left in this folder.
func Clear(folder string) (err error) {
	list, err := os.ReadDir(folder)
	for _, f := range list {
		err = errors.Join(err, os.RemoveAll(filepath.Join(folder, f.Name())))
	}
	return err
}

// clear deletes the parts, and with keep = 0 the whole file as well.
func (b *Both) clear(keep int) error {
	b.done()
	err := error(nil)
	if keep == 0 {
		err = os.RemoveAll(filepath.Join(b.folder, theFile))
	}
	for _, f := range []string{opened, rest} {
		f = filepath.Join(b.folder, f)
		err = errors.Join(err, os.RemoveAll(f), os.Mkdir(f, 0o755), os.Chmod(f, 0o755))
	}
	b.files, b.size = b.files[:min(keep, len(b.files))], 0
	for _, f := range b.files {
		b.size += uint64(f.size)
	}
	if keep == 0 || b.bad == nil {
		b.bad = err
	}
	return err
}

// begin is the next file.
func (b *Both) begin(name string) {
	if b.done(); b.bad != nil {
		return
	}
	if len(b.files) > scan.MaxCount {
		b.bad = errors.New("too many parts")
		return
	}
	path := filepath.Join(b.folder, name)
	if b.now, b.bad = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); b.bad == nil {
		b.bad = b.now.Chmod(0o644)
		b.files = append(b.files, written{path: path})
	}
}

func (b *Both) put(p []byte) {
	if b.bad != nil || b.now == nil {
		return
	}
	if b.size += uint64(len(p)); b.size > scan.MaxFile+scan.MaxParts {
		b.bad = errors.New("too much has come out of it")
		return
	}
	n, err := b.now.Write(p)
	b.files[len(b.files)-1].size += int64(n)
	b.bad = err
}

func (b *Both) done() {
	if b.now == nil {
		return
	}
	b.bad = errors.Join(b.bad, b.now.Close())
	b.now = nil
	last := &b.files[len(b.files)-1]
	last.is, _ = os.Lstat(last.path)
}

// Part and Data are scan.Parts. The box calls them within Look.
func (b *Both) Part(more bool) {
	folder := rest
	if more {
		folder = opened
	}
	b.begin(filepath.Join(folder, strconv.Itoa(len(b.files))))
}

func (b *Both) Data(p []byte) { b.put(p) }

func (b *Both) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.files) == 0 {
		b.begin(theFile)
	}
	b.put(p)
	return b.Box.Write(p)
}

// Look has both look. ESET is asked whatever the box says, but for a threat: also about a file that has broken the box, or that needs a password.
func (b *Both) Look(secret string, within time.Duration) (scan.Verdict, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = b.clear(1) // what has come out with another password
	v, asks, err := b.Box.Look(secret, within)
	if b.done(); err != nil {
		b.Box.Close() // it may still answer, and that would count for the next file
		v, asks = scan.Not(scan.WhyError), false
	}
	if v.Result != scan.Threat {
		if v = b.beside(v); v.Result == scan.Threat {
			asks, err = false, nil
		}
	}
	return v, asks, err
}

func (b *Both) beside(box scan.Verdict) scan.Verdict {
	archives, others := scan.EsetClean, scan.EsetClean
	count := map[string]int{}
	for _, f := range b.files[min(1, len(b.files)):] {
		count[filepath.Base(filepath.Dir(f.path))]++
	}
	switch {
	case b.bad != nil: // the disk is full. What was deleted counts all the same
	case len(count) == 0:
		others = b.ask(theFile)
	default:
		what := []string{theFile}
		if count[opened] > 0 {
			what = append(what, opened)
		}
		archives = b.ask(what...)
		if count[rest] > 0 && (archives == scan.EsetClean || archives == scan.EsetPart) {
			others = b.ask(rest)
		}
	}
	v := scan.Beside(box, b.changed(), archives, others)
	if b.bad != nil {
		v = scan.Worst(v, scan.Not(scan.WhyTooLarge))
	}
	return v
}

// changed says whether one of the files has disappeared, or is another one than this program has written.
func (b *Both) changed() bool {
	return slices.ContainsFunc(b.files, func(f written) bool {
		now, err := os.Lstat(f.path)
		return err != nil || f.is == nil || f.is.Size() != f.size || !os.SameFile(now, f.is) || now.Size() != f.size || !now.ModTime().Equal(f.is.ModTime())
	})
}

// ask gives the code of ESET about these files or folders, and scan.EsetNothing if there is none.
func (b *Both) ask(names ...string) int {
	if b.line == nil || b.hangs {
		return scan.EsetNothing
	}
	within, begun := esetTime(b.size), time.Now()
	a, err := b.question(scan.EsetAsk{Folder: filepath.Base(b.folder), Names: names, Within: within})
	if err != nil {
		log.Printf("ESET: %v", err)
		return scan.EsetNothing
	}
	b.hangs = a.Code == scan.EsetNothing && time.Since(begun) >= within
	return a.Code
}

func (b *Both) question(q scan.EsetAsk) (a scan.EsetSaid, err error) {
	if b.line == nil {
		return a, errors.New("its helper isn't there. On this machine: systemctl status proidentity-eset")
	}
	a.Code = scan.EsetNothing // a helper of another version may say it in another way, or not at all
	_ = b.line.SetDeadline(time.Now().Add(q.Within + helperLate))
	if err = json.NewEncoder(b.line).Encode(q); err == nil {
		err = b.says.Decode(&a)
	}
	if err != nil {
		b.line.Close() // a late answer would count for the next question
	} else if a.Error != "" {
		err = errors.New(a.Error)
	}
	return a, err
}

// proves tries ESET alone, with a file and with a folder. virus: with the test virus, too, which then stands in the customer's ESET console.
func (b *Both) proves(virus bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, x := range scan.EsetSamples(virus) {
		if err := b.clear(0); err != nil {
			return err
		}
		b.begin(theFile)
		b.put(x.Body)
		if b.done(); b.bad != nil {
			return b.bad
		}
		if code := b.ask(theFile); !slices.Contains(x.Want, code) {
			return fmt.Errorf("it says %d about test file %d, instead of %v", code, i, x.Want)
		}
		if slices.Contains(x.Want, scan.EsetThreat) { // twice in the customer's console would be too much
			continue
		}
		// The parts of an archive are asked about as a folder.
		b.begin(filepath.Join(rest, "0"))
		b.put(x.Body)
		if b.done(); b.bad != nil {
			return b.bad
		}
		if code := b.ask(rest); !slices.Contains(x.Want, code) {
			return fmt.Errorf("it says %d about a folder with test file %d, instead of %v", code, i, x.Want)
		}
	}
	return b.clear(0)
}

func (b *Both) Next() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return errors.Join(b.clear(0), b.Box.Next())
}

func (b *Both) Alive() bool {
	if b.line != nil {
		_ = b.line.SetReadDeadline(time.Now().Add(time.Millisecond))
		if _, err := b.line.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) { // it says nothing by itself
			return false
		}
	}
	return b.Box.Alive()
}

// Close may come at any time. Whatever waits for box or helper ends by it, and then the files go.
func (b *Both) Close() {
	b.Box.Close()
	if b.line != nil {
		b.line.Close()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done()
	_ = os.RemoveAll(b.folder)
}
