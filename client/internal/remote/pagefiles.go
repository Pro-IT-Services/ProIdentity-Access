package remote

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wg-client/internal/remote/browse"

	"proidentity/remote/files"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/scan"
)

// pageFiles are the files that somebody saves from the web page of a device, and those that the page gets from here. No program of ours runs there, so this
// app has them checked and decides, and the device in between notes what a scanner has signed.
type pageFiles struct {
	s      *Service
	x      *session
	r      *reach.Session
	words  map[string]string // of the window
	tell   func(browse.Order)
	list   *copies
	folder string     // of the window
	one    sync.Mutex // held during one copy: the device in between notes one after the other
}

func (p *pageFiles) says(number int, word, name string) {
	p.tell(browse.Order{Do: browse.Told, Number: number, Notice: strings.ReplaceAll(p.words[word], "{file}", name)})
}

// runs makes a line in the list of the tab, and gives how it has ended (Copy.Scan). Without an error these files may be used. then is done before that, with
// the SHA-256 of the last one.
func (p *pageFiles) runs(ctx context.Context, to bool, all []browse.Sent, then func(sum [32]byte) error) (how string, err error) {
	j := &job{Copy: Copy{To: to, Of: uint32(len(all)), How: howDragged}, ended: make(chan error, 1)}
	for _, f := range all {
		j.name(f.Name)
		j.Total += f.Size
	}
	j.Bytes = j.Total // they lie here already
	ended := j.ended
	j.does = func(own context.Context, j *job) error {
		own, cancel := context.WithCancelCause(own)
		defer cancel(nil)
		defer context.AfterFunc(ctx, func() { cancel(&files.Stop{Why: files.WhyCancelled}) })()
		sum, err := p.checks(own, cancel, j, to, all)
		if err == nil && then != nil {
			err = then(sum)
		}
		return err
	}
	p.list.begin(j)
	select {
	case err := <-ended:
		p.list.mu.Lock()
		defer p.list.mu.Unlock()
		return j.Scan, err
	case <-p.x.ended.Done():
		return "", errNoSession
	}
}

func (p *pageFiles) checks(ctx context.Context, stop context.CancelCauseFunc, j *job, to bool, all []browse.Sent) (sum [32]byte, err error) {
	p.one.Lock()
	defer p.one.Unlock()
	x := p.x.check.Begin()
	if x == nil && !to { // the check was switched off since the window was opened
		return p.sum(all[0])
	} else if x == nil {
		return sum, nil
	}
	do := files.From
	if to {
		do = files.To
	}
	if err := p.r.Copying(to, uint32(len(all)), j.Total, x.Random[:]); err != nil {
		return sum, err
	}
	for _, f := range all {
		if sum, err = p.sum(f); err != nil {
			return sum, err
		}
		x.Came(f.Name, f.Size, sum)
		fact := files.Fact{Do: do, Path: f.Name, Size: f.Size}
		if err := p.r.File(fact); err != nil {
			return sum, err
		}
		fact.Over, fact.Came, fact.Sum = true, f.Size, sum
		if err := p.r.File(fact); err != nil {
			return sum, err
		}
	}
	c := j.carrier()
	files.Carry(ctx, c, x, func(b []byte) error { return p.r.Checked(to, b) }, func(err error) { stop(err) })
	for _, f := range all {
		c.Add(scan.Carried{Name: f.Name, Size: f.Size, Whole: true, Open: f.Open})
	}
	if err := c.Wait(); err != nil {
		return sum, err
	}
	return sum, errors.Join(x.Take(nil), p.r.Checked(to, nil), x.Wait(ctx))
}

func (p *pageFiles) sum(f browse.Sent) (sum [32]byte, err error) {
	in, err := f.Open()
	if err != nil {
		return sum, err
	}
	h := sha256.New()
	_, err = io.Copy(h, in)
	return [32]byte(h.Sum(nil)), errors.Join(err, in.Close())
}

// sends is for browse.Proxy: the page gives these to its device.
func (p *pageFiles) sends(ctx context.Context, all []browse.Sent) error {
	p.says(0, "fileChecks", all[0].Name)
	_, err := p.runs(ctx, true, all, nil)
	if err != nil {
		p.says(0, "fileRefused", all[0].Name)
	}
	return err
}

const partTime = 10 * time.Second

// saves brings a file of the page to where the person wants it, once it has been checked.
func (p *pageFiles) saves(n browse.News) {
	part := filepath.Join(p.folder, browse.PartName(n.Number))
	open := func() (io.ReadCloser, error) { return os.Open(part) }
	go func() {
		if p.x.check.Rule() != scan.Free {
			p.says(-1, "fileChecks", n.Detail)
		}
		// The browser gives it this name only some time after its last byte.
		for end := time.Now().Add(partTime); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if i, err := os.Stat(part); err == nil && uint64(i.Size()) >= n.Size {
				break
			}
		}
		how, word := reach.Unsaved, "fileRefused"
		scanned, err := p.runs(p.x.ended, false, []browse.Sent{{Name: n.Detail, Size: n.Size, Open: open}}, func(sum [32]byte) error { return place(part, n.Path, sum) })
		if err == nil {
			how, word = reach.IsSaved, map[string]string{"": "saved", scan.Clean: "savedClean", scan.Unchecked: "savedNote"}[scanned]
		}
		_ = p.r.Saved(reach.Saved{How: how, Name: n.Detail, Size: n.Size})
		p.says(n.Number, word, n.Detail)
	}()
}

// place copies the file to its place, marked as one from the internet before anything is in it: exactly the one that was checked. The browser may still have
// the first one open.
func place(part, to string, sum [32]byte) error {
	in, err := os.Open(part)
	if err != nil {
		return err
	}
	defer in.Close()
	half := filepath.Join(filepath.Dir(to), files.PartName(papers.NewID()))
	out, err := os.OpenFile(half, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return files.Plain(err)
	}
	h := sha256.New()
	if err = files.Mark(out); err == nil {
		_, err = io.Copy(io.MultiWriter(out, h), in)
	}
	if err == nil && [32]byte(h.Sum(nil)) != sum {
		err = &files.Stop{Why: files.WhyChanged}
	}
	if err = errors.Join(err, out.Close()); err == nil {
		err = os.Rename(half, to)
	}
	if err != nil {
		os.Remove(half)
		return files.Plain(err)
	}
	return nil
}
