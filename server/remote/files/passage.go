package files

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
)

// Passage is one copy through the clipboard of Remote Desktop, as everybody sees it who gives the pieces, takes them or
// stands between. One rule: each file of the list once, from its beginning to its end, and never more than the list
// says. It isn't for several goroutines.
type Passage struct {
	Listed
	At     Progress
	do     string // To or From
	note   func(Fact) error
	checks *Checks             // nil: nothing is checked
	runs   map[uint32]*passing // by the place in the list
}

type passing struct {
	at   uint64
	sum  hash.Hash
	over bool
}

// maxAtOnce is how many files may be half way. Windows reads one after the other.
const maxAtOnce = 16

// Pass begins one with a list that ReadList has checked. do is To or From. note hears of each file before its first
// byte, and with its SHA-256 at its end. Of folders and empty files nothing else goes over, so they count at once.
//
// With checks each file has a line about its result, too. Of a file for Windows the last piece never goes over without a result that allows it: there
// nothing waits for a word of ours, so whatever has gone over whole is there.
func (l *Listed) Pass(do string, note func(Fact) error, checks *Checks) (*Passage, error) {
	p := &Passage{Listed: *l, do: do, note: note, checks: checks, runs: map[uint32]*passing{}, At: Progress{Of: l.Files, Total: l.Bytes}}
	for n, i := range l.Items {
		if i.Path == "" || i.Size > 0 {
			continue
		}
		if p.At.Files++; i.Folder {
			continue
		}
		p.runs[uint32(n)] = &passing{over: true}
		if err := p.whole(i, sha256.Sum256(nil)); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// whole notes a file of which all is there.
func (p *Passage) whole(i Item, sum [32]byte) error {
	p.checks.Came(i.Path, i.Size, sum)
	return errors.Join(p.note(Fact{Do: p.do, Path: i.Path, Size: i.Size, Over: true, Came: i.Size, Sum: sum}), p.checks.Note(p.note, p.do == To))
}

// File is one of the list, by its place. Folders and what was left out are none.
func (l *Listed) File(n uint32) (Item, error) {
	if uint64(n) >= uint64(len(l.Items)) || l.Items[n].Path == "" || l.Items[n].Folder {
		return Item{}, &Stop{WhyOther, "a file that isn't in the list"}
	}
	return l.Items[n], nil
}

// Next is asked before a piece goes over. left is how much of the file is still missing. An error: this piece never
// goes over.
func (p *Passage) Next(file uint32, at uint64) (i Item, left uint64, err error) {
	if i, err = p.File(file); err != nil {
		return i, 0, err
	}
	run := p.runs[file]
	switch {
	case run == nil && at == 0 && p.half() < maxAtOnce:
	case run != nil && run.at == at && !run.over:
	case run != nil && run.over && at == i.Size: // whoever reads until nothing comes
	default:
		return i, 0, &Stop{WhyOther, i.Path}
	}
	return i, i.Size - at, nil
}

func (p *Passage) half() (n int) {
	for _, r := range p.runs {
		if !r.over {
			n++
		}
	}
	return n
}

// Passed notes a piece, before it goes on.
func (p *Passage) Passed(file uint32, at uint64, b []byte) error {
	i, left, err := p.Next(file, at)
	if err != nil {
		return err
	}
	if uint64(len(b)) > left {
		return &Stop{WhyOther, i.Path}
	}
	if len(b) == 0 {
		return nil
	}
	run := p.runs[file]
	if run == nil {
		run = &passing{sum: sha256.New()}
		p.runs[file] = run
		if err := p.note(Fact{Do: p.do, Path: i.Path, Size: i.Size}); err != nil {
			return err
		}
	}
	run.sum.Write(b)
	last := run.at+uint64(len(b)) == i.Size
	var sum [32]byte
	if last {
		sum = [32]byte(run.sum.Sum(nil))
	}
	if last && p.checks != nil && p.do == To {
		v, _ := p.checks.Known(sum, i.Size)
		if no := p.checks.May(i.Path, v); no != nil {
			run.over = true
			p.checks.Came(i.Path, i.Size, sum)
			return cmp.Or(errors.Join(p.note(Fact{Do: p.do, Path: i.Path, Size: i.Size, Over: true, Came: run.at, Sum: sum, Why: why(no)}), p.checks.Note(p.note, true)), no)
		}
	}
	run.at += uint64(len(b))
	p.At.Path, p.At.Bytes = i.Path, p.At.Bytes+uint64(len(b))
	if last {
		run.over = true
		p.At.Files++
		return p.whole(i, sum)
	}
	return nil
}

// Whole says that all of it has gone over.
func (p *Passage) Whole() bool { return p.At.Files == p.At.Of }

// Refused says whether an error is about a file that may not be used, and not about the rule or the recording.
func Refused(err error) bool {
	s, ok := errors.AsType[*Stop](err)
	return ok && (s.Why == WhyThreat || s.Why == WhyUnchecked)
}

// End notes the files that are only half there, and says whether there are any.
func (p *Passage) End(why string) (half bool) {
	_ = p.checks.Note(p.note, true)
	for n, r := range p.runs {
		if !r.over {
			half, r.over = true, true
			i := p.Items[n]
			_ = p.note(Fact{Do: p.do, Path: i.Path, Size: i.Size, Over: true, Came: r.at, Why: why})
		}
	}
	return half
}

// Piece reads the next n bytes of a file, or less at its end. A file that is shorter or longer than it was has
// changed.
func Piece(f io.Reader, i Item, left uint64, n uint32) ([]byte, error) {
	b := make([]byte, min(uint64(n), left))
	if _, err := io.ReadFull(f, b); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = &Stop{WhyChanged, i.Path}
		}
		return nil, About(i.Path, err)
	}
	if uint64(len(b)) == left {
		if n, _ := io.ReadFull(f, make([]byte, 1)); n > 0 {
			return nil, &Stop{WhyChanged, i.Path}
		}
	}
	return b, nil
}
