package recording

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"

	"proidentity/remote/text"
)

// This file is for the app of somebody who sees recordings: it proves all of a recording from its
// index, and loads only the pieces that it shows.
//
// Each piece names the one before by the SHA-256 of its text, and the hash of its own contents. So
// the signature of the newest piece proves all texts before it, and those prove the contents. The
// server keeps the texts together in the index: about 250 bytes for each piece.

// IndexEntry is what the server appends to the index for a piece that it stores:
//
//	length of the piece as it is stored (4) | length of its text (4) | text
func IndexEntry(piece []byte) ([]byte, error) {
	s, _, err := split(piece)
	if err != nil {
		return nil, err
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(len(piece)))
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s.Text))), s.Text...), nil
}

// Pieces is how the app gets them from the server.
type Pieces interface {
	// Index gives all entries, one behind the other.
	Index(ctx context.Context) ([]byte, error)
	// Load gives a part of all pieces, as they lie one behind the other: so many bytes from this
	// place on, at most MaxLoad. The app knows the places from the index.
	Load(ctx context.Context, at, size uint64) ([]byte, error)
}

const MaxLoad = 4 << 20

// ErrChanged: a piece isn't the one that the device has signed. Nothing of it is shown.
var ErrChanged = errors.New("recording: this part is missing or was changed")

// Recording is an open one. It holds about 70 bytes for each piece. Complete says that the device
// has signed all of it to the end. Whether the server still has each piece unchanged, From finds
// out when it loads it.
type Recording struct {
	Report
	Began time.Time
	// Marks are the notes, gaps and files, if the recording is complete. In another one they come
	// while it plays.
	Marks []Event
	// More is how many lines of them had no place in the end piece. MoreMarks loads these.
	More uint64

	in    Pieces
	lines []line
	where []int // the pieces in which More lie
	aead  cipher.AEAD
}

type line struct {
	at, size uint64 // where it lies, by the server's word
	begins   bool
	time     uint64
	contents text.Hash
}

// Open loads the index and the last piece. The other arguments are as with Play. If nothing is
// proven, Pieces is 0 and Problem says why. An error comes only from in.
func Open(ctx context.Context, in Pieces, device text.KeyAgent, session text.ID, keys *Keys) (*Recording, error) {
	b, err := in.Index(ctx)
	if err != nil {
		return nil, err
	}
	r := &Recording{in: in}
	r.Problem = "the end is missing"
	var texts [][]byte
	var first *text.RecordingStart
	var previous *text.Hash
	ended, at := false, uint64(0)
	for len(b) > 0 {
		n := uint64(len(texts))
		if ended {
			r.Problem, ended = "something follows the end", false
			break
		}
		if len(b) < 8 || uint64(binary.BigEndian.Uint32(b[4:])) > uint64(len(b)-8) {
			r.Problem = "the index is damaged"
			break
		}
		size, long := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
		t := b[8 : 8+long]
		b = b[8+long:]
		h, err := text.Read[text.RecordingPiece](t)
		if err != nil || size > MaxPiece+4 || h.MainKey != device.MainKey || h.Session != session || h.Number != n || (h.Previous == nil) != (previous == nil) ||
			previous != nil && *h.Previous != *previous || (n == 0) != (h.Start != nil) {
			r.Problem = fmt.Sprintf("piece %d is missing or was changed", n)
			break
		}
		if h.Start != nil {
			first = h.Start
		}
		sum := text.Hash(sha256.Sum256(t))
		previous, ended = &sum, h.End
		texts, r.lines = append(texts, t), append(r.lines, line{at, uint64(size), h.Begins, h.Time, h.Contents})
		at += uint64(size)
	}

	// So far nothing is proven. The signature of a piece proves itself and all before it.
	var last []byte
	var failed error
	signed := func(n int) bool { // the first n
		piece, err := r.load(ctx, r.lines[n-1:n])
		if err != nil {
			failed = err
			return false
		}
		s, _, e1 := split(piece[0])
		if _, e2 := Head(device.Keys, piece[0]); e1 != nil || e2 != nil || !bytes.Equal(s.Text, texts[n-1]) {
			return false
		}
		last = piece[0]
		return true
	}
	all := len(texts)
	if all > 0 && !signed(all) {
		r.Problem, ended = "the device hasn't signed all of it", false
		all = sort.Search(all-1, func(n int) bool { return !signed(n + 1) })
	}
	if failed != nil && !errors.Is(failed, ErrChanged) {
		return nil, failed
	}
	if r.lines = r.lines[:all]; all == 0 {
		return r, nil
	}
	if err := r.begin(first, device, session, keys); err != nil {
		r.Problem = err.Error()
		return r, nil
	}
	if keys != nil {
		if r.aead, err = keys.open(first, session); err != nil {
			r.Problem, r.Locked = err.Error(), err == errLocked
			return r, nil
		}
	}
	r.Report.Pieces, r.Began, r.Until = all, time.UnixMilli(int64(r.lines[0].time)), time.UnixMilli(int64(r.lines[all-1].time))
	if ended {
		r.Complete, r.Problem = true, ""
		_ = r.show(r.lines[all-1], uint64(all-1), last, func(e Event) error {
			if e.Kind == More {
				return r.further(e.Data)
			}
			e.Data = bytes.Clone(e.Data)
			r.Marks = append(r.Marks, e)
			return nil
		})
	}
	return r, nil
}

func (r *Recording) further(b []byte) error {
	if len(b) < 8 {
		return errDamaged
	}
	r.More, b = binary.BigEndian.Uint64(b), b[8:]
	for at := uint64(0); len(b) > 0; {
		by, n := binary.Uvarint(b)
		if at += by; n <= 0 || by == 0 || by > uint64(len(r.lines)) || at >= uint64(len(r.lines)-1) {
			return errDamaged
		}
		r.where, b = append(r.where, int(at)), b[n:]
	}
	return nil
}

// MoreMarks gives some of the marks that had no place in the end piece, first with from 0 and then with
// what next was. next 0: these were the last ones. Some of them may stand in Marks, too.
func (r *Recording) MoreMarks(ctx context.Context, from int) (marks []Event, next int, err error) {
	if from < 0 || from >= len(r.where) {
		return nil, 0, nil
	}
	const most = 8 // pieces at a time
	first, to := r.where[from], from+1
	for to < min(len(r.where), from+most) {
		if l := r.lines[r.where[to]]; l.at+l.size-r.lines[first].at > MaxLoad {
			break
		}
		to++
	}
	list, err := r.load(ctx, r.lines[first:r.where[to-1]+1])
	if err != nil {
		return nil, 0, err
	}
	for _, n := range r.where[from:to] {
		err := r.show(r.lines[n], uint64(n), list[n-first], func(e Event) error {
			if isMark(e.Kind) {
				e.Data = bytes.Clone(e.Data)
				marks = append(marks, e)
			}
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	if to == len(r.where) {
		to = 0
	}
	return marks, to, nil
}

func (r *Recording) load(ctx context.Context, lines []line) (list [][]byte, err error) {
	from, to := lines[0], lines[len(lines)-1]
	b, err := r.in.Load(ctx, from.at, to.at+to.size-from.at)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		if uint64(len(b)) < l.size {
			return nil, ErrChanged
		}
		list, b = append(list, b[:l.size]), b[l.size:]
	}
	return list, nil
}

// show gives what is in a piece, if it is the one that is proven.
func (r *Recording) show(l line, n uint64, piece []byte, each func(Event) error) error {
	_, contents, err := split(piece)
	if err != nil || sha256.Sum256(contents) != l.contents {
		return ErrChanged
	}
	if r.aead == nil {
		return nil
	}
	plain, err := r.aead.Open(nil, nonce(n), contents, nil)
	if err != nil {
		return ErrChanged
	}
	return events(plain, each)
}

// From plays from this time on, to the end or until each gives an error, which it returns. First
// come events from before that time, as quickly as they can be shown: with them the picture at that
// time is right. A terminal begins at least 4 MB earlier, because a full-screen program doesn't draw
// everything anew. Clear the picture or terminal before.
func (r *Recording) From(ctx context.Context, at time.Duration, each func(Event) error) error {
	lines := r.lines
	if r.Complete {
		lines = lines[:len(lines)-1] // the last one has only the marks
	}
	wanted := uint64(r.Began.UnixMilli()) + uint64(max(at, 0).Milliseconds())
	n := sort.Search(len(lines), func(i int) bool { return lines[i].time >= wanted })
	back := 1
	if r.Ticket.Kind == text.SessionTerminal {
		back = 2
	}
	for n--; n > 0; n-- {
		if lines[n].begins {
			if back--; back == 0 {
				break
			}
		}
	}
	for n = max(n, 0); n < len(lines); {
		to, size := n+1, lines[n].size
		for to < len(lines) && size+lines[to].size <= MaxLoad {
			size += lines[to].size
			to++
		}
		list, err := r.load(ctx, lines[n:to])
		if err != nil {
			return err
		}
		for _, p := range list {
			if err := r.show(lines[n], uint64(n), p, each); err != nil {
				return err
			}
			n++
		}
	}
	return nil
}
