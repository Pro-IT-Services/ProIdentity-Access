// Package recording writes and checks recordings of sessions, and says who may see them and
// watch (docs/internal/first-terminal.md, stage 2; rules, section 17).
//
// The device makes numbered pieces. Each one is encrypted, names the piece before and is
// signed by the device. The end is a piece of its own; without it the recording is
// incomplete. The key has two halves: one is locked for the viewers, the other one lies on the
// server. So the server alone can open nothing, and neither can a viewer.
//
// Only what the screen shows goes in: output, sizes, pictures and notes, and the names of copied
// files. Typed keys, copied text and what is in a file never do.
//
// A recording can have any length. Playing can begin at every piece that says so (Begins), and
// these are never far apart. An app proves all of it from a short index, and then loads only what
// it shows (Open, From).
package recording

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"proidentity/remote/clock"
	"proidentity/remote/lock"
	"proidentity/remote/sign"
	"proidentity/remote/text"
)

const (
	// A piece is closed at this size or age. The age is what a power cut can cost at most.
	PieceSize = 256 << 10
	PieceAge  = 5 * time.Second
	// MaxPiece is the largest piece as it is stored and sent.
	MaxPiece = PieceSize + PieceSize/8 + 16<<10
	// BeginAfter is how many bytes may come before playing can begin again. For pictures, whoever
	// takes them has to see to it that there is a whole one.
	BeginAfter = 4 << 20
	maxMarks   = PieceSize / 2
)

// Event is one entry of a recording, and what somebody gets who watches.
type Event struct {
	At   time.Duration // since the start. 0 while watching
	Kind byte
	Data []byte
}

const (
	Output = 'o' // bytes, as the terminal gets them
	Resize = 'r' // SizeData
	Note   = 'n' // "login USER", "watching NAME", "watched NAME", "end WHY", "cut" (Cut). From the device: text only
	Gap    = 'g' // so much couldn't be recorded: number of bytes (8), then from and to in milliseconds since the start
	// Picture is a part of what a screen shows: the body of a screen.Picture. After a Gap only one
	// with First begins again.
	Picture = 'p'
	// File is one line about a copied file: a files.Fact.
	File = 'f'
	// Seen stands where somebody could see something for the first time, or has done something. Before it is only how the
	// session came about. Without it nobody has.
	Seen = 's'
	// More stands only in the end piece: so many lines about notes, gaps and files (8) had no place in it, and
	// the numbers of the pieces in which these lie, each as the distance to the one before (varint).
	More = 'm'
)

func SizeData(cols, rows uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, cols), rows)
}

// Store takes the pieces, each one completely or not at all. After an error the same piece
// comes again.
type Store interface {
	// Begin gets the first piece and the server's half of the key.
	Begin(piece []byte, half text.Random) error
	Piece(number uint64, piece []byte) error
}

// Marks is a Store that also notes whether anybody could see something in this session, or has done something. A
// connection that comes to nothing has a recording like any other one, but nobody has to look for it among the rest.
type Marks interface {
	Store
	Seen()              // now, for the first time
	Nothing(why string) // the session ends, and that never was
}

// Writer makes one recording. It is safe for several goroutines.
//
// If a piece can't be stored, the session may go on (no device is critical yet) and Trouble
// says so. Meanwhile the writer holds at most this piece and one buffer; what doesn't fit is
// counted and marked as a gap.
type Writer struct {
	mu       sync.Mutex
	out      Store
	key      sign.Key
	head     text.RecordingPiece // of the next piece
	half     text.Random
	aead     cipher.AEAD
	zip      *flate.Writer
	buf      []byte
	begun    time.Time
	start    time.Duration
	last     time.Duration // of the last event
	opened   time.Duration // of the first event in buf
	now      func() time.Duration
	pending  []byte // finished piece that isn't stored yet
	gap      uint64
	from, to uint64
	err      error // of the last attempt to store
	ended    bool
	size     []byte // the last SizeData
	seen     bool   // Seen was called, or something has come that somebody could see
	blank    bool   // pictures don't count for that
	since    int    // bytes of output since playing could begin
	marks    []byte // notes, gaps and files once more, for the end piece
	more     uint64 // so many lines don't fit in there
	where    []byte // the pieces in which they lie, as More has them
	lies     uint64 // the last one of these
}

// NewWriter begins the recording of the session that this ticket opens. key is the device's,
// list the newest one that it has accepted (Next).
func NewWriter(out Store, key sign.Key, list text.RecordingViewers, ticket text.Signed) (*Writer, error) {
	return newWriter(out, key, list, ticket, clock.Now)
}

func newWriter(out Store, key sign.Key, list text.RecordingViewers, ticket text.Signed, now func() time.Duration) (*Writer, error) {
	t, err := text.Read[text.TicketSession](ticket.Text)
	if err != nil {
		return nil, err
	}
	if t.MainKey != list.MainKey {
		return nil, errors.New("recording: the list of viewers is of another server")
	}
	var mine, half text.Random
	rand.Read(mine[:])
	rand.Read(half[:])
	aead, check, err := contentKey(mine, half, t.Session)
	if err != nil {
		return nil, err
	}
	start := text.RecordingStart{Ticket: ticket, Check: check}
	if start.Key, err = keyHash(list); err != nil {
		return nil, err
	}
	if start.Half, err = lock.Seal(list.Key, lockHalf(list, start.Key, t.Session), mine[:]); err != nil {
		return nil, err
	}
	w := &Writer{out: out, key: key, half: half, aead: aead, begun: time.Now(), start: now(), now: now,
		head: text.RecordingPiece{MainKey: t.MainKey, Session: t.Session, Start: &start}}
	w.zip, _ = flate.NewWriter(io.Discard, flate.BestSpeed)
	w.write(nil)
	return w, w.err
}

// Seen says that somebody could see something from now on, or does something. Output, files and pictures say it by
// themselves: in doubt it was seen.
func (w *Writer) Seen() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.see()
}

func (w *Writer) see() {
	if w.seen || w.ended {
		return
	}
	w.seen = true
	w.event(Seen, nil)
	if m, ok := w.out.(Marks); ok {
		m.Seen()
	}
}

// Blank is for pictures that show nothing yet but an empty window. They count only after Seen.
func (w *Writer) Blank() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.blank = true
}

// WasSeen says whether there was anything, also after the end.
func (w *Writer) WasSeen() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen
}

func lockHalf(list text.RecordingViewers, key text.Hash, session text.ID) text.LockRecordingHalf {
	return text.LockRecordingHalf{LockFor: text.LockFor{Server: list.Server, Recipient: key, Item: session.String()}}
}

func contentKey(mine, half text.Random, session text.ID) (cipher.AEAD, text.Hash, error) {
	secret := append(mine[:], half[:]...)
	key, e1 := hkdf.Key(sha512.New384, secret, session[:], "proidentity-access-recording-key-v1", 32)
	check, e2 := hkdf.Key(sha512.New384, secret, session[:], "proidentity-access-recording-check-v1", 32)
	if err := errors.Join(e1, e2); err != nil {
		return nil, text.Hash{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, text.Hash{}, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, text.Hash(check), err
}

// Output adds terminal output, byte for byte. A character that is split between two reads
// stays split, and the player puts it together.
func (w *Writer) Output(p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.see()
	for len(p) > 0 {
		n := min(len(p), PieceSize/2)
		w.event(Output, p[:n])
		p = p[n:]
		if w.since += n; w.since >= BeginAfter && w.size != nil && w.begin() {
			w.event(Resize, w.size)
			w.since = 0
		}
	}
}

// begin closes the present piece. What comes now stands first in the next one.
func (w *Writer) begin() bool {
	if w.flush(); w.pending != nil || w.gap > 0 {
		return false
	}
	w.head.Begins = true
	return true
}

func (w *Writer) Resize(cols, rows uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.size = SizeData(cols, rows)
	w.event(Resize, w.size)
}

// Picture adds a part of a picture. False: it couldn't be recorded, and so the next ones mean
// nothing before there is a whole one again.
func (w *Writer) Picture(p []byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.blank {
		w.see()
	}
	return w.kept(Picture, p)
}

// Whole is Picture for the first part of a whole one. Playing can begin with it.
func (w *Writer) Whole(p []byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.blank {
		w.see()
	}
	w.begin()
	return w.kept(Picture, p)
}

// File adds a line about a file. False: it couldn't be recorded, and so the file mustn't go on. over: it is
// the second one about this file, which takes the place of the first one.
func (w *Writer) File(fact []byte, over bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.see(); w.err != nil || !w.kept(File, fact) {
		return false
	}
	if over && w.lies > 0 {
		w.more++
	}
	return true
}

func (w *Writer) kept(kind byte, p []byte) bool {
	gap := w.gap
	w.event(kind, p)
	return w.gap == gap && !w.ended
}

func (w *Writer) Note(words string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.event(Note, []byte(words[:min(len(words), 1000)]))
}

// NoteNow is Note for something that nobody hears of but from the recording. False: it isn't stored, so it mustn't
// happen.
func (w *Writer) NoteNow(words string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	ok := w.kept(Note, []byte(words[:min(len(words), 1000)]))
	w.flush()
	return ok && w.err == nil
}

// Trouble is why nothing can be stored now, or nil.
func (w *Writer) Trouble() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *Writer) event(kind byte, data []byte) {
	if w.ended {
		return
	}
	t := max(w.now()-w.start, w.last)
	w.last = t
	if len(w.buf)+len(data)+32 > PieceSize {
		w.flush()
	}
	if w.gap > 0 || len(w.buf)+len(data)+32 > PieceSize { // only while storing fails
		if w.gap == 0 {
			w.from = uint64(t / time.Millisecond)
		}
		w.gap += uint64(len(data))
		w.to = uint64(t / time.Millisecond)
		return
	}
	w.add(kind, t, data)
	if t-w.opened >= PieceAge {
		w.flush()
	}
}

func (w *Writer) add(kind byte, t time.Duration, data []byte) {
	if len(w.buf) == 0 {
		w.opened = t
	}
	at := len(w.buf)
	w.buf = binary.AppendUvarint(append(w.buf, kind), uint64(t/time.Millisecond))
	w.buf = append(binary.AppendUvarint(w.buf, uint64(len(data))), data...)
	if !isMark(kind) {
		return
	}
	if e := w.buf[at:]; w.lies == 0 && len(w.marks)+len(e) <= maxMarks {
		w.marks = append(w.marks, e...)
		return
	}
	// Nothing is left out unnoticed: many small files could hide one that nobody should see.
	if kind != File && kind != Seen { // File counts those itself
		w.more++
	}
	if n := w.head.Number; n != w.lies {
		w.where, w.lies = binary.AppendUvarint(w.where, n-w.lies), n
	}
}

func isMark(kind byte) bool { return kind == Note || kind == Gap || kind == File || kind == Seen }

// Tick closes a piece that is old enough and tries again to store one that failed. The agent
// calls it every second, so a quiet terminal is written too.
func (w *Writer) Tick() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending != nil || len(w.buf) > 0 && w.now()-w.start-w.opened >= PieceAge {
		w.flush()
	}
}

// End writes what is left and the signed end piece. If that fails, the recording stays
// without an end and shows as incomplete.
func (w *Writer) End(why string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ended {
		return w.err
	}
	if m, ok := w.out.(Marks); ok && !w.seen {
		m.Nothing(why)
	}
	w.flush()
	w.event(Note, []byte("end "+why))
	w.flush()
	if w.err == nil {
		w.head.End, w.head.Begins = true, false
		if w.lies > 0 {
			b := append(binary.BigEndian.AppendUint64(nil, w.more), w.where...)
			w.marks = binary.AppendUvarint(append(w.marks, More), uint64(w.last/time.Millisecond))
			w.marks = append(binary.AppendUvarint(w.marks, uint64(len(b))), b...)
		}
		w.write(w.marks)
	}
	w.ended = true
	return w.err
}

// Cut stops the recording without an end piece, because the shell may have shown more than
// anybody knows. So it shows as incomplete, and the last note says why.
func (w *Writer) Cut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.see() // nobody knows
	w.event(Note, []byte("cut"))
	w.flush()
	w.ended = true
}

// flush stores the waiting piece first and then what is in the buffer.
func (w *Writer) flush() {
	if w.pending != nil && !w.store() {
		return
	}
	if len(w.buf) > 0 {
		w.write(w.buf)
		w.buf = w.buf[:0]
	}
	if w.err == nil && w.gap > 0 {
		b := binary.BigEndian.AppendUint64(nil, w.gap)
		w.add(Gap, w.last, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(b, w.from), w.to))
		w.gap = 0
	}
}

func (w *Writer) write(events []byte) {
	var z bytes.Buffer
	w.zip.Reset(&z)
	_, _ = w.zip.Write(events)
	_ = w.zip.Close()
	contents := w.aead.Seal(nil, nonce(w.head.Number), z.Bytes(), nil)
	w.head.Time = uint64(w.begun.Add(w.now() - w.start).UnixMilli())
	w.head.Contents = sha256.Sum256(contents)
	s, err := w.key.Sign(w.head)
	if err != nil {
		w.err = err
		return
	}
	// From here on the piece never changes, also if it has to be stored again. Other contents
	// under the same number would use a nonce twice.
	w.pending = join(s, contents)
	sum := text.Hash(sha256.Sum256(s.Text))
	w.head.Previous, w.head.Start, w.head.Begins = &sum, nil, false
	w.head.Number++
	w.store()
}

func (w *Writer) store() bool {
	var err error
	if n := w.head.Number - 1; n == 0 {
		err = w.out.Begin(w.pending, w.half)
	} else {
		err = w.out.Piece(n, w.pending)
	}
	if err != nil {
		w.err = fmt.Errorf("recording: %w", err)
		return false
	}
	w.pending, w.err = nil, nil
	return true
}

// The key belongs to one recording only and numbers never repeat, so the number is a safe
// nonce. After a restart the agent doesn't go on with a recording.
func nonce(n uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4), n) }

// A piece as it is stored and sent. In a file and in an answer they stand one behind the
// other:
//
//	length of the rest (4) | length (4) | text | ML-DSA-65 (3,309) | length (1) | ECDSA | encrypted contents
func join(s text.Signed, contents []byte) []byte {
	b := binary.BigEndian.AppendUint32(make([]byte, 4), uint32(len(s.Text)))
	b = append(append(b, s.Text...), s.PQ[:]...)
	b = append(append(append(b, byte(len(s.Classic))), s.Classic...), contents...)
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	return b
}

var errDamaged = errors.New("recording: this isn't a piece")

func split(b []byte) (s text.Signed, contents []byte, err error) {
	if len(b) < 8 || uint64(binary.BigEndian.Uint32(b)) != uint64(len(b)-4) {
		return s, nil, errDamaged
	}
	n := uint64(binary.BigEndian.Uint32(b[4:]))
	b = b[8:]
	if uint64(len(b)) < n+uint64(len(s.PQ))+1 {
		return s, nil, errDamaged
	}
	s.Text, b = b[:n], b[n:]
	b = b[copy(s.PQ[:], b):]
	n, b = uint64(b[0]), b[1:]
	if uint64(len(b)) < n {
		return s, nil, errDamaged
	}
	s.Classic = b[:n]
	return s, b[n:], nil
}

// ReadPiece reads the next piece from a file or an answer. io.EOF: there is none.
func ReadPiece(in io.Reader) ([]byte, error) {
	b := make([]byte, 4)
	if _, err := io.ReadFull(in, b); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(b)
	if n > MaxPiece {
		return nil, errDamaged
	}
	b = append(b, make([]byte, n)...)
	if _, err := io.ReadFull(in, b[4:]); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}

// Head is what a piece says about itself, with the signature checked. The server uses it to
// put pieces in their place. It proves only who made this piece, not that none is missing: that
// is what Play finds out, in the viewer's app.
func Head(device text.Pair, piece []byte) (text.RecordingPiece, error) {
	s, contents, err := split(piece)
	if err != nil {
		return text.RecordingPiece{}, err
	}
	h, err := sign.Open[text.RecordingPiece](device, s)
	if err == nil && h.Contents != sha256.Sum256(contents) {
		err = errors.New("recording: the contents were changed")
	}
	return h, err
}
