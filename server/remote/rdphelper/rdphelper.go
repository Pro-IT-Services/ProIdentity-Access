// Package rdphelper is the language of the RDP helper: FreeRDP in a closed process of its own (rdphelper.exe, on a
// Mac rdphelper). The app uses one for each desktop, and the agent on Windows one for each that it records. Both
// start it with Start (start_windows.go, start_darwin.go), which makes its box. The helper opens nothing by itself. Whoever starts it gives it a connected socket with the bytes of this one session, a piece
// of memory for the picture, and standard input and output for the lines below. On its command line stand only
// the numbers of socket and memory.
//
// To the helper, one thing in each line. TEXT is base64 of UTF-8:
//
//	user, domain, password TEXT · certificate HEX · layout HEX · scale PERCENT · size W H     before the next one
//	files TO FROM      the same: whether files may be copied to Windows and from it, 0 or 1. Without it none
//	go                 signs in with that (only NLA) and shows the desktop. No other certificate counts
//	feed               instead of go: the socket brings packets of Windows, each with its length before it
//	                   (4 bytes, little endian). It only draws them and says nothing into the socket. The
//	                   length 0 isn't a packet: two numbers of 4 bytes follow, the place of the pointer. It
//	                   takes no line after this one
//	key CODE 0|1       the key at this place of the keyboard: Windows' scan code, and 256 more for "extended"
//	locks N            what is switched on at the keyboard: 1 scroll lock, 2 num lock, 4 caps lock
//	mouse X Y · button N 0|1 X Y · wheel D X Y · across D X Y      as in screen.Input
//	size W H           another size of the window
//	paste TEXT         offers this text to Windows, and no other until the next one
//	copy               asks for the text that lies in Windows' clipboard
//	offer LIST         offers these files instead of a text: base64 of files.List. When Windows has read it, the
//	                   offer is over
//	nothing            offers nothing any more
//	bytes N DATA · refuse N      the answer to want and large, in base64
//	list               asks for the list of files in Windows' clipboard, and keeps them there until the next one
//	want N FILE AT SIZE          asks for a piece of the file at this place in the list
//	enough             these files are needed no more
//
// From the helper:
//
//	open               signed in, the desktop is there
//	size W H           of the desktop from now on
//	drawn              the picture in the memory has changed
//	moved              the same, but it was only the pointer, or the desktop is new and still empty
//	offered            Windows has taken what was pasted: only now Ctrl+V is pressed
//	news               there is another text in Windows' clipboard. It stays there until somebody asks for it
//	text TEXT · long   the answer to copy · the text is longer than screen.MaxText
//	files              there are other files in Windows' clipboard, and no text
//	list LIST · many   the answer to list. Empty: there are none · more than files.MaxFiles
//	bytes N DATA · refuse N      the answer to want
//	taken              Windows has read the list that was offered
//	want N FILE AT SIZE · large N FILE     Windows asks for a piece of such a file, or for its size (8 bytes)
//	over               Windows needs these files no more
//	ended NUMBER       why it is over (freerdp_get_last_error, reach.WhyOf). Nothing comes after it
//
// The app also uses the helper of a newer agent, so the language only grows: a newer helper understands an older app, and says nothing new to
// one that hasn't asked for it.
//
// Every question of FreeRDP is answered with no. Anything else in either direction ends the helper: it reads
// what a hostile server sends, so nothing that it says is believed without a look.
package rdphelper

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"proidentity/remote/screen"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/text"
)

const (
	// The desktop may have so many points, whatever Windows or the other side want.
	MaxWidth, MaxHeight = 3840, 2160
	minSide             = 200

	// The memory: 64 bytes, of which the number at place 16 is odd while the picture changes, then the lines,
	// each as long as the longest: blue, green, red and one byte without meaning.
	head   = 64
	number = 16
	stride = MaxWidth * 4
	Memory = head + stride*MaxHeight

	maxLine = 8 << 20 // a list of files.MaxFiles in base64
)

// Fits says whether a desktop may have this size.
func Fits(w, h uint32) bool {
	return w >= minSide && h >= minSide && w <= MaxWidth && h <= MaxHeight
}

// Login is what the person has typed, and what the app knows itself. It goes nowhere else, and into no file.
type Login struct {
	User          string // also with a domain or computer before it: SRV-01\anna, or anna@example.com
	Password      string
	Certificate   text.Hash // reach.Session.Certificate
	Layout        uint32    // of the keyboard here, as Windows numbers it
	Scale         uint32    // how large Windows draws letters, in percent. 0 is 100
	Width, Height uint32
	To, From      bool // files may be copied to Windows, and from it
	// Name is what this computer calls itself there: a random one of our program on that server, which finds the desktop by it (reach.Ready). Empty: its own.
	Name string
}

// The words from the helper.
const (
	Open    = "open"
	Size    = "size" // Event.Width and Height
	Drawn   = "drawn"
	Moved   = "moved"
	Offered = "offered"
	News    = "news"
	Text    = "text" // Event.Text
	Long    = "long"
	Ended   = "ended" // Event.Number

	// For a Clipboard.
	Files  = "files"
	List   = "list" // Event.Data
	Many   = "many"
	Bytes  = "bytes"  // Event.Number and Data
	Refuse = "refuse" // Event.Number
	Taken  = "taken"
	Want   = "want"  // Event.Number, File, At and Size
	Large  = "large" // Event.Number and File
	Over   = "over"
)

type Event struct {
	Is            string
	Width, Height uint32
	Text          string
	Number        uint32
	Data          []byte
	File, Size    uint32
	At            uint64
}

// Helper is one that runs. One goroutine calls Next, any may call the rest.
type Helper struct {
	out    *bufio.Scanner
	memory []byte

	mu            sync.Mutex
	in            io.Writer
	width, height uint32
	down          map[string]string // what is held, and how it is let go
}

// New is for a helper that was just started. memory has Memory bytes.
func New(in io.Writer, out io.Reader, memory []byte) *Helper {
	s := bufio.NewScanner(out)
	s.Buffer(nil, maxLine)
	return &Helper{in: in, out: s, memory: memory, down: map[string]string{}}
}

func (h *Helper) say(format string, a ...any) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := fmt.Fprintf(h.in, format+"\n", a...)
	return err
}

func code[T string | []byte](s T) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func bit(on bool) int {
	if on {
		return 1
	}
	return 0
}

var errSize = errors.New("rdphelper: a desktop can't have this size")

// SignIn begins the session. Whether it opens says Next.
func (h *Helper) SignIn(l Login) error {
	domain, user, ok := strings.Cut(l.User, `\`)
	if !ok {
		domain, user = "", l.User
	}
	if user == "" || l.Password == "" || strings.ContainsRune(l.User+l.Password, 0) {
		return errors.New("rdphelper: user or password is missing")
	}
	if !Fits(l.Width, l.Height) {
		return errSize
	}
	name := ""
	if l.Name != "" {
		name = "name " + code(l.Name) + "\n"
	}
	return h.say("user %s\ndomain %s\npassword %s\ncertificate %x\nlayout %x\nscale %d\nfiles %d %d\nsize %d %d\n%sgo", code(user), code(domain), code(l.Password), l.Certificate[:], l.Layout,
		min(max(l.Scale, 100), 500), bit(l.To), bit(l.From), l.Width, l.Height, name)
}

// Next waits for what the helper says next. After an error, or Ended, the caller ends the process.
func (h *Helper) Next() (e Event, err error) {
	if !h.out.Scan() {
		return e, errors.Join(h.out.Err(), io.ErrUnexpectedEOF)
	}
	word, rest, _ := strings.Cut(h.out.Text(), " ")
	switch e.Is = word; word {
	case Open, Drawn, Moved, Offered, News, Long, Files, Many, Taken, Over:
		if rest == "" {
			return e, nil
		}
	case Size:
		w, height, _ := strings.Cut(rest, " ")
		a, e1 := strconv.ParseUint(w, 10, 16)
		b, e2 := strconv.ParseUint(height, 10, 16)
		if e.Width, e.Height = uint32(a), uint32(b); e1 == nil && e2 == nil && Fits(e.Width, e.Height) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.width, h.height = e.Width, e.Height
			return e, nil
		}
	case Text:
		b, err := base64.StdEncoding.DecodeString(rest)
		if e.Text = string(b); err == nil && screen.CheckText(e.Text) == nil {
			return e, nil
		}
	case List:
		if e.Data, err = base64.StdEncoding.DecodeString(rest); err == nil {
			return e, nil
		}
	case Bytes:
		n, data, _ := strings.Cut(rest, " ")
		e.Data, err = base64.StdEncoding.DecodeString(data)
		if err == nil && numbers(n, &e.Number) {
			return e, nil
		}
	case Want:
		if numbers(rest, &e.Number, &e.File, &e.At, &e.Size) {
			return e, nil
		}
	case Large:
		if numbers(rest, &e.Number, &e.File) {
			return e, nil
		}
	case Ended, Refuse:
		if numbers(rest, &e.Number) {
			return e, nil
		}
	}
	return Event{}, fmt.Errorf("rdphelper: the helper says %q", h.out.Text()[:min(len(h.out.Text()), 40)])
}

// numbers reads exactly these, with a space between them.
func numbers(s string, to ...any) bool {
	words := strings.Split(s, " ")
	if len(words) != len(to) {
		return false
	}
	for i, w := range words {
		var n uint64
		var err error
		switch t := to[i].(type) {
		case *uint32:
			n, err = strconv.ParseUint(w, 10, 32)
			*t = uint32(n)
		case *uint64:
			*t, err = strconv.ParseUint(w, 10, 64)
		}
		if err != nil {
			return false
		}
	}
	return true
}

// Input is one event of mouse or keyboard, already checked for its place. Unlike for a screen, Code of a
// KeyEvent is the scan code: Windows there has the keyboard of the admin (Login.Layout), so every key does
// what it does here. There are no characters.
func (h *Helper) Input(i screen.Input) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i.X >= max(h.width, 1) || i.Y >= max(h.height, 1) {
		return errors.New("rdphelper: beside the desktop")
	}
	var lines []string
	press := func(line string, down bool) {
		delete(h.down, line)
		if !down {
			lines = append(lines, fmt.Sprintf(line, 0))
			return
		}
		h.down[line] = fmt.Sprintf(line, 0)
		lines = append(lines, fmt.Sprintf(line, 1))
	}
	switch {
	case i.Kind == screen.MoveEvent:
		lines = []string{fmt.Sprintf("mouse %d %d", i.X, i.Y)}
	case i.Kind == screen.ButtonEvent && i.Code >= 1 && i.Code <= 5:
		h.releaseButton(i.Code)
		press(fmt.Sprintf("button %d %%d %d %d", i.Code, i.X, i.Y), i.Down)
	case i.Kind == screen.WheelEvent:
		lines = []string{fmt.Sprintf("wheel %d %d %d", int32(i.Code), i.X, i.Y)}
	case i.Kind == screen.WheelAcross:
		lines = []string{fmt.Sprintf("across %d %d %d", int32(i.Code), i.X, i.Y)}
	case i.Kind == screen.KeyEvent && i.Code&^0x100 >= 1 && i.Code&^0x100 <= 0x7f:
		press(fmt.Sprintf("key %d %%d", i.Code), i.Down)
	case i.Kind == screen.Attention: // Ctrl, Alt, Del
		lines = []string{"key 29 1", "key 56 1", "key 339 1", "key 339 0", "key 56 0", "key 29 0"}
	case i.Kind == screen.LetGo:
		for _, off := range h.down {
			lines = append(lines, off)
		}
		clear(h.down)
	default:
		return errors.New("rdphelper: this isn't an input")
	}
	_, err := io.WriteString(h.in, strings.Join(append(lines, ""), "\n"))
	return err
}

// releaseButton forgets where a button was pressed. The caller holds mu.
func (h *Helper) releaseButton(n uint32) {
	for line := range h.down {
		if strings.HasPrefix(line, fmt.Sprintf("button %d ", n)) {
			delete(h.down, line)
		}
	}
}

// Locks says what is switched on at the keyboard here, so that letters and digits come out the same there.
func (h *Helper) Locks(scroll, num, caps bool) error {
	n := 0
	for i, on := range []bool{scroll, num, caps} {
		if on {
			n |= 1 << i
		}
	}
	return h.say("locks %d", n)
}

// Resize asks Windows for another size.
func (h *Helper) Resize(w, height uint32) error {
	if !Fits(w, height) {
		return errSize
	}
	return h.say("size %d %d", w, height)
}

// Paste offers a text, always because the person has pressed Ctrl+V here. The caller presses it there only
// after Offered. Copy asks for the text there, always because of a Ctrl+C or a click here.
func (h *Helper) Paste(s string) error {
	if err := screen.CheckText(s); err != nil {
		return err
	}
	return h.say("paste %s", code(s))
}

func (h *Helper) Copy() error { return h.say("copy") }

// Picture is a copy of what stands in the memory, for tiles.Encoder. Nil: just now it changes all the time, and
// Drawn comes once more.
func (h *Helper) Picture() *tiles.Image {
	h.mu.Lock()
	w, height := int(h.width), int(h.height)
	h.mu.Unlock()
	if w == 0 {
		return nil
	}
	n := (*uint32)(unsafe.Pointer(&h.memory[number]))
	im := tiles.New(w, height)
	for range 20 {
		before := atomic.LoadUint32(n)
		for y := range height {
			copy(im.Pix[y*w*4:(y+1)*w*4], h.memory[head+y*stride:])
		}
		if before&1 == 0 && atomic.LoadUint32(n) == before {
			for i := 3; i < len(im.Pix); i += 4 {
				im.Pix[i] = 0
			}
			return im
		}
	}
	return nil
}

// Drawer is a helper that only draws. It is the rdp.Pictures of the agent.
type Drawer struct {
	h     *Helper
	to    io.WriteCloser
	drawn atomic.Bool // the desktop
	moved atomic.Bool // the pointer
	over  atomic.Pointer[error]
}

// Feed makes one. to is the other end of the helper's socket.
func (h *Helper) Feed(to io.WriteCloser) (*Drawer, error) {
	if err := h.say("size %d %d\nfeed", 1280, 800); err != nil {
		return nil, err
	}
	d := &Drawer{h: h, to: to}
	go func() {
		for {
			e, err := h.Next()
			if err == nil && e.Is == Ended {
				err = fmt.Errorf("rdphelper: it can't draw any more (%#x)", e.Number)
			}
			if err != nil {
				d.over.Store(&err)
				return
			}
			switch e.Is {
			case Drawn:
				d.drawn.Store(true)
			case Moved:
				d.moved.Store(true)
			}
		}
	}()
	return d, nil
}

// Everything for a drawer goes through its socket, so Close frees whoever waits because it takes nothing.
func (d *Drawer) Feed(packet []byte) error {
	return d.give(append(binary.LittleEndian.AppendUint32(nil, uint32(len(packet))), packet...))
}

// Mouse says where the pointer is. Windows sends only what it looks like, and leaves drawing it to the helper.
func (d *Drawer) Mouse(x, y uint32) error {
	return d.give(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(make([]byte, 4, 12), x), y))
}

func (d *Drawer) give(b []byte) error {
	if err := d.over.Load(); err != nil {
		return *err
	}
	_, err := d.to.Write(b)
	return err
}

// Next is for rdp.Pictures.
func (d *Drawer) Next() (im *tiles.Image, painted bool, err error) {
	if err := d.over.Load(); err != nil {
		return nil, false, *err
	}
	moved := d.moved.Swap(false)
	if painted = d.drawn.Swap(false); !painted && !moved {
		return nil, false, nil
	}
	if im = d.h.Picture(); im == nil { // it changes just now, so all of it the next time
		if painted {
			d.drawn.Store(true)
		} else {
			d.moved.Store(true)
		}
		return nil, false, nil
	}
	return im, painted, nil
}

func (d *Drawer) Close() error { return d.to.Close() }
