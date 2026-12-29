package rdphelper

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"proidentity/remote/screen"
	"proidentity/remote/text"
)

func TestLines(t *testing.T) {
	var in bytes.Buffer
	h := New(&in, strings.NewReader("size 1280 800\n"), nil)
	said := func(want string) {
		t.Helper()
		if got := in.String(); got != want {
			t.Errorf("%q, not %q", got, want)
		}
		in.Reset()
	}
	l := Login{User: `SRV-01\anna`, Password: "go\nquit", Certificate: text.Hash{0xab}, Layout: 0x41b, Scale: 150, Width: 1280, Height: 800, From: true}
	if err := h.SignIn(l); err != nil {
		t.Fatal(err)
	}
	said("user YW5uYQ==\ndomain U1JWLTAx\npassword Z28KcXVpdA==\ncertificate ab" + strings.Repeat("00", 31) + "\nlayout 41b\nscale 150\nfiles 0 1\nsize 1280 800\ngo\n")
	if _, err := h.Next(); err != nil {
		t.Fatal(err)
	}
	for _, i := range []screen.Input{{Kind: screen.KeyEvent, Code: 29, Down: true}, {Kind: screen.ButtonEvent, X: 5, Y: 6, Code: 1, Down: true}, {Kind: screen.ButtonEvent, X: 7, Y: 8, Code: 1}, {Kind: screen.LetGo}, {Kind: screen.LetGo}} {
		if err := h.Input(i); err != nil {
			t.Error(err)
		}
	}
	said("key 29 1\nbutton 1 1 5 6\nbutton 1 0 7 8\nkey 29 0\n")
	if err := h.Locks(false, true, true); err != nil {
		t.Error(err)
	}
	said("locks 6\n")
	for what, err := range map[string]error{
		"a character":            h.Input(screen.Input{Kind: screen.CharEvent, Code: 'a'}),
		"a key that isn't there": h.Input(screen.Input{Kind: screen.KeyEvent, Code: 0x200}),
		"beside the desktop":     h.Input(screen.Input{Kind: screen.MoveEvent, X: 1280}),
		"a size without end":     h.Resize(7680, 4320),
		"a text without end":     h.Paste(strings.Repeat("x", screen.MaxText+1)),
		"no password":            h.SignIn(Login{User: "anna", Width: 1280, Height: 800}),
	} {
		if err == nil {
			t.Errorf("%s goes to the helper", what)
		}
	}
	said("")
}

// The helper was taken over by a hostile server. The app believes only what has the right form.
func TestHostileHelper(t *testing.T) {
	for _, s := range []string{"", "size 9000 800", "size 1280 800 1", "text !", "text " + strings.Repeat("A", maxLine), "drawn 1", "trust this certificate? y", "ended -1", "text AAAA",
		"want 1 2 3", "want 1 2 3 4 5", "want 1 2 -3 4", "large 1", "bytes 1 !", "refuse", "list !", "taken 1", "files C:"} {
		if e, err := New(io.Discard, strings.NewReader(s+"\n"), nil).Next(); err == nil {
			t.Errorf("%.30q: %+v", s, e)
		}
	}
}

// What the agent gives in comes out as a picture. When the helper is gone, that is an error.
func TestDrawer(t *testing.T) {
	memory := make([]byte, Memory)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	socketR, socketW := io.Pipe()
	go func() { // the helper
		r := bufio.NewReader(inR)
		for l := ""; l != "feed\n"; l, _ = r.ReadString('\n') {
		}
		_, _ = io.WriteString(outW, "size 300 200\n")
		var n uint32
		var at [2]uint32
		_, _ = binary.Read(socketR, binary.LittleEndian, &n), binary.Read(socketR, binary.LittleEndian, &at)
		if n != 0 || at != [2]uint32{7, 9} {
			t.Error("the pointer:", n, at)
		}
		memory[head+stride+4] = 6
		_, _ = io.WriteString(outW, "moved\n")
		_ = binary.Read(socketR, binary.LittleEndian, &n)
		_, _ = io.CopyN(io.Discard, socketR, int64(n))
		memory[head+stride+4] = byte(n) // blue, second point of the second line
		_, _ = io.WriteString(outW, "drawn\n")
		_, _ = socketR.Read(make([]byte, 1))
		outW.Close()
	}()
	d, err := New(inW, outR, memory).Feed(socketW)
	if err != nil {
		t.Fatal(err)
	}
	if im, _, err := d.Next(); im != nil || err != nil {
		t.Error("nothing was drawn yet:", im, err)
	}
	if err := d.Mouse(7, 9); err != nil { // the pointer alone gives a picture, too, but it isn't painted
		t.Fatal(err)
	}
	moves := 0
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		im, painted, err := d.Next()
		if err != nil || time.Now().After(end) {
			t.Fatal("no picture:", err)
		}
		if im != nil {
			if im.W != 300 || im.H != 200 || im.Pix[300*4+4] != 6 || painted != (moves == 1) {
				t.Errorf("%d x %d, %d, painted %v", im.W, im.H, im.Pix[300*4+4], painted)
			}
			if moves == 1 {
				break
			}
			moves++
			if err := d.Feed([]byte("packet")); err != nil {
				t.Fatal(err)
			}
		}
	}
	memory[number] = 1 // it changes all the time
	d.drawn.Store(true)
	if im, painted, err := d.Next(); im != nil || painted || err != nil {
		t.Error("painted, without a picture:", im, painted, err)
	}
	memory[number] = 2
	if im, painted, err := d.Next(); im == nil || !painted || err != nil {
		t.Error("the picture after it:", painted, err)
	}
	d.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, _, err := d.Next(); err != nil {
			break
		} else if time.Now().After(end) {
			t.Fatal("nobody notices that the helper is gone")
		}
	}
}
