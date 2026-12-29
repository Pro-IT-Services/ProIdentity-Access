package tiles

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// desktop is a window with text on a plain background, and a photo.
func desktop(w, h, scrolled int) *Image {
	p, r := New(w, h), rand.New(rand.NewPCG(1, 2))
	for y := range h {
		line := rand.New(rand.NewPCG(uint64(y+scrolled), 3))
		for x := range w {
			c := []byte{0x40, 0x30, 0x20}
			switch {
			case x < w/2 && line.IntN(4) == 0:
				c = []byte{0, 0, 0}
			case x < w/2:
				c = []byte{0xff, 0xff, 0xff}
			case x > w-150 && y > h-150:
				c = []byte{byte((w - x) + r.IntN(9)), byte((h - y) + r.IntN(9)), byte((w - x + h - y) / 2)}
			}
			copy(p.Pix[(y*w+x)*4:], c)
		}
	}
	return p
}

// differ says by how much two pictures differ between these columns, at most and on average.
func differ(a, b *Image, x0, x1 int) (most, average int) {
	for y := range a.H {
		for i, c := range a.row(x0, x1, y) {
			if i%4 != 3 {
				d := max(int(c), int(b.row(x0, x1, y)[i])) - min(int(c), int(b.row(x0, x1, y)[i]))
				most = max(most, d)
				average += d
			}
		}
	}
	return most, average / (a.H * (x1 - x0) * 3)
}

func blank(p *Image) bool { return !slices.ContainsFunc(p.Pix, func(b byte) bool { return b != 0 }) }

// The first picture, the same again, scrolled text, another size.
func TestPictures(t *testing.T) {
	e := NewEncoder()
	var seen *Image
	size := func(p *Image, whole bool) (n int) {
		t.Helper()
		parts, all, err := e.Encode(p, whole)
		if err != nil || all != blank(seen) {
			t.Fatal(all, err)
		}
		for _, d := range parts {
			if err := Decode(seen, d); err != nil {
				t.Fatal(err)
			}
			n += len(d)
		}
		if d, _ := differ(p, seen, 0, p.W/3); d != 0 {
			t.Errorf("the text isn't exact: %d", d)
		}
		if _, d := differ(p, seen, p.W/3, p.W); d > 2 {
			t.Errorf("the photo is wrong by %d", d)
		}
		return n
	}
	seen = New(1000, 700)
	all := size(desktop(1000, 700, 0), false)
	if n := size(desktop(1000, 700, 0), false); n != 0 {
		t.Error("nothing has changed, and still", n, "bytes")
	}
	if n := size(desktop(1000, 700, 30), false); n > all/4 {
		t.Errorf("scrolling takes %d bytes, everything %d", n, all)
	}
	seen = New(1000, 700)
	size(desktop(1000, 700, 30), true)
	seen = New(333, 201)
	size(desktop(333, 201, 0), false)
}

// Noise is the largest picture that there is. Each part still has its limit.
func TestNoise(t *testing.T) {
	p, r := New(1920, 200), rand.New(rand.NewPCG(5, 6))
	for i := range p.Pix {
		p.Pix[i] = byte(r.Uint32())
	}
	e := NewEncoder()
	parts, _, err := e.Encode(p, false)
	if err != nil || len(parts) < 2 {
		t.Fatal(len(parts), err)
	}
	size := func(parts [][]byte) int { return len(bytes.Join(parts, nil)) }
	// The recording may have half of it in a second. The next one is coarser, and nothing changed costs nothing.
	n := size(parts)
	if open, held := e.Rest(n / 2); open != time.Second || held < 900*time.Millisecond || held > 1100*time.Millisecond {
		t.Error("the pause after it:", open, held)
	}
	if next, _, err := e.Encode(p, true); err != nil || size(next) > n/2 {
		t.Error("it isn't coarser:", size(next), n, err)
	}
	if _, _, err := e.Encode(p, false); err != nil {
		t.Fatal(err)
	}
	if open, held := e.Rest(n / 2); open != 0 || held != 0 {
		t.Error("the pause after nothing:", open, held)
	}
	if next, _, err := e.Encode(p, true); err != nil || size(next) != n {
		t.Error("it stays coarse:", size(next), n, err)
	}
	seen := New(p.W, p.H)
	for _, d := range parts {
		if err := Decode(seen, d); err != nil {
			t.Fatal(err)
		}
	}
}

// A hacked device sends whatever it likes. Decode says no and never reaches outside.
func TestDamaged(t *testing.T) {
	parts, _, err := NewEncoder().Encode(desktop(300, 200, 0), false)
	if err != nil {
		t.Fatal(err)
	}
	good := bytes.Join(parts[:1], nil)
	if Decode(New(299, 200), good) == nil && Decode(New(100, 100), good) == nil {
		t.Error("a picture for a larger screen is drawn")
	}
	r := rand.New(rand.NewPCG(7, 8))
	for range 2000 {
		b := bytes.Clone(good)
		b[r.IntN(len(b))] ^= byte(1 + r.IntN(255))
		_ = Decode(New(300, 200), b[:1+r.IntN(len(b))])
	}
	for name, l := range map[string][]byte{
		"outside":           {kindMove, 0, 0, 0, 0, 0xff, 0x7f, 10, 0, 1, 0},
		"tile outside":      {kindExact, 0xff, 0xff, 0, 0, 4, 0, 4, 0, 1, 0},
		"no such kind":      {9, 0, 0},
		"colours are there": {kindExact, 0, 0, 0, 0, 4, 0, 4, 0, 1, 0},
	} {
		e := NewEncoder()
		e.list = l
		if err := e.close(); err != nil {
			t.Fatal(err)
		}
		if Decode(New(300, 200), e.parts[0]) == nil {
			t.Error(name)
		}
	}
}
