package remote

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"math/rand"
	"os"
	"testing"

	"proidentity/remote/screen/tiles"
)

// samples are pictures for the test of the page (cases.mjs), which draws them itself. So both
// sides agree on what is right.
type samples struct {
	Pictures []Picture         `json:"pictures"`
	Exact    int               `json:"exact"` // left of it there are no photos, so everything there is the same to the point
	Sum      string            `json:"sum"`   // SHA-256 of red, green, blue and 255 there, after the last one
	Photo    [][5]int          `json:"photo"` // x, y, red, green, blue of some points in the photo, nearly
	Bad      map[string][]byte `json:"bad"`   // for the same screen
}

const samplesFile = "../../frontend/src/remote/tests/pictures.json"

// PI_WRITE=1 writes the file anew.
func TestPictures(t *testing.T) {
	if os.Getenv("PI_WRITE") != "" {
		if err := os.WriteFile(samplesFile, append(must(json.Marshal(makeSamples(t))), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var s samples
	if err := json.Unmarshal(must(os.ReadFile(samplesFile)), &s); err != nil {
		t.Fatal(err)
	}
	var p *tiles.Image
	for _, x := range s.Pictures {
		if x.First {
			p = tiles.New(int(x.Width), int(x.Height))
		}
		if err := tiles.Decode(p, x.Data); err != nil {
			t.Fatal(err)
		}
	}
	if sum(p, s.Exact) != s.Sum {
		t.Error("the samples show something else than they say")
	}
	for name, part := range s.Bad {
		if tiles.Decode(tiles.New(p.W, p.H), part) == nil {
			t.Error("this counts as a picture:", name)
		}
	}
}

func sum(p *tiles.Image, w int) string {
	h := sha256.New()
	for y := range p.H {
		for x := range w {
			c := p.Pix[(y*p.W+x)*4:]
			h.Write([]byte{c[2], c[1], c[0], 255})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func makeSamples(t *testing.T) samples {
	const w, h, exact = 400, 300, 256
	r := rand.New(rand.NewSource(1))
	p := tiles.New(w, h)
	set := func(x, y int, c color.RGBA) { copy(p.Pix[(y*w+x)*4:], []byte{c.B, c.G, c.R, 0}) }
	photo := func(x, y int) color.RGBA { return color.RGBA{uint8(x / 2), uint8(y / 2), uint8((x + y) / 4), 255} }
	for y := range h {
		for x := range w {
			switch {
			case x >= exact:
				set(x, y, photo(x, y))
			case y%16 < 11 && r.Intn(3) == 0:
				set(x, y, []color.RGBA{{20, 30, 40, 255}, {200, 30, 40, 255}, {20, 90, 200, 255}}[y/16%3])
			default:
				set(x, y, color.RGBA{250, 250, 250, 255})
			}
		}
	}
	out := samples{Exact: exact}
	e := tiles.NewEncoder()
	add := func() {
		parts, whole, err := e.Encode(p, false)
		if err != nil || len(parts) == 0 {
			t.Fatal(len(parts), err)
		}
		number := uint32(1)
		if n := len(out.Pictures); n > 0 {
			number = out.Pictures[n-1].Number + 1
		}
		for i, b := range parts {
			out.Pictures = append(out.Pictures, Picture{Number: number, Width: w, Height: h, First: whole && i == 0, Last: i == len(parts)-1, Data: b})
		}
	}
	add()
	copy(p.Pix, p.Pix[24*w*4:]) // scrolled up, with something new at the bottom
	for y := h - 24; y < h; y++ {
		for x := range exact {
			set(x, y, color.RGBA{uint8(y), 120, 60, 255})
		}
	}
	add()
	for y := 100; y < 130; y++ {
		for x := 50; x < 90; x++ {
			set(x, y, color.RGBA{0, 160, 80, 255})
		}
	}
	add()
	out.Sum = sum(p, exact)
	for _, at := range [][2]int{{300, 20}, {390, 100}, {270, 200}} {
		c := p.Pix[(at[1]*w+at[0])*4:]
		out.Photo = append(out.Photo, [5]int{at[0], at[1], int(c[2]), int(c[1]), int(c[0])})
	}

	pack := func(raw, photos []byte) []byte {
		var z bytes.Buffer
		f := must(flate.NewWriter(&z, 9))
		_, _ = f.Write(raw)
		_ = f.Close()
		return append(append(binary.LittleEndian.AppendUint32(nil, uint32(z.Len())), z.Bytes()...), photos...)
	}
	list := func(kind byte, exact []byte, numbers ...int) []byte {
		l := []byte{kind}
		for _, n := range numbers {
			l = binary.LittleEndian.AppendUint16(l, uint16(n))
		}
		return append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(l))), l...), exact...)
	}
	var wide bytes.Buffer
	if err := jpeg.Encode(&wide, image.NewGray(image.Rect(0, 0, 640, 64)), nil); err != nil {
		t.Fatal(err)
	}
	tile := append([]byte{1, 2, 3}, make([]byte, 64*64)...)
	other := bytes.Clone(tile)
	other[100] = 1
	out.Bad = map[string][]byte{
		"a tile beside the screen":        pack(list(2, tile, 380, 0, 64, 64, 1), nil),
		"a move from outside":             pack(list(1, nil, 0, 0, 400, 301, 5), nil),
		"a colour that isn't there":       pack(list(2, other, 0, 0, 64, 64, 1), nil),
		"a photo larger than it says":     pack(list(3, nil, 0, 0, 64, 64, wide.Len(), 0), wide.Bytes()),
		"a photo that isn't there":        pack(list(3, nil, 0, 0, 64, 64, 1000, 0), nil),
		"a flood":                         pack(make([]byte, 50<<20), nil),
		"something else than an entry":    pack(list(9, nil, 0, 0, 1, 1, 1), nil),
		"a list longer than what follows": pack([]byte{255, 0, 0, 0, 1}, nil),
	}
	return out
}
