// Package tiles packs the picture of a screen: only what has changed since the last one, text
// and windows exactly, photos as JPEG, scrolling as "move this area". It needs no video encoder,
// so it runs on every Windows, and only Go's standard library.
//
// A change comes in parts of at most MaxPart bytes. Each one can be drawn by itself, in order.
// All numbers are little endian:
//
//	length of the packed bytes (4) | packed bytes (raw deflate) | JPEG pictures, one behind the other
//
// Unpacked, at most MaxPart bytes:
//
//	length of the list (4) | list | colours and points of the exact tiles, in the order of the list
//
// The list has these entries, each number with 2 bytes:
//
//	1 | x0 y0 x1 y1 dy      move this area dy points down, or up if dy is negative
//	2 | x y w h n           exact tile: n colours (red, green, blue), then w*h numbers of colours
//	3 | x y w h | size (4)  JPEG picture of this size
package tiles

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"image"
	"image/jpeg"
	"io"
	"time"
)

const (
	// Size of a tile. A JPEG picture can be up to maxRun tiles wide.
	Size   = 64
	maxRun = 8
	// MaxPart is the largest part, packed and unpacked.
	MaxPart = 96 << 10
	// MaxSide is the largest width and height of a screen.
	MaxSide = 16384

	quality, coarse = 85, 25 // of JPEG. Windows and text are exact anyway
)

const (
	kindMove = 1 + iota
	kindExact
	kindJPEG
)

// Image has four bytes for each point, line by line: blue, green, red and one without meaning.
type Image struct {
	W, H int
	Pix  []byte
}

func New(w, h int) *Image { return &Image{w, h, make([]byte, w*h*4)} }

func (p *Image) row(x0, x1, y int) []byte { return p.Pix[(y*p.W+x0)*4 : (y*p.W+x1)*4] }

func (p *Image) move(x0, y0, x1, y1, dy int) {
	if dy > 0 {
		for y := y1 - 1; y >= y0+dy; y-- {
			copy(p.row(x0, x1, y), p.row(x0, x1, y-dy))
		}
		return
	}
	for y := y0; y < y1+dy; y++ {
		copy(p.row(x0, x1, y), p.row(x0, x1, y-dy))
	}
}

// Encoder keeps the last picture, as whoever has drawn all parts has it (photos nearly).
type Encoder struct {
	last   *Image
	seed   maphash.Seed
	zip    *flate.Writer
	coarse bool

	parts       [][]byte
	list, exact []byte
	photos      []byte
}

func NewEncoder() *Encoder {
	z, _ := flate.NewWriter(io.Discard, 4)
	return &Encoder{seed: maphash.MakeSeed(), zip: z}
}

// Encode gives what has changed since the last picture, nil if nothing has. With whole, and after
// another size, it is everything, and all is true. The fourth byte of each point has to be always
// the same.
func (e *Encoder) Encode(p *Image, whole bool) (parts [][]byte, all bool, err error) {
	if p.W <= 0 || p.H <= 0 || p.W > MaxSide || p.H > MaxSide || len(p.Pix) != p.W*p.H*4 {
		return nil, false, errors.New("tiles: this isn't a picture")
	}
	whole = whole || e.last == nil || e.last.W != p.W || e.last.H != p.H
	if e.parts = nil; whole {
		e.last = New(p.W, p.H)
	}
	y0, y1 := p.H, 0
	for y := range p.H {
		if whole || !bytes.Equal(p.row(0, p.W, y), e.last.row(0, p.W, y)) {
			y0, y1 = min(y0, y), y+1
		}
	}
	if y1 == 0 {
		return nil, false, nil
	}
	if !whole && y1-y0 > 200 {
		if dy := e.moved(p, y0, y1); dy != 0 {
			e.last.move(0, y0, p.W, y1, dy)
			e.entry(kindMove, 0, y0, p.W, y1, dy)
		}
	}
	for y := y0 / Size * Size; y < y1; y += Size {
		h, run := min(Size, p.H-y), 0 // run: tiles before x that become one JPEG picture
		for x := 0; ; x += Size {
			w := min(Size, p.W-x)
			changed := w > 0 && (whole || e.changed(p, x, y, w, h))
			var colours, points []byte
			if changed {
				colours, points = exactly(p, x, y, w, h)
			}
			photo := changed && colours == nil
			if run > 0 && (!photo || run == maxRun) {
				if err := e.jpeg(p, x-run*Size, y, min(p.W, x)-(x-run*Size), h); err != nil {
					return nil, false, err
				}
				run = 0
			}
			if w <= 0 {
				break
			}
			if photo {
				run++
			} else if changed {
				if err := e.room(len(colours) + len(points)); err != nil {
					return nil, false, err
				}
				e.entry(kindExact, x, y, w, h, len(colours)/3)
				e.exact = append(append(e.exact, colours...), points...)
			}
			if changed {
				for j := y; j < y+h; j++ {
					copy(e.last.row(x, x+w, j), p.row(x, x+w, j))
				}
			}
		}
	}
	err = e.close()
	return e.parts, whole, err
}

// Rest keeps a recording at so many bytes a second. open is how long to wait before the next picture, never more
// than a second. If the last one was so large that this isn't enough, photos get coarser, and for held whoever
// sees the screen has to wait for the recording: nothing new may appear there.
func (e *Encoder) Rest(perSecond int) (open, held time.Duration) {
	n := 0
	for _, p := range e.parts {
		n += len(p)
	}
	t := time.Duration(n) * time.Second / time.Duration(perSecond)
	e.coarse = t > time.Second || e.coarse && t > time.Second/4
	return min(t, time.Second), max(t-time.Second, 0)
}

func (e *Encoder) changed(p *Image, x, y, w, h int) bool {
	for j := y; j < y+h; j++ {
		if !bytes.Equal(p.row(x, x+w, j), e.last.row(x, x+w, j)) {
			return true
		}
	}
	return false
}

func (e *Encoder) entry(kind byte, v ...int) {
	e.list = append(e.list, kind)
	for _, n := range v {
		e.list = binary.LittleEndian.AppendUint16(e.list, uint16(int16(n)))
	}
}

// room closes the part if so many bytes don't fit any more, packed or not.
func (e *Encoder) room(n int) error {
	const spare = 1 << 10 // an entry, the lengths, and what deflate may add
	if len(e.list)+len(e.exact)+len(e.photos)+n+spare > MaxPart {
		return e.close()
	}
	return nil
}

func (e *Encoder) close() error {
	if len(e.list) == 0 {
		return nil
	}
	var z bytes.Buffer
	e.zip.Reset(&z)
	_, e1 := e.zip.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(e.list))))
	_, e2 := e.zip.Write(e.list)
	_, e3 := e.zip.Write(e.exact)
	if err := errors.Join(e1, e2, e3, e.zip.Close()); err != nil {
		return err
	}
	part := append(binary.LittleEndian.AppendUint32(nil, uint32(z.Len())), z.Bytes()...)
	if part = append(part, e.photos...); len(part) > MaxPart {
		return errors.New("tiles: a part is too long")
	}
	e.parts = append(e.parts, part)
	e.list, e.exact, e.photos = e.list[:0], e.exact[:0], e.photos[:0]
	return nil
}

// moved looks for one move of whole lines up or down.
func (e *Encoder) moved(p *Image, y0, y1 int) (dy int) {
	at := map[uint64]int{}
	for y := y0; y < y1; y++ {
		h := maphash.Bytes(e.seed, e.last.row(0, p.W, y))
		if _, twice := at[h]; twice {
			at[h] = -1 // empty lines look alike and prove nothing
		} else {
			at[h] = y
		}
	}
	votes, best := map[int]int{}, 0
	for y := y0; y < y1; y++ {
		if from, ok := at[maphash.Bytes(e.seed, p.row(0, p.W, y))]; ok && from >= 0 && from != y {
			d := y - from
			if votes[d]++; votes[d] > best {
				best, dy = votes[d], d
			}
		}
	}
	if best*3 < y1-y0 {
		return 0
	}
	return dy
}

// exactly gives nil if the tile has more than 256 colours.
func exactly(p *Image, x, y, w, h int) (colours, points []byte) {
	var keys [1024]uint32
	var numbers [1024]int16 // from 1
	points = make([]byte, 0, w*h)
	last, number := uint32(1<<31), byte(0)
	for j := y; j < y+h; j++ {
		r := p.row(x, x+w, j)
		for i := 0; i < len(r); i += 4 {
			c := uint32(r[i]) | uint32(r[i+1])<<8 | uint32(r[i+2])<<16
			if c != last {
				k := c * 2654435761 >> 22
				for numbers[k] != 0 && keys[k] != c {
					k = (k + 1) & 1023
				}
				if numbers[k] == 0 {
					if len(colours) == 256*3 {
						return nil, nil
					}
					colours = append(colours, r[i+2], r[i+1], r[i])
					keys[k], numbers[k] = c, int16(len(colours)/3)
				}
				last, number = c, byte(numbers[k]-1)
			}
			points = append(points, number)
		}
	}
	return colours, points
}

func (e *Encoder) jpeg(p *Image, x, y, w, h int) error {
	// JPEG wants brightness and colour apart. This way avoids a slow detour.
	m := image.NewYCbCr(image.Rect(0, 0, w, h), image.YCbCrSubsampleRatio420)
	for j := range h {
		r := p.row(x, x+w, y+j)
		for i := range w {
			b, g, rd := int32(r[i*4]), int32(r[i*4+1]), int32(r[i*4+2])
			m.Y[j*m.YStride+i] = byte((19595*rd + 38470*g + 7471*b + 1<<15) >> 16)
			if i&1 == 0 && j&1 == 0 {
				m.Cb[j/2*m.CStride+i/2] = byte((-11056*rd-21712*g+32768*b)>>16 + 128)
				m.Cr[j/2*m.CStride+i/2] = byte((32768*rd-27440*g-5328*b)>>16 + 128)
			}
		}
	}
	var b bytes.Buffer
	q := quality
	if e.coarse {
		q = coarse
	}
	if err := jpeg.Encode(&b, m, &jpeg.Options{Quality: q}); err != nil {
		return err
	}
	if b.Len() > MaxPart/2 && w > Size { // noise. Smaller pictures always fit
		half := (w/Size + 1) / 2 * Size
		return errors.Join(e.jpeg(p, x, y, half, h), e.jpeg(p, x+half, y, w-half, h))
	}
	if err := e.room(b.Len()); err != nil {
		return err
	}
	e.entry(kindJPEG, x, y, w, h)
	e.list = binary.LittleEndian.AppendUint32(e.list, uint32(b.Len()))
	e.photos = append(e.photos, b.Bytes()...)
	return nil
}

var errDamaged = errors.New("tiles: damaged picture")

// Decode draws one part. It comes from another computer, so every number is checked before it is
// used. The app's page does the same in its own process, which has few rights: this one is for
// tests and says what is right.
func Decode(p *Image, part []byte) error {
	if len(part) < 4 || len(part) > MaxPart {
		return errDamaged
	}
	n := binary.LittleEndian.Uint32(part)
	if uint64(n) > uint64(len(part)-4) {
		return errDamaged
	}
	photos := part[4+n:]
	raw, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(part[4:4+n])), MaxPart+1))
	if err != nil || len(raw) < 4 || len(raw) > MaxPart {
		return errDamaged
	}
	if n = binary.LittleEndian.Uint32(raw); uint64(n) > uint64(len(raw)-4) {
		return errDamaged
	}
	list, exact := raw[4:4+n], raw[4+n:]
	for len(list) > 0 {
		kind := list[0]
		list = list[1:]
		var v [5]int
		numbers := map[byte]int{kindMove: 5, kindExact: 5, kindJPEG: 4}[kind]
		if numbers == 0 || len(list) < 2*numbers {
			return errDamaged
		}
		for i := range numbers {
			v[i] = int(int16(binary.LittleEndian.Uint16(list[2*i:])))
		}
		list = list[2*numbers:]
		if kind == kindMove {
			if h := v[3] - v[1]; v[0] < 0 || v[1] < 0 || v[2] > p.W || v[3] > p.H || v[0] >= v[2] || h <= 0 || v[4] <= -h || v[4] >= h {
				return errDamaged
			}
			p.move(v[0], v[1], v[2], v[3], v[4])
			continue
		}
		x, y, w, h := v[0], v[1], v[2], v[3]
		if x < 0 || y < 0 || w <= 0 || h <= 0 || w > Size*maxRun || h > Size || x+w > p.W || y+h > p.H {
			return errDamaged
		}
		if kind == kindExact {
			c := v[4] * 3
			if w > Size || c <= 0 || c > 256*3 || len(exact) < c+w*h {
				return errDamaged
			}
			colours, points := exact[:c], exact[c:c+w*h]
			exact = exact[c+w*h:]
			for i, k := range points {
				if int(k)*3 >= c {
					return errDamaged
				}
				to := p.Pix[((y+i/w)*p.W+x+i%w)*4:]
				to[2], to[1], to[0] = colours[int(k)*3], colours[int(k)*3+1], colours[int(k)*3+2]
			}
			continue
		}
		if len(list) < 4 {
			return errDamaged
		}
		size := binary.LittleEndian.Uint32(list)
		list = list[4:]
		if uint64(size) > uint64(len(photos)) {
			return errDamaged
		}
		photo := photos[:size]
		photos = photos[size:]
		if c, err := jpeg.DecodeConfig(bytes.NewReader(photo)); err != nil || c.Width != w || c.Height != h {
			return errDamaged
		}
		m, err := jpeg.Decode(bytes.NewReader(photo))
		if err != nil {
			return errDamaged
		}
		for j := range h {
			for i := range w {
				r, g, b, _ := m.At(i, j).RGBA()
				to := p.Pix[((y+j)*p.W+x+i)*4:]
				to[0], to[1], to[2] = byte(b>>8), byte(g>>8), byte(r>>8)
			}
		}
	}
	return nil
}
