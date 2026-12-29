//go:build windows || darwin

package browse

import (
	"time"

	"proidentity/remote/screen"
	"proidentity/remote/screen/tiles"
)

const (
	pictureTime = 500 * time.Millisecond // at most two pictures a second
	sameTime    = 5 * time.Second
)

// pictures is what the app gets of the tab in front, for the recording and for those who watch.
type pictures struct {
	whole   bool // the next one has to be a whole one
	turn    int
	asked   int       // the turn in which the browser takes one now. 0: it doesn't
	packs   bool      // one is just being packed
	next    time.Time // not before
	said    time.Time
	number  uint32
	encoder *tiles.Encoder
}

// picture is called twice a second on the window's thread. If it can't take one, it says nothing, and the
// device in between ends the session after a while, because nothing would be recorded.
func (w *window) picture() {
	p := &w.pictures
	if w.front == nil || time.Now().Before(p.next) {
		return
	}
	// A picture comes only when the page draws. While it is busy, or asks something, or has crashed, it doesn't.
	if w.hidden() || p.asked != 0 || p.packs || w.front.crashed {
		_ = w.same()
		return
	}
	p.turn++
	turn, whole, began := p.turn, p.whole, time.Now()
	p.asked, p.whole = turn, false
	err := w.front.photo(func(read func() (*tiles.Image, error), err error) {
		if p.asked != turn { // another tab came to the front meanwhile
			p.whole = p.whole || whole
			return
		}
		p.asked, p.packs = 0, true
		go func() { // it takes a while
			var m *tiles.Image
			if err == nil {
				m, err = read()
			}
			if err == nil {
				err = w.send(m, whole)
			}
			w.later(func() {
				// On a very large screen it takes longer. Then there are fewer of them, so the computer has little to do.
				p.next, p.packs, p.whole = time.Now().Add(min(9*time.Since(began), 2*time.Second)), false, p.whole || whole && err != nil
			})
		}()
	})
	if err != nil {
		p.asked, p.whole = 0, p.whole || whole
	}
}

// same says that the window still shows the last picture.
func (w *window) same() error {
	p := &w.pictures
	if time.Since(p.said) < sameTime {
		return nil
	}
	p.said = time.Now()
	return w.say(News{Do: Same})
}

// send gives the app what has changed since the last picture.
func (w *window) send(m *tiles.Image, whole bool) error {
	p := &w.pictures
	if p.encoder == nil {
		p.encoder = tiles.NewEncoder()
	}
	parts, first, err := p.encoder.Encode(m, whole)
	if err != nil {
		return err
	}
	if len(parts) == 0 {
		return w.same()
	}
	p.said = time.Now()
	p.number++
	for i, part := range parts {
		if err := w.say(News{Do: Picture, Picture: &screen.Picture{Number: p.number, Width: uint32(m.W), Height: uint32(m.H), First: first && i == 0, Last: i == len(parts)-1, Data: part}}); err != nil {
			return err
		}
	}
	return nil
}
