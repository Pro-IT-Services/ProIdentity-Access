package remote

import (
	"slices"
	"sync"
	"time"

	"proidentity/remote/text"
)

// Key combinations that Windows keeps for itself, like Windows + E and Alt + Tab. While somebody works on the
// screen of another computer they can go there, as with Windows' own Remote Desktop. All other keys come through
// the page as ever, and nothing of any key is written down.

// ComboEvent brings one key to the page.
const ComboEvent = "remote.combo"

// Combo is one key of such a combination, or that it is over.
type Combo struct {
	Session string   `json:"session"`
	Do      string   `json:"do"`    // "down", "up", "out": the person wants to leave the picture, "over": nothing is held any more
	Key     uint32   `json:"key"`   // as Windows numbers it
	Place   uint32   `json:"place"` // on the keyboard, as in PLACES of the page
	Held    []uint32 `json:"held"`  // places that are held, too. They come through the browser, and it may be slower
}

const (
	// The page asks again every second. One that hangs doesn't, and Windows has its keys back.
	comboTime = 2 * time.Second

	keyTab, keyPause, keyEsc, keySpace, keyHome, keyPrint, keyCancel = 0x09, 0x13, 0x1B, 0x20, 0x24, 0x2C, 0x03
	keyLeftWin, keyRightWin, keyF4                                   = 0x5B, 0x5C, 0x73
	keyLeftShift, keyRightShift, keyLeftCtrl, keyRightCtrl           = 0xA0, 0xA1, 0xA2, 0xA3
	keyLeftAlt, keyRightAlt                                          = 0xA4, 0xA5
)

// modifiers with their places.
var modifiers = map[uint32]uint32{keyLeftWin: 347, keyRightWin: 348, keyLeftShift: 42, keyRightShift: 54, keyLeftCtrl: 29, keyRightCtrl: 285, keyLeftAlt: 56, keyRightAlt: 312}

// combos has the keys while the window with the picture is in front.
type combos struct {
	front func() uintptr        // the window in front, if it is one of this app
	held  func(key uint32) bool // whether it is held, as Windows knows it
	begin func()                // from now on see is told of every key, until rest says yes

	mu      sync.Mutex
	runs    bool // begin has begun
	session string
	window  uintptr
	until   time.Time
	tell    chan Combo
	taken   map[uint32]bool // held, and Windows doesn't know it
	on      bool            // a combination has begun. Everything goes there until none of its modifiers is held, so that the order stays
}

// TakeCombos asks for the combinations for this session, for the next moment, or gives them back.
func (s *Service) TakeCombos(id string, on bool) error {
	if s.combos == nil {
		return nil // not on this system
	}
	if !on {
		s.combos.release(id)
		return nil
	}
	x := s.session(id)
	if x == nil || x.live.Load() == nil || x.kind != text.SessionDesktop && !(x.kind == text.SessionScreen && x.control) {
		return errNoSession
	}
	s.combos.take(id, func(c Combo) { s.host.Tell(ComboEvent, c) })
	return nil
}

func (c *combos) take(session string, tell func(Combo)) {
	window := c.front()
	if window == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != session || c.window != window {
		c.letGo()
	}
	c.session, c.window, c.until = session, window, time.Now().Add(comboTime)
	if c.tell == nil {
		c.tell = make(chan Combo, 64)
		go func() { // the page may take a while, Windows doesn't wait for it
			for k := range c.tell {
				tell(k)
			}
		}()
	}
	if !c.runs {
		c.runs = true
		c.begin()
	}
}

func (c *combos) release(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == session { // another one may have them by now
		c.letGo()
	}
}

// letGo gives everything back. The caller holds mu, here and below.
func (c *combos) letGo() {
	if c.on || len(c.taken) > 0 {
		c.say(Combo{Do: "over"})
	}
	c.session, c.taken, c.on = "", map[uint32]bool{}, false
}

func (c *combos) say(k Combo) bool {
	k.Session = c.session
	select {
	case c.tell <- k:
		return true
	default:
		return false // the page hangs
	}
}

// ours is asked before every key: the keys of another window are nobody's business here.
func (c *combos) ours() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isOurs()
}

func (c *combos) isOurs() bool {
	if c.session != "" && (time.Now().After(c.until) || c.front() != c.window) {
		c.letGo()
	}
	return c.session != ""
}

// rest says whether nobody wants the keys any more. It is asked a few times a second.
func (c *combos) rest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runs = c.isOurs()
	return !c.runs
}

// see is told of every key before Windows is, and only if ours has just said yes. The answer is whether Windows
// doesn't get it.
func (c *combos) see(key, place uint32, down bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == "" {
		return false // given back at this very moment
	}
	is := func(keys ...uint32) bool {
		return slices.ContainsFunc(keys, func(k uint32) bool { return c.taken[k] || c.held(k) })
	}
	win, ctrl, alt := is(keyLeftWin, keyRightWin), is(keyLeftCtrl, keyRightCtrl), is(keyLeftAlt, keyRightAlt)
	k, modifier, held := Combo{Do: "up", Key: key, Place: place, Held: []uint32{}}, modifiers[key] != 0, false
	for m, at := range modifiers {
		if m != key && c.held(m) {
			k.Held = append(k.Held, at)
		}
		held = held || m != key && is(m)
	}
	if !down {
		took := c.taken[key]
		delete(c.taken, key)
		if took || c.on && modifier { // the browser tells the page of these modifiers, too, but maybe before what was pressed with them
			c.say(k)
		}
		c.on = c.on && held
		return took
	}
	switch {
	case ctrl && alt && (key == keyHome || key == keyPause || key == keyCancel):
		c.say(Combo{Do: "out"})
		c.letGo()
		return true
	case !c.on && !begins(key, ctrl, alt):
		return false
	case modifier && (c.taken[key] || c.held(key)):
		return c.taken[key] // once more. If Windows knows of it, it has to hear when it is let go
	}
	k.Do, c.on, c.taken[key] = "down", true, true
	if win && key == 'L' { // locks this computer, whatever a program does, and not both
		k.Key, k.Place = keyLeftCtrl, modifiers[keyLeftCtrl] // instead, because the Windows key alone would open the Start menu there
		c.say(k)
		k.Do = "up"
		c.say(k)
		return true
	}
	if !c.say(k) {
		c.letGo()
		return false
	}
	return true
}

// begins says which keys Windows, or our own window, would take for itself.
func begins(key uint32, ctrl, alt bool) bool {
	switch key {
	case keyLeftWin, keyRightWin, keyPrint:
		return true
	case keyTab:
		return alt
	case keyEsc:
		return alt || ctrl
	case keyF4, keySpace:
		return alt && !ctrl // AltGr is both
	}
	return false
}
