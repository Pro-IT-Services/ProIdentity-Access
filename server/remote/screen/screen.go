// Package screen is the language between app and agent for the screen of a device, and the app's
// side of it. The agent's side is in agent/desk.
//
//	app    -> agent   Show          which monitor, or none while the window is hidden. The first one begins
//	agent  -> app     State         what is going on: asking, open, paused, locked. Whenever it changes
//	agent  -> app     Picture       what has changed on the monitor
//	app    -> agent   Seen          this picture stands in the window now
//	app    -> agent   Input         one event of mouse or keyboard
//	app    -> agent   Paste, Copy   text for the device, text from the device
//	agent  -> app     Copied        the answer to Copy
//	agent  -> app     link.Watched  who watches now, as with a terminal
//	either -> other   link.End      terminal.Ended. Nothing comes after it
//
// Somebody who watches gets only State, Picture and End, and may send only Seen and End.
//
// State is JSON, the other bodies are the fields below as SSH writes them (terminal.Send). What
// the app sends is never JSON.
package screen

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"proidentity/remote/link"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/terminal"
)

const (
	// MaxText is the longest text that is copied or pasted, in bytes.
	MaxText     = 256 << 10
	MaxMonitors = 16
	// MaxWaiting is how many pictures may be on their way. The device takes the next one only when
	// an earlier one stands in the window. So the delay stays short on every line.
	MaxWaiting = 4
	maxPoints  = 64 << 20
)

// Why a session ends, beside the words in package terminal.
const (
	WhyRefused  = "refused"   // the person at the device has said no
	WhyNoAnswer = "no-answer" // nobody has said anything for 60 seconds
	WhyNobody   = "nobody"    // nobody works there, or the screen is locked. Only the right to connect directly helps
	WhyBusy     = "busy"      // somebody else has the screen already
	WhyThere    = "there"     // the person at the device has ended it
	WhyLeft     = "left"      // the person at the device has signed out, or another one has come
	WhyNoBar    = "no-bar"    // the bar can't be shown there
	WhyNoScreen = "no-screen" // this device can't show its screen
)

// Show chooses a monitor. While Hidden there are no pictures and no input counts, and afterwards
// comes a whole picture.
type Show struct {
	Monitor uint32 // number in State.Monitors
	Hidden  bool
}

// State is what the app shows around the picture.
type State struct {
	Now      string    `json:"now"`
	Monitor  uint32    `json:"monitor"` // the one that is shown
	Monitors []Monitor `json:"monitors"`
	// Prompt: Windows' own admin prompt stands in front, and the device has proven that it is
	// genuine (rules, section 15).
	Prompt bool `json:"prompt"`
}

const (
	Asking = "asking" // the person is asked
	Open   = "open"
	Paused = "paused" // by the person at the device: no pictures and no input
	Locked = "locked" // the same, until the person has unlocked the screen
)

type Monitor struct {
	Width   uint32 `json:"width"` // real points
	Height  uint32 `json:"height"`
	Primary bool   `json:"primary"`
}

// Picture is a part of a change. The app draws the parts as they come (package tiles) and shows
// them with the last one.
type Picture struct {
	Number        uint32 // 1, 2, 3 ..., for all parts of a change the same
	Monitor       uint32
	Width, Height uint32
	First         bool // the first part of a whole picture: begin with an empty one of this size
	Last          bool // the change is complete
	Data          []byte
}

// Seen says that the picture with this number stands in the window, and so all before it.
type Seen struct{ Number uint32 }

// Input is one event. The device checks it (Check) before it passes it on, and so does the part
// with system rights once more.
type Input struct {
	Kind    uint32
	Monitor uint32 // on which the mouse is. Another one than the shown one doesn't count
	X, Y    uint32 // of the mouse, in real points of this monitor
	Code    uint32
	Down    bool // ButtonEvent and KeyEvent
}

const (
	MoveEvent   = 1 + iota
	ButtonEvent // Code: 1 left, 2 right, 3 middle, 4 back, 5 forward
	WheelEvent  // Code: int32, 120 is one step away from the person
	WheelAcross // the same, to the right
	KeyEvent    // Code: Windows' number of the key (Key). For everything that writes no character
	CharEvent   // Code: one character as the app's keyboard has made it, whatever keyboard the device has
	Attention   // Ctrl+Alt+Del
	LetGo       // lets go of all keys and buttons, when the window loses the focus
)

const maxWheel = 120 * 20

// Check refuses everything that isn't exactly as described above.
func (i Input) Check(m Monitor) error {
	mouse := i.Kind == MoveEvent || i.Kind == ButtonEvent || i.Kind == WheelEvent || i.Kind == WheelAcross
	ok := false
	switch i.Kind {
	case MoveEvent, Attention, LetGo:
		ok = i.Code == 0
	case ButtonEvent:
		ok = i.Code >= 1 && i.Code <= 5
	case WheelEvent, WheelAcross:
		ok = int32(i.Code) >= -maxWheel && int32(i.Code) <= maxWheel
	case KeyEvent:
		ok = knownKey(i.Code)
	case CharEvent:
		ok = i.Code >= ' ' && i.Code != 0x7f && !(i.Code > 0x7f && i.Code < 0xa0) && i.Code <= utf8.MaxRune && utf8.ValidRune(rune(i.Code))
	}
	if !ok || mouse && (i.X >= m.Width || i.Y >= m.Height) || !mouse && (i.X != 0 || i.Y != 0) || i.Down && i.Kind != ButtonEvent && i.Kind != KeyEvent {
		return errors.New("screen: this isn't an input")
	}
	return nil
}

// Paste puts a text into the clipboard of the device and presses Ctrl+V there.
type Paste struct{ Text string }

// Copy presses Ctrl and this key on the device, C or X, and brings the text that was copied. With 0
// it presses nothing and brings the text that lies in the clipboard. Nothing is sent without it.
type Copy struct{ Key uint32 }

// Copied is the answer. Empty: no text was copied.
type Copied struct{ Text string }

// CheckText is for both directions.
func CheckText(s string) error {
	if len(s) > MaxText || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return errors.New("screen: the text is too long, or it isn't a text")
	}
	return nil
}

// Check is the app's look at what comes from the device, and the agent's at what comes from the
// part that takes the pictures.
func (p Picture) Check() error {
	if p.Number == 0 || p.Monitor >= MaxMonitors || p.Width == 0 || p.Height == 0 || p.Width > tiles.MaxSide || p.Height > tiles.MaxSide ||
		p.Width*p.Height > maxPoints || len(p.Data) == 0 || len(p.Data) > tiles.MaxPart {
		return errors.New("screen: this isn't a picture")
	}
	return nil
}

func (s State) Check() error {
	ok := len(s.Monitors) <= MaxMonitors && (s.Now == Asking && len(s.Monitors) == 0 || int(s.Monitor) < len(s.Monitors))
	for _, m := range s.Monitors {
		ok = ok && m.Width > 0 && m.Height > 0 && m.Width <= tiles.MaxSide && m.Height <= tiles.MaxSide
	}
	switch s.Now {
	case Asking, Open, Paused, Locked:
	default:
		ok = false
	}
	if !ok {
		return errors.New("screen: this isn't a state")
	}
	return nil
}

// SendState writes the only body that is JSON.
func SendState(m *link.Messages, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return m.Send(link.ScreenState, b)
}

func readState(b []byte) (s State, err error) {
	if len(b) > 16<<10 {
		return s, errors.New("screen: this isn't a state")
	}
	if err = json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("screen: %w", err)
	}
	return s, s.Check()
}

// ReadPicture is for the app and for playing a recording.
func ReadPicture(b []byte) (p Picture, err error) {
	if p, err = terminal.Read[Picture](b); err == nil {
		err = p.Check()
	}
	return p, err
}
