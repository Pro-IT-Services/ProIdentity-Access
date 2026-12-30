package remote

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"proidentity/remote/papers"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

const (
	doState    = "state"
	doPictures = "pictures"
	doCopied   = "copied"

	// The device has the same words for something else than the phone and the live view.
	whyUnanswered = "unanswered"  // nobody at the device has said yes or no
	whyPersonLeft = "person-left" // who was there has signed out, or somebody else has come
	whyNoWarning  = "no-warning"  // the server has no permit, and the warning about that can't be shown there, or somebody has closed it

	copyTime = 5 * time.Second // the device needs two at most
)

// Picture is a part of a change on the screen. Only its frame is checked here. What is in Data the
// page looks at, in its own process with few rights.
type Picture struct {
	Number  uint32 `json:"number"`
	Monitor uint32 `json:"monitor"`
	Width   uint32 `json:"width"`
	Height  uint32 `json:"height"`
	First   bool   `json:"first"` // of a whole picture
	Last    bool   `json:"last"`  // the change is complete
	Data    []byte `json:"data"`
}

// Act is one thing that the person does with a screen.
type Act struct {
	// Do is "move", "button", "wheel", "across", "key", "char", "attention" (Ctrl+Alt+Del), "let-go",
	// "paste", "copy", and "show": which monitor, or that the window is hidden. A desktop has no "char", but
	// "size" (X, Y) and "locks" (Code: see rdphelper), its "key" is a place on the keyboard (Code), and "paste"
	// and "copy" with a key come before that key.
	Do      string `json:"do"`
	Monitor uint32 `json:"monitor"`
	X       uint32 `json:"x"`
	Y       uint32 `json:"y"`
	Code    int32  `json:"code"` // of a button, or how far the wheel was turned
	Down    bool   `json:"down"`
	Key     string `json:"key"`  // KeyboardEvent.key. With "copy": what is pressed there, C, X or nothing
	Text    string `json:"text"` // with "char" and "paste"
	Hidden  bool   `json:"hidden"`
}

// copying says until when the answer to "copy" may come. A device can't put anything into this
// computer's clipboard that nobody has asked for.
type copying struct {
	until  atomic.Int64
	number atomic.Uint32 // of our clipboard at that moment
}

func (c *copying) asked()       { c.until.Store(time.Now().Add(copyTime).UnixNano()) }
func (c *copying) answer() bool { return time.Now().UnixNano() < c.until.Swap(0) }

// Screen shows the screen of a Windows PC that Devices has listed. With control this person can
// work there, otherwise only see it. The person at the PC is asked first. Everything else comes
// from Next. before, why and files are as in Login.
func (s *Service) Screen(device string, control, phone bool, before, why string, files bool) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	d, listed := s.listed(device)
	if !listed {
		return "", problem(papers.CodeNotFound, nil)
	}
	kind := text.SessionScreenView
	if control {
		kind = text.SessionScreen
	}
	return s.start(&session{signIn: in.Client, device: d.ID, phone: phone, control: control, before: before, why: why, files: files, kind: kind}, func(x *session) error {
		c, keys, _, err := s.open(x, papers.AskSession{Kind: kind, Agent: d.ID}, d)
		if err != nil {
			return err
		}
		defer context.AfterFunc(x.ended, func() { c.Close() })()
		v, err := screen.Connect(c, keys)
		if err != nil {
			return err
		}
		x.live.Store(v)
		x.folders.Store(true)
		var app copier
		if len(x.abilities) > 0 {
			app = x.checking(v.Files())
		}
		over := func() {}
		defer func() { over() }()
		return x.pictures(s, v, func() { over = s.withFiles(x, func() copier { return app }) })
	}), nil
}

// pictures hands on what a screen shows. It returns when that is over. opened is called when the person there has said yes: before that, a question about files
// would end the session.
func (x *session) pictures(s *Service, v *screen.Session, opened func()) error {
	for {
		got, err := v.Receive()
		if err != nil {
			return err
		}
		switch g := got.(type) {
		case screen.State:
			if g.Now != screen.Asking && opened != nil {
				opened()
				opened = nil
			}
			x.step(Step{Do: doState, State: &g})
		case screen.Picture:
			x.step(Step{Do: doPictures, Pictures: []Picture{Picture(g)}})
		case screen.Copied:
			if x.copying.answer() {
				if g.Text == "" {
					x.level.Store(s.host.Clipboard.Number()) // what was copied there, if anything, is newer than what lies here
				}
				x.step(Step{Do: doCopied, Text: g.Text})
			}
		case screen.Watched:
			x.step(Step{Do: doWatched, Watchers: g})
		}
	}
}

// watched is somebody else's screen. There is no way from it to the keys and the mouse.
type watched struct{ s *screen.Session }

func (w watched) Seen(number uint32) error { return w.s.Seen(number) }
func (w watched) Close() error             { return w.s.Close() }

// Seen says that this picture stands in the window now. Only then further ones come.
func (s *Service) Seen(id string, number uint32) error {
	return with(s, id, func(v interface{ Seen(uint32) error }) error { return v.Seen(number) })
}

// Act does things on the screen, in this order. The page waits for the answer before it calls again:
// Wails doesn't keep the order of calls.
func (s *Service) Act(id string, acts []Act) error {
	x := s.session(id)
	if x != nil && slices.ContainsFunc(acts, func(a Act) bool { return a.Down || a.Do == "char" }) {
		x.acted.Add(1)
	}
	if x != nil && slices.ContainsFunc(acts, func(a Act) bool { return a.Do == "copy" }) {
		x.copying.number.Store(s.host.Clipboard.Number())
	}
	if x != nil && x.kind == text.SessionDesktop {
		return with(s, id, func(v *desktop) error { return v.acts(acts) })
	}
	return with(s, id, func(v *screen.Session) error {
		for _, a := range acts {
			if a.Do != "show" && !x.control {
				return problem(codeNoRight, nil) // the device would end the session
			}
			if err := x.act(v, a); err != nil {
				return err
			}
		}
		return nil
	})
}

func (x *session) act(v *screen.Session, a Act) error {
	mouse := screen.Input{Monitor: a.Monitor, X: a.X, Y: a.Y, Code: uint32(a.Code)}
	switch a.Do {
	case "show":
		return v.Show(a.Monitor, a.Hidden)
	case "move":
		mouse.Kind = screen.MoveEvent
	case "button":
		mouse.Kind, mouse.Down = screen.ButtonEvent, a.Down
	case "wheel":
		mouse.Kind = screen.WheelEvent
	case "across":
		mouse.Kind = screen.WheelAcross
	case "key":
		if code, ok := screen.Key(a.Key); ok { // others mean nothing there
			return v.Input(screen.Input{Kind: screen.KeyEvent, Code: code, Down: a.Down})
		}
		return nil
	case "char":
		for _, r := range a.Text {
			if err := v.Input(screen.Input{Kind: screen.CharEvent, Code: uint32(r)}); err != nil {
				return err
			}
		}
		return nil
	case "attention":
		return v.Input(screen.Input{Kind: screen.Attention})
	case "let-go":
		return v.Input(screen.Input{Kind: screen.LetGo})
	case "paste":
		if err := screen.CheckText(a.Text); err != nil {
			return &Problem{"too-long", ""}
		}
		return v.Paste(a.Text)
	case "copy":
		key := uint32(0)
		if a.Key != "" {
			key, _ = screen.Key(a.Key)
		}
		x.copying.asked()
		return v.Copy(key)
	default:
		return problem(codeRequest, errors.New("nobody can do this with a screen"))
	}
	return v.Input(mouse)
}

// ofScreen says whether a session of this kind has pictures and no letters.
func ofScreen(kind string) bool {
	return kind == text.SessionScreen || kind == text.SessionScreenView || kind == text.SessionWeb || kind == text.SessionDesktop || kind == text.SessionVNC
}

// whyScreen is why a screen has ended, where its word means something else in this app.
func whyScreen(e *terminal.Ended) string {
	switch e.Why {
	case screen.WhyNoAnswer:
		return whyUnanswered
	case screen.WhyLeft:
		return whyPersonLeft
	}
	return e.Why
}
