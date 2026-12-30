package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/rdphelper"
	"proidentity/remote/reach"
	"proidentity/remote/screen"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// Remote Desktop: a desktop of one's own on a Windows Server, or on a Windows without a program of ours. What
// Windows sends is read only in the RDP helper, a closed process of its own. This part gives it the bytes of
// this one session, takes its picture, and believes only lines of the right form.

// DesktopHelper is one that was just started, for one desktop.
type DesktopHelper struct {
	*rdphelper.Helper
	Socket net.Conn // the other end of its only connection
	Layout uint32   // of the keyboard here, as Windows numbers it
	Swap   bool     // two keys, see act
	End    func()   // of its process
	Forget func()   // the memory for the picture. Nobody may look at it any more
}

// Room is the place for the desktop in the window, in points of the screen, and how large letters are here, in
// percent.
type Room struct {
	Width  uint32 `json:"width"`
	Height uint32 `json:"height"`
	Scale  uint32 `json:"scale"`
}

// fit is the nearest size that a desktop can have. Windows takes only even widths.
func (r Room) fit() (w, h uint32) {
	return min(max(r.Width, 200), rdphelper.MaxWidth) &^ 1, min(max(r.Height, 200), rdphelper.MaxHeight)
}

const (
	doLogin = "login"

	codeNoHelper  = "no-helper" // it isn't there, doesn't start, or has ended
	codeSilent    = "silent"    // nothing answers at the address
	codeNotPasted = "not-pasted"
	codeComing    = "files-coming" // files are just being copied from there
	ofDesktop     = "desktop-"     // before the words of package reach: some mean something else in this app

	recordEvery  = 200 * time.Millisecond // five pictures a second, as the agent does
	recordAtMost = 1 << 20                // bytes a second
	sameEvery    = 5 * time.Second
	lastWord     = time.Second // of the helper, which often knows more than the device
	newsTime     = 1500 * time.Millisecond
	atOnce       = 2 // pictures on their way to the page
)

// opening is how long it may take from the password to the first picture, and half of it from the empty desktop to that. Tests
// are faster. Our agent and the helper wait 2 minutes for each part of it, and know more, so they are the first ones.
var opening = 4 * time.Minute

// desktop is one session.
type desktop struct {
	*reach.Session
	s        *Service
	x        *session
	verified bool // the server has a permit
	h        *DesktopHelper
	clip     *rdphelper.Clipboard
	there    *files.App // the folders of the desktop, if our program there shows them

	size                   atomic.Pointer[Room] // of the desktop
	hidden                 atomic.Bool          // nobody sees it, so the page gets no pictures
	toShow, toRecord       chan struct{}        // there is something new
	wholeShow, wholeRecord atomic.Bool
	unseen                 chan struct{} // one for each picture that doesn't stand in the window yet
	begun                  chan struct{} // the recording has its first picture, which is empty
	first                  chan struct{} // and one of the desktop. Nobody sees that before
	screen                 sync.Mutex    // held while nothing new may appear, because the recording is behind
	news                   chan bool     // rdphelper.News or Files. true: files
}

// Desktop opens a Remote Desktop on a device that Devices has listed. The step "login" asks for LogIn, and
// everything else is as with a screen. before, why and files are as in Login.
func (s *Service) Desktop(device string, phone bool, before, why string, files bool) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	d, listed := s.listed(device)
	if !listed {
		return "", problem(papers.CodeNotFound, nil)
	}
	return s.start(&session{signIn: in.Client, device: d.ID, phone: phone, before: before, why: why, files: files, kind: text.SessionDesktop, logins: make(chan login)}, func(x *session) error {
		start, err := s.newestHelper(x.ended, in)
		if err != nil {
			return err
		}
		c, keys, target, err := s.open(x, papers.AskSession{Kind: text.SessionDesktop, Agent: d.ID}, d)
		if err != nil {
			return err
		}
		defer context.AfterFunc(x.ended, func() { c.Close() })()
		v := &desktop{s: s, x: x, verified: s.verified(in), toShow: make(chan struct{}, 1), toRecord: make(chan struct{}, 1), unseen: make(chan struct{}, atOnce), begun: make(chan struct{}), first: make(chan struct{}), news: make(chan bool, 1)}
		v.Session, err = reach.Open(c, reach.Options{Kind: text.SessionDesktop, Device: keys, Target: target,
			Watched: func(names []string) { x.step(Step{Do: doWatched, Watchers: names}) },
			Whole:   func() { v.wholeRecord.Store(true) },
			Files: func(t link.Type, body []byte) error {
				if v.there == nil {
					return errors.New("the device shows folders that nobody has asked for")
				}
				return v.there.Handle(t, body)
			}})
		if err != nil {
			return err
		}
		err = v.run(start)
		_ = v.Session.End(wordOf(err))
		return err
	}), nil
}

// wordOf is why a session has ended, for the device in between. It can't read it itself.
func wordOf(err error) string {
	if e, ok := errors.AsType[*terminal.Ended](err); ok {
		return e.Why
	}
	switch p, _ := errors.AsType[*Problem](err); {
	case p != nil && p.Code == codeVNCLogin:
		return terminal.WhyLogin
	case p != nil && p.Code == codeIdentity:
		return reach.WhyChanged
	}
	return terminal.WhyClosed
}

// deskFiles is what can be copied with a desktop: over its clipboard, or in its folders if one is named.
type deskFiles struct {
	clip *rdphelper.Clipboard
	*files.App
}

func (b deskFiles) Put(ctx context.Context, k files.Copy, p files.Put, from files.Source) (string, error) {
	if p.Where != "" {
		return b.App.Put(ctx, k, p, from)
	}
	return b.clip.Put(ctx, k, p, from)
}

func (b deskFiles) Get(ctx context.Context, k files.Copy, paths []string, ask func(files.Offer, []string) (files.Place, error)) error {
	if len(paths) > 0 {
		return b.App.Get(ctx, k, paths, ask)
	}
	return b.clip.Get(ctx, k, paths, ask)
}

func (b deskFiles) Close() { b.clip.Close(); b.App.Close() }

// login is what the person has typed. It goes to the helper and nowhere else.
type login struct {
	user, password string
	room           Room
}

// LogIn is the answer to the step "login", with the place that the desktop has now.
func (s *Service) LogIn(id, user, password string, room Room) error {
	x := s.session(id)
	if x == nil || x.logins == nil {
		return errNoSession
	}
	select {
	case x.logins <- login{user, password, room}:
		return nil
	case <-x.ended.Done():
		return errNoSession
	}
}

func (v *desktop) run(start func() (*DesktopHelper, error)) error {
	ctx, stop := context.WithCancel(v.x.ended)
	defer stop()
	var looks sync.WaitGroup // at the picture
	device, over := make(chan error, 1), make(chan error, 3)
	go func() { device <- v.Session.Run() }()
	if v.Target != nil { // otherwise the device itself records
		looks.Go(func() { over <- v.record(ctx) })
	} else {
		close(v.begun)
		close(v.first)
	}
	if v.Target == nil && !v.verified { // whoever sits there reads the warning first, for a minute
		v.x.step(Step{Do: doState, State: &screen.State{Now: screen.Asking}})
	}
	certificate, err := v.Certificate(ctx)
	if err != nil {
		return <-device
	}
	if v.Session.Name() != "" && len(v.x.abilities) > 0 {
		v.there = v.x.checking(files.NewApp(v.Session.Send))
	}
	v.x.step(Step{Do: doLogin})
	var l login
	select {
	case l = <-v.x.logins:
	case err := <-device:
		return err
	case err := <-over:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}

	if v.h, err = start(); err != nil {
		return problem(codeNoHelper, err)
	}
	defer func() {
		stop()
		v.h.End()
		go func() { looks.Wait(); v.h.Forget() }()
	}()
	v.clip = rdphelper.NewClipboard(v.h.Helper, slices.Contains(v.x.abilities, text.AbilityCopyTo), slices.Contains(v.x.abilities, text.AbilityCopyFrom))
	defer v.clip.Close()
	v.clip.Check, v.clip.Results, v.clip.Refused = v.x.check, v.Session.Checked, v.Session.Refused
	if v.Target != nil { // otherwise the device sees itself what is copied
		v.clip.Begin, v.clip.Note = v.Session.Copying, v.Session.File
	} else {
		v.clip.Value, v.clip.Says = v.Session.Value, v.Session.Says
	}
	defer v.s.withFiles(v.x, func() copier {
		if v.there == nil {
			return v.clip
		}
		v.x.folders.Store(true)
		return deskFiles{v.clip, v.there}
	})()
	helper := make(chan error, 1)
	begun, late := time.Now(), time.AfterFunc(opening, func() { over <- &terminal.Ended{Why: reach.WhyNotOpened} })
	defer late.Stop()
	go func() {
		helper <- v.hear(func(empty bool) {
			if late.Stop(); empty {
				late.Reset(min(opening/2, opening-time.Since(begun)))
			}
		})
	}()
	w, h := l.room.fit()
	if err := v.h.SignIn(rdphelper.Login{User: l.user, Password: l.password, Certificate: *certificate, Layout: v.h.Layout, Scale: l.room.Scale, Width: w, Height: h, To: v.clip.To, From: v.clip.From, Name: v.Session.Name()}); err != nil {
		return problem(codeNoHelper, err)
	}
	select {
	case <-v.begun: // nothing goes there before the recording has a picture
	case err := <-over:
		return err
	}
	c, err := v.Session.Desktop(ctx)
	if err != nil {
		select {
		case err := <-device:
			return err
		case <-time.After(lastWord):
			return problem(codeSilent, err)
		}
	}
	defer c.Close()
	go func() { _, _ = io.Copy(c, v.h.Socket); c.Close() }()
	go func() { _, _ = io.Copy(toHelper{v}, c); v.h.Socket.Close() }()
	looks.Go(func() { over <- v.show(ctx) })

	select {
	case err := <-over:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case said := <-helper:
		if knows(said) {
			return said
		}
		select {
		case err := <-device:
			return err
		case <-time.After(lastWord):
			return said
		}
	case err := <-device:
		select {
		case said := <-helper:
			if knows(said) {
				return said
			}
		case <-time.After(lastWord):
		}
		return err
	}
}

// knows says whether the helper knows why it is over, and not only that it is.
func knows(err error) bool {
	e, ok := errors.AsType[*terminal.Ended](err)
	return ok && e.Why != terminal.WhyError
}

func tell(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// hear takes what the helper says, until it is over. The desktop is open with the first picture of Windows. Before it there is
// only an empty one, on a slow server for a long time: until then nobody sees it, nothing is done there, and it goes into no
// recording. there is called for both.
func (v *desktop) hear(there func(empty bool)) error {
	signedIn, drawn, open := false, false, false
	state := func() {
		z := v.size.Load()
		v.x.step(Step{Do: doState, State: &screen.State{Now: screen.Open, Monitors: []screen.Monitor{{Width: z.Width, Height: z.Height, Primary: true}}}})
	}
	for {
		e, err := v.h.Next()
		if err != nil {
			return problem(codeNoHelper, fmt.Errorf("the RDP helper: %w", err))
		}
		if err := v.clip.Handle(e); err != nil {
			return problem(codeNoHelper, err)
		}
		switch e.Is {
		case rdphelper.Open:
			signedIn = true
			there(true)
		case rdphelper.Size:
			if v.size.Store(&Room{Width: e.Width, Height: e.Height}); open {
				state()
			}
		case rdphelper.Drawn, rdphelper.Moved:
			if drawn = drawn || e.Is == rdphelper.Drawn; open {
				tell(v.toShow)
				tell(v.toRecord)
			}
		case rdphelper.News, rdphelper.Files:
			select {
			case <-v.news:
			default:
			}
			v.news <- e.Is == rdphelper.Files // only this goroutine sends
		case rdphelper.Text, rdphelper.Long:
			v.copied(e)
		case rdphelper.Ended:
			end := &terminal.Ended{Why: reach.WhyOf(e.Number)}
			if end.Why == terminal.WhyError {
				end.Detail = fmt.Sprintf("FreeRDP says %#x", e.Number)
			}
			return end
		}
		if signedIn && drawn && !open {
			open = true
			there(false)
			v.x.live.Store(v)
			v.x.step(Step{Do: doReady, Folders: v.x.folders.Load()})
			state()
			tell(v.toShow)
			tell(v.toRecord)
		}
	}
}

// copied passes on a text only if the person has just asked for it.
func (v *desktop) copied(e rdphelper.Event) {
	if !v.x.copying.answer() {
		return
	}
	st := Step{Do: doCopied, Text: e.Text}
	if e.Text == "" { // what was copied there, if anything, is newer than what lies here
		v.x.level.Store(v.s.host.Clipboard.Number())
	}
	if e.Is == rdphelper.Long {
		st.Why = "too-long"
	}
	v.x.step(st)
}

// show gives the page what has changed. The next picture comes only when an earlier one stands in the window,
// so the delay stays short.
func (v *desktop) show(ctx context.Context) error {
	e := tiles.NewEncoder()
	select {
	case <-v.first:
	case <-ctx.Done():
		return ctx.Err()
	}
	for number := uint32(1); ; {
		select {
		case <-v.toShow:
		case <-ctx.Done():
			return ctx.Err()
		}
		if v.hidden.Load() {
			continue
		}
		select {
		case v.unseen <- struct{}{}:
		case <-time.After(time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
		im := v.h.Picture()
		if im == nil {
			continue // it comes once more
		}
		parts, all, err := e.Encode(im, v.wholeShow.Swap(false))
		if err != nil {
			return problem(codeNoHelper, err)
		}
		if len(parts) == 0 {
			_ = v.Seen(0)
			continue
		}
		for i, b := range parts {
			v.x.step(Step{Do: doPictures, Pictures: []Picture{{Number: number, Width: uint32(im.W), Height: uint32(im.H), First: all && i == 0, Last: i == len(parts)-1, Data: b}}})
		}
		number++
	}
}

// Seen says that a picture stands in the window.
func (v *desktop) Seen(uint32) error {
	select {
	case <-v.unseen:
	default:
	}
	return nil
}

// toHelper brings the helper what Windows sends.
type toHelper struct{ v *desktop }

func (r toHelper) Write(b []byte) (int, error) {
	r.v.screen.Lock()
	defer r.v.screen.Unlock()
	return r.v.h.Socket.Write(b)
}

// record sends the device in between what the desktop shows, also while its window is hidden: at least one
// picture a second if something changes, and if that is too much, the desktop waits. The first picture is empty: it
// shows the device that all of this works. The next one is of the desktop, and with that the recording begins there.
func (v *desktop) record(ctx context.Context) error {
	e, im := tiles.NewEncoder(), tiles.New(1280, 800)
	last, number, said, taken := im, uint32(1), time.Now(), time.Now() // taken: packing a picture may take a while
	for whole, sent := true, 0; ; {
		if im != nil {
			parts, all, err := e.Encode(im, whole)
			if err != nil {
				return &terminal.Ended{Why: terminal.WhyNoRecording, Detail: err.Error()}
			}
			for i, b := range parts {
				if err := v.Session.Picture(screen.Picture{Number: number, Width: uint32(im.W), Height: uint32(im.H), First: all && i == 0, Last: i == len(parts)-1, Data: b}); err != nil {
					return v.broken(ctx, err)
				}
			}
			if last = im; len(parts) > 0 {
				number, said = number+1, time.Now()
			}
			switch sent++; sent {
			case 1:
				close(v.begun)
			case 2:
				close(v.first)
			}
		}
		if time.Since(said) > sameEvery {
			if err := v.Session.Same(); err != nil {
				return v.broken(ctx, err)
			}
			said = time.Now()
		}
		var open, held time.Duration
		if im != nil {
			open, held = e.Rest(recordAtMost)
		}
		select {
		case <-time.After(max(recordEvery, open) - time.Since(taken)):
		case <-ctx.Done():
			return ctx.Err()
		}
		if held > 0 {
			v.screen.Lock()
			select {
			case <-time.After(held):
			case <-ctx.Done():
			}
		}
		im, taken = nil, time.Now()
		select {
		case <-v.toRecord:
			if im = v.h.Picture(); im == nil {
				tell(v.toRecord)
			}
		default:
		}
		if held > 0 {
			v.screen.Unlock()
		}
		whole = false
		if im != nil || sent > 1 { // nobody can watch an empty one
			whole = v.wholeRecord.Swap(false)
		}
		if whole && im == nil {
			im = last // for somebody who begins to watch
		}
	}
}

// broken is for a picture that couldn't be sent. Mostly the device says why at the same moment.
func (v *desktop) broken(ctx context.Context, err error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * lastWord):
		return err
	}
}

// Close also ends the helper: run returns then.
func (v *desktop) Close() error { return v.Session.Close() }

func (v *desktop) acts(acts []Act) error {
	for _, a := range acts {
		if err := v.act(a); err != nil {
			return err
		}
	}
	return nil
}

// The scan codes of two keys. The browser of a Mac names them the other way round on a European keyboard.
const leftOfOne, besideShift = 41, 86

func (v *desktop) act(a Act) error {
	size := v.size.Load() // it may just have become smaller
	mouse := screen.Input{X: min(a.X, size.Width-1), Y: min(a.Y, size.Height-1), Code: uint32(a.Code)}
	switch a.Do {
	case "show":
		if v.hidden.Store(a.Hidden); !a.Hidden {
			v.wholeShow.Store(true)
			tell(v.toShow)
		}
		return nil
	case "size":
		return v.h.Resize(Room{Width: a.X, Height: a.Y}.fit())
	case "move":
		mouse.Kind = screen.MoveEvent
	case "button":
		mouse.Kind, mouse.Down = screen.ButtonEvent, a.Down
	case "wheel":
		mouse.Kind = screen.WheelEvent
	case "across":
		mouse.Kind = screen.WheelAcross
	case "key": // here the place on the keyboard, and not the name as for a screen
		code := uint32(a.Code)
		if other, ok := map[uint32]uint32{leftOfOne: besideShift, besideShift: leftOfOne}[code]; ok && v.h.Swap {
			code = other
		}
		return v.h.Input(screen.Input{Kind: screen.KeyEvent, Code: code, Down: a.Down})
	case "locks":
		return v.h.Locks(a.Code&1 != 0, a.Code&2 != 0, a.Code&4 != 0)
	case "attention":
		return v.h.Input(screen.Input{Kind: screen.Attention})
	case "let-go":
		return v.h.Input(screen.Input{Kind: screen.LetGo})
	case "paste":
		return v.paste(a.Text)
	case "copy":
		return v.copy(a.Key != "")
	default:
		return problem(codeRequest, errors.New("nobody can do this with a desktop"))
	}
	return v.h.Input(mouse)
}

// paste offers our text to Windows and waits until it has taken it. Only then the page presses Ctrl+V there.
func (v *desktop) paste(s string) error {
	if screen.CheckText(s) != nil {
		return &Problem{"too-long", ""}
	}
	err := v.clip.Text(s)
	if errors.Is(err, rdphelper.ErrNotTaken) {
		return problem(codeNotPasted, nil)
	} else if errors.Is(err, rdphelper.ErrComing) {
		return problem(codeComing, nil)
	}
	return err
}

// copy asks for the text that lies in Windows' clipboard. With new it is one that comes only now, because the
// page presses Ctrl+C there next.
func (v *desktop) copy(isNew bool) error {
	select {
	case <-v.news:
	default:
	}
	v.x.copying.asked()
	if !isNew {
		return v.h.Copy()
	}
	go func() {
		select {
		case files := <-v.news:
			if files { // the page fetches them, if the person may have them
				v.copied(rdphelper.Event{Is: rdphelper.Text})
			} else {
				_ = v.h.Copy()
			}
		case <-time.After(newsTime):
			v.copied(rdphelper.Event{Is: rdphelper.Text})
		case <-v.x.ended.Done():
		}
	}()
	return nil
}

// whyDesktop is why a desktop has ended, in the words of the page.
func whyDesktop(why string, behind bool) string {
	if why == reach.WhyChanged && behind {
		return codeIdentity // somebody can look there again
	}
	if why == terminal.WhyLogin || slices.Contains(endsOfDesktop, why) {
		return ofDesktop + why
	}
	return why
}

// endsOfDesktop are the reasons that only a desktop has. Whoever watches one hears only that the person has left.
var endsOfDesktop = []string{reach.WhyNoDesktop, reach.WhyNoNLA, reach.WhyChanged, reach.WhyAccount, reach.WhyPassword, reach.WhyRestricted, reach.WhyNoRight, reach.WhyTaken, reach.WhySignedOut, reach.WhyLeft, reach.WhyIdle, reach.WhyNotOpened, reach.WhyFrozen, reach.WhyWindows}
