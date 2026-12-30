package remote

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/desk/fakedesk"
	"proidentity/remote/link"
	"proidentity/remote/screen"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// page is what the app's page does with the steps of a screen.
type page struct {
	testing.TB
	*app
	id      string
	state   screen.State
	image   *tiles.Image
	monitor uint32
	copied  []string
	watched []string
	whole   int // so many whole pictures
	end     *Step
}

func (p *page) draw(x Picture) {
	p.Helper()
	if x.First {
		p.whole++
		p.image, p.monitor = tiles.New(int(x.Width), int(x.Height)), x.Monitor
	}
	if p.image == nil {
		p.Fatal("a change, but nothing before it")
	}
	if err := tiles.Decode(p.image, x.Data); err != nil {
		p.Fatal(err)
	}
}

// until takes the steps until ok is true or the session has ended.
func (p *page) until(what string, ok func() bool) {
	p.Helper()
	late := time.AfterFunc(10*time.Second, func() { _ = p.Close(p.id) })
	defer late.Stop()
	for !ok() {
		if p.end != nil {
			p.Fatalf("%s: %+v, %+v", what, *p.end, p.state)
		}
		switch st := p.Next(p.id); st.Do {
		case doState:
			p.state = *st.State
		case doPictures:
			for _, x := range st.Pictures {
				if p.draw(x); x.Last {
					_ = p.Seen(p.id, x.Number) // the session may just have ended
				}
			}
		case doCopied:
			p.copied = append(p.copied, st.Text)
		case doWatched:
			p.watched = st.Watchers
		case doEnd:
			p.end = &st
		}
	}
}

func (p *page) does(acts ...Act) {
	p.Helper()
	if err := p.Act(p.id, acts); err != nil {
		p.Fatal(err)
	}
}

func (p *page) red(x, y int) bool {
	return p.image != nil && bytes.Equal(p.image.Pix[(y*p.image.W+x)*4:][:3], []byte{0, 0, 255})
}

func click(monitor, x, y uint32) []Act {
	return []Act{{Do: "move", Monitor: monitor, X: x, Y: y}, {Do: "button", Monitor: monitor, X: x, Y: y, Code: 1, Down: true}, {Do: "button", Monitor: monitor, X: x, Y: y, Code: 1}}
}

func (a *app) screen(t testing.TB, d *device, control bool) *page {
	t.Helper()
	id, err := a.Screen(a.idOf(d), control, false, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	return &page{TB: t, app: a, id: id}
}

// From the list of the devices over the approval and the person's yes to the recording.
func TestScreen(t *testing.T) {
	asked, allow := make(chan desk.Question, 1), make(chan struct{})
	pc := &fakedesk.Screen{Answer: func(_ context.Context, q desk.Question) error { asked <- q; <-allow; return nil }}
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", pc)
	a := s.app(t, "anna")
	if l := a.devices(t); !l[0].Windows || !l[0].Screen || !l[0].See || l[0].Terminal {
		t.Fatalf("%+v", l)
	}

	p := a.screen(t, d, true)
	st := a.Next(p.id)
	if st.Do != doApprove || st.Approve.Kind != text.SessionScreen || st.Approve.Device != "PC-RECEPTION" || st.Approve.Username != "anna" {
		t.Fatalf("%+v", st)
	}
	p.until("the question", func() bool { return p.state.Now == screen.Asking })
	if q := <-asked; q.Name != "anna" || !q.Control || q.Direct {
		t.Errorf("%+v", q)
	}
	close(allow)
	p.until("the first picture", func() bool { return p.image != nil && p.state.Now == screen.Open })
	if a.touches != 1 {
		t.Error("one connection needs", a.touches, "touches")
	}

	p.does(click(0, 100, 200)...)
	p.until("the click", func() bool { return p.red(110, 210) })
	p.does(Act{Do: "char", Text: "ľš€"}, Act{Do: "key", Key: "Control", Down: true}, Act{Do: "key", Key: "z", Down: true}, Act{Do: "key", Key: "z"}, Act{Do: "key", Key: "Control"},
		Act{Do: "key", Key: "AudioVolumeUp", Down: true}, Act{Do: "wheel", X: 1, Y: 1, Code: -120}, Act{Do: "attention"}, Act{Do: "paste", Text: "from here"})
	var got []screen.Input
	for range 100 {
		if got = pc.Did(); pc.Clipboard() == "from here" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	want := []screen.Input{{Kind: screen.CharEvent, Code: 'ľ'}, {Kind: screen.CharEvent, Code: 'š'}, {Kind: screen.CharEvent, Code: '€'},
		{Kind: screen.KeyEvent, Code: 0x11, Down: true}, {Kind: screen.KeyEvent, Code: 'Z', Down: true}, {Kind: screen.KeyEvent, Code: 'Z'}, {Kind: screen.KeyEvent, Code: 0x11},
		{Kind: screen.WheelEvent, X: 1, Y: 1, Code: 0xffffff88}, {Kind: screen.Attention}}
	if len(got) < 3+len(want) || !slices.Equal(got[3:3+len(want)], want) {
		t.Errorf("%+v", got)
	}
	if err := a.Act(p.id, []Act{{Do: "paste", Text: strings.Repeat("x", screen.MaxText+1)}}); code(err) != "too-long" {
		t.Error(err)
	}

	pc.SetClipboard("from there")
	p.does(Act{Do: "copy", Key: "c"})
	p.until("the copied text", func() bool { return len(p.copied) > 0 })
	if p.copied[0] != "from there" {
		t.Errorf("%q", p.copied)
	}

	// jana watches: the same pictures, and nothing that she could do.
	s.may("jana", text.SessionWatch)
	j := s.app(t, "jana")
	running := j.running(t)
	if len(running) != 1 || running[0].Kind != text.SessionScreen || !running[0].Watch {
		t.Fatalf("%+v", running)
	}
	v := &page{TB: t, app: j, id: must(j.Watch(running[0].ID, false, ""))}
	p.until("who watches", func() bool { return slices.Equal(p.watched, []string{"jana"}) })
	seen := make(chan struct{})
	go func() {
		defer close(seen)
		v.until("the click, for jana", func() bool { return v.red(110, 210) })
	}()
	whole := p.whole
	p.until("a whole picture for jana", func() bool { return p.whole > whole })
	<-seen
	if err := j.Act(v.id, []Act{{Do: "let-go"}}); err == nil {
		t.Error("whoever watches can do something")
	}

	p.does(Act{Do: "show", Monitor: 1})
	p.until("the other monitor", func() bool { return p.state.Monitor == 1 && p.monitor == 1 && p.image.W == 640 })
	p.does(click(1, 20, 20)...)
	p.until("a click there", func() bool { return p.red(30, 30) })
	pc.Pause(true)
	p.until("Pause", func() bool { return p.state.Now == screen.Paused })
	pc.Pause(false)
	p.until("it goes on", func() bool { return p.state.Now == screen.Open })
	pc.End()
	p.until("End", func() bool { return p.end != nil })
	v.until("End, for jana", func() bool { return v.end != nil })
	if p.end.Why != screen.WhyThere || v.end.Why != screen.WhyThere {
		t.Errorf("%+v, %+v", p.end, v.end)
	}

	// The recording ends with the last picture.
	s.quiet()
	all := a.recordings(t).Recordings
	if len(all) != 1 || all[0].Kind != text.SessionScreen {
		t.Fatalf("%+v", all)
	}
	o := must(a.Open(all[0].ID, "a test"))
	if o.Kind != text.SessionScreen || !o.Complete {
		t.Errorf("%+v", o)
	}
	last := p.image
	if err := a.Play(o.ID, 0); err != nil {
		t.Fatal(err)
	}
	for {
		l := must(a.Shown(o.ID))
		if len(l) == 0 {
			break
		}
		for _, x := range l {
			if x.Mark != nil {
				continue
			}
			if x.Picture == nil || x.Output != nil || x.Gap {
				t.Fatalf("%+v", x)
			}
			p.draw(*x.Picture)
		}
	}
	if !bytes.Equal(p.image.Pix, last.Pix) {
		t.Error("the recording ends with another picture")
	}
}

// Whoever may only see it can do nothing, and the app says so before the device ends it.
func TestOnlySeeing(t *testing.T) {
	s, pc := newStandIn(t), &fakedesk.Screen{}
	d := s.addPC("PC-RECEPTION", pc)
	s.may("jana", text.SessionScreenView, text.RightDirect)
	a := s.app(t, "jana")
	if l := a.devices(t); l[0].Screen || !l[0].See {
		t.Fatalf("%+v", l)
	}
	p := a.screen(t, d, true)
	p.until("no right to control it", func() bool { return p.end != nil })
	if p.end.Why != codeNoRight || a.touches != 0 {
		t.Errorf("%+v", p.end)
	}
	p = a.screen(t, d, false)
	p.until("a picture", func() bool { return p.image != nil })
	if err := a.Act(p.id, click(0, 1, 1)); code(err) != codeNoRight {
		t.Error(err)
	}
	p.does(Act{Do: "show", Monitor: 1})
	p.until("the other monitor", func() bool { return p.monitor == 1 })
	if len(pc.Did()) > 0 {
		t.Error(pc.Did())
	}
}

// A hacked device wants to put something into the clipboard of the person who works there.
func TestTextNobodyAskedFor(t *testing.T) {
	s := newStandIn(t)
	d := s.addPC("PC-RECEPTION", nil)
	s.hacked = func(c *link.Conn) {
		m, _, err := c.Channel()
		if err != nil {
			t.Error(err)
			return
		}
		sends := func(text string) { _ = terminal.Send(m, link.ScreenCopied, screen.Copied{Text: text}) }
		_ = screen.SendState(m, screen.State{Now: screen.Open, Monitors: []screen.Monitor{{Width: 800, Height: 600}}})
		sends("at the beginning")
		for kind := link.Type(0); kind != link.ScreenCopy; {
			if kind, _, err = m.Receive(); err != nil {
				t.Error(err)
				return
			}
			if kind == link.ScreenInput {
				sends("because of a key")
			}
		}
		sends("the answer")
		sends("and more")
		_ = terminal.Send(m, link.End, terminal.Ended{Why: screen.WhyThere})
		_, _, _ = m.Receive()
	}
	p := s.app(t, "anna").screen(t, d, true)
	p.until("the screen", func() bool { return p.state.Now == screen.Open })
	p.does(Act{Do: "char", Text: "a"})
	time.Sleep(200 * time.Millisecond) // so that its answer to the key comes before anybody asks
	p.does(Act{Do: "copy", Key: "c"})
	p.until("the end", func() bool { return p.end != nil })
	if !slices.Equal(p.copied, []string{"the answer"}) {
		t.Errorf("%q", p.copied)
	}
}

// What the person at the PC does, in the app's own words where the device's mean something else here.
func TestNotAllowed(t *testing.T) {
	for why, want := range map[string]string{
		screen.WhyRefused: screen.WhyRefused, screen.WhyNobody: screen.WhyNobody, screen.WhyBusy: screen.WhyBusy,
		screen.WhyNoAnswer: whyUnanswered, screen.WhyLeft: whyPersonLeft,
	} {
		s := newStandIn(t)
		d := s.addPC("PC-RECEPTION", &fakedesk.Screen{Answer: func(context.Context, desk.Question) error { return &terminal.Ended{Why: why} }})
		p := s.app(t, "anna").screen(t, d, true)
		p.until(why, func() bool { return p.end != nil })
		if p.end.Why != want || p.image != nil {
			t.Errorf("%s: %+v", why, p.end)
		}
	}
}

// The rights to a screen: what the page has shown is what somebody signs, and nothing gets lost.
func TestScreenRights(t *testing.T) {
	s := newStandIn(t)
	s.addPC("PC-RECEPTION", &fakedesk.Screen{})
	a := s.app(t, "anna")
	group := a.access(t).Groups[0].ID
	jana := func() Grant {
		for _, x := range a.access(t).People {
			if x.Username == "jana" && len(x.Groups) == 1 {
				return x.Groups[0]
			}
		}
		return Grant{}
	}
	for _, x := range []struct{ give, want Grant }{
		{Grant{group, true, false, false, true, true, true, true, false, true}, Grant{group, true, false, false, true, true, true, true, false, true}},
		{Grant{group, false, true, true, true, false, false, false, true, false}, Grant{group, false, true, true, false, false, false, false, true, false}}, // control includes seeing
		{Grant{group, false, true, false, false, true, true, true, false, false}, Grant{group, false, true, false, false, false, true, true, false, false}},
		{Grant{group, false, false, false, true, false, false, false, true, true}, Grant{group, false, false, false, true, false, false, false, false, false}}, // whoever only sees copies nothing
	} {
		if err := a.SetPerson("id-jana", Rights{Groups: []Grant{x.give}}); err != nil {
			t.Fatal(err)
		}
		if got := jana(); got != x.want {
			t.Errorf("%+v instead of %+v", got, x.want)
		}
	}
	line := must(a.NewLine())
	code := func(line string) string { _, code := wordsOf(line); return code }
	if !strings.HasPrefix(line.Windows, "[Net.") || code(line.Line) != code(line.Windows) {
		t.Errorf("%+v", line)
	}
	joined := must(s.asksToJoin(line.Windows, "RECEPCIA"))
	if w := must(a.Devices()).Waiting; len(w) != 1 || w[0].Code != joined || w[0].System != "Windows 11 Pro 25H2" {
		t.Errorf("%+v", w)
	}
	if err := a.AddDevice(joined, "PC-NEW", group, ""); err != nil {
		t.Fatal(err)
	}
	l := a.devices(t)
	if d := l[slices.IndexFunc(l, func(d Device) bool { return d.Name == "PC-NEW" })]; !d.Screen || d.Terminal {
		t.Errorf("%+v", d)
	}
}
