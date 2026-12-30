package reach_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/rdp"
	fake "proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/agent/through"
	"proidentity/remote/files"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/scan"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

const desktopAddress = "192.0.2.20" // a Windows Server without a program of ours, with VNC beside it

// listen puts something at an address of the network.
func (x *world) listen(t *testing.T, address string, serve func(net.Conn)) {
	l := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	t.Cleanup(func() { l.Close() })
	x.net[address] = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
}

func vnc(c net.Conn) {
	defer c.Close()
	_, _ = io.WriteString(c, "RFB 003.008\n")
	_, _ = io.Copy(c, c)
}

// vncLogin asks for a password as a real VNC server does. If it is right, it takes keys, 8 bytes each time.
func vncLogin(right bool, keys int64) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		says := func(s string, then int64) {
			_, _ = io.WriteString(c, s)
			_, _ = io.CopyN(io.Discard, c, then)
		}
		says("RFB 003.008\n", 12)
		says("\x01\x02", 1)
		if says("the 16 byte test", 16); !right {
			says("\x00\x00\x00\x01\x00\x00\x00\x15Authentication failed", 0)
			return
		}
		says("\x00\x00\x00\x00", 1)
		says(strings.Repeat("\x00", 23)+"\x04SRV1", 8*keys)
	}
}

func (x *world) windows(t *testing.T) (*fake.Server, access.Target) {
	w := fake.New()
	x.listen(t, desktopAddress+":3389", w.Serve)
	x.listen(t, desktopAddress+":5900", vnc)
	return w, x.mustAdd(t, text.AccessTarget{Name: "OLD-SRV", Address: desktopAddress, RDP: 3389, VNC: 5900})
}

// opensOwn is opens for the desktop of SRV-01 itself.
func (x *world) opensOwn(t *testing.T, p waytest.Person, change func(*text.TicketSession)) (access.Opened, error) {
	return x.opens(t, p, access.Target{}, text.SessionDesktop, func(k *text.TicketSession) {
		k.Target = nil
		if change != nil {
			change(k)
		}
	})
}

// own serves SRV-01's own desktop, as its agent does.
func (x *world) own(t *testing.T, d *link.Conn, o access.Opened, w *fake.Server) (*desk.Cast, *tape, chan error) {
	p, done := x.record(t, o), make(chan error, 1)
	cast := desk.NewCast(p.w)
	m := &rdp.Middle{Windows: rdp.Windows{Dial: w.Dial, Leaf: w.Leaf, Sign: w.Sign, Pictures: &fake.Pictures{}}, Shows: cast, Note: p.w.Note}
	go func() {
		done <- reach.Serve(t.Context(), d, reach.Device{Kind: o.Ticket.Kind, Own: m, Shows: cast, Note: p.w.Note})
	}()
	return cast, p, done
}

// drawn waits until the helper has got so many pictures, and reads on afterwards.
func drawn(t *testing.T, a *fake.App, n int) {
	t.Helper()
	_ = a.C.SetReadDeadline(time.Now().Add(5 * time.Second))
	for n > 0 {
		b, err := fake.Read(a.C)
		if err != nil {
			t.Fatal(err)
		}
		if b[0] == 0 {
			n--
		}
	}
	_ = a.C.SetReadDeadline(time.Time{})
	go func() { _, _ = io.Copy(io.Discard, a.C) }()
}

// A desktop and VNC through a device in between: that one carries only bytes, and the app records.
func TestDesktopThroughADevice(t *testing.T) {
	x := newWorld(t)
	w, target := x.windows(t)
	if target.Found.RDP == nil || target.Found.RDP.Certificate != w.Certificate() || !target.Found.VNC || len(w.Got()) != 0 {
		t.Fatalf("found: %+v", target.Found)
	}
	for _, kind := range []string{text.SessionDesktop, text.SessionVNC} {
		x.went = nil
		o, err := x.opens(t, x.a.Admin, target, kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, p, app, device := x.page(t, o)
		certificate, err := s.Certificate(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		c, err := s.Desktop(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if kind == text.SessionDesktop {
			a, err := fake.SignIn(c, *certificate, fake.User, fake.Password)
			if err != nil {
				t.Fatal(err)
			}
			_ = a.Send(fake.Key())
			drawn(t, a, 2)
			if got := w.Got(); !slices.Equal(got[len(got)-1], fake.Key()) {
				t.Error("the key didn't arrive")
			}
		} else if hello := make([]byte, 12); certificate != nil {
			t.Error("VNC has no certificate")
		} else if _, err := io.ReadFull(c, hello); err != nil || string(hello) != "RFB 003.008\n" {
			t.Errorf("VNC says %q, %v", hello, err)
		}
		if p.seen.Load() {
			t.Errorf("%s: seen, and the app has shown nothing yet", kind)
		}
		if err := s.Picture(second); err != nil {
			t.Fatal(err)
		}
		s.Close()
		within(t, app)
		within(t, device)
		if _, n := p.play(t, x, o); n != 2 || !papers.InApp(kind, true) {
			t.Errorf("%s: %d pictures of the app in the recording", kind, n)
		}
		if want := desktopAddress + map[string]string{text.SessionDesktop: ":3389", text.SessionVNC: ":5900"}[kind]; !slices.Equal(x.went, []string{want}) {
			t.Errorf("%s: the device in between was at %q", kind, x.went)
		}
	}
}

// second is the first one with something of the target on it.
var second = screen.Picture{Number: 2, Width: 800, Height: 600, Last: true, Data: []byte{2}}

// A connection that comes to nothing has its recording, too, and says that nobody has seen anything, and why. If an app
// hides what it shows, the bytes say it.
func TestNothingToSee(t *testing.T) {
	x := newWorld(t)
	w, target := x.windows(t)
	w.Quiet = true // no key changes the picture
	page := x.oldSwitch(t)
	x.listen(t, desktopAddress+":3389", func(c net.Conn) { w.Serve(c) })
	browse := func(path string) func(*testing.T, *reach.Session) {
		return func(t *testing.T, s *reach.Session) { _, _ = get(t, browser(s), path) }
	}
	why := terminal.WhyClosed
	hacked := func(right bool, sends string) func(*testing.T, *reach.Session) { // whatever it has done, it says that the login was refused
		return func(t *testing.T, s *reach.Session) {
			x.listen(t, desktopAddress+":5900", vncLogin(right, 1))
			c := vectors.Must(s.Desktop(t.Context()))
			_, _ = io.WriteString(c, "RFB 003.008\n\x02"+strings.Repeat("r", 16)+sends)
			_, _ = io.Copy(io.Discard, c)
			why = terminal.WhyLogin
		}
	}
	signIn := func(password string) func(*testing.T, *reach.Session) {
		return func(t *testing.T, s *reach.Session) {
			c := vectors.Must(s.Desktop(t.Context()))
			if a, err := fake.SignIn(c, w.Certificate(), fake.User, password); err == nil {
				drawn(t, a, 1)
			} else {
				why = terminal.WhyLogin
			}
		}
	}
	for name, c := range map[string]struct {
		target access.Target
		kind   string
		do     func(*testing.T, *reach.Session)
		seen   bool
	}{
		"a wrong password":                      {target, text.SessionDesktop, signIn("guess"), false},
		"the app shows no picture of a desktop": {target, text.SessionDesktop, signIn(fake.Password), false},
		"the same, but much comes from it":      {target, text.SessionVNC, func(t *testing.T, s *reach.Session) { much(t, vectors.Must(s.Desktop(t.Context()))) }, true},
		"a wrong password with VNC":             {target, text.SessionVNC, hacked(false, ""), false},
		"VNC, and a single key is typed":        {target, text.SessionVNC, hacked(true, "\x01\x04keydown"), true},
		"VNC without a password": {target, text.SessionVNC, func(t *testing.T, s *reach.Session) {
			c := vectors.Must(s.Desktop(t.Context()))
			_, _ = io.WriteString(c, "RFB 003.008\n\x01")
			_, _ = io.ReadFull(c, make([]byte, 2*12+1)) // this one says everything back
			why = terminal.WhyLogin
		}, true},
		"Remote Desktop, and much is typed": {target, text.SessionDesktop, func(t *testing.T, s *reach.Session) {
			a := vectors.Must(fake.SignIn(vectors.Must(s.Desktop(t.Context())), w.Certificate(), fake.User, fake.Password))
			go func() { _, _ = io.Copy(io.Discard, a.C) }()
			before := len(w.Got())
			for range 200 {
				_ = a.Send(fake.Key())
			}
			for len(w.Got()) < before+200 {
				time.Sleep(time.Millisecond)
			}
			why = terminal.WhyLogin
		}, true},
		"a page that answers":    {page, text.SessionWeb, browse("https://" + switchAddress + "/"), true},
		"one without encryption": {page, text.SessionWeb, browse("http://" + switchAddress + "/"), true},
		"a page where nobody answers": {page, text.SessionWeb, func(t *testing.T, s *reach.Session) {
			delete(x.net, switchAddress+":443")
			browse("https://"+switchAddress+"/")(t, s)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			before := maps.Clone(x.net)
			defer func() { x.net = before }()
			o, err := x.opens(t, x.a.Admin, c.target, c.kind, nil)
			if err != nil {
				t.Fatal(err)
			}
			s, p, app, device := x.page(t, o)
			why = terminal.WhyClosed
			c.do(t, s)
			s.End(why)
			within(t, app)
			within(t, device)
			if _, n := p.play(t, x, o); n != 1 || p.seen.Load() != c.seen {
				t.Errorf("%d pictures, seen: %v", n, p.seen.Load())
			}
			if c.seen {
				why = ""
			} else if why != terminal.WhyClosed { // the device can't read it
				why = reach.ByApp + why
			}
			if p.nothing != why {
				t.Errorf("it came to nothing because of %q, not %q", p.nothing, why)
			}
		})
	}
}

// much makes the VNC server of these tests, which says everything back, say more than any login needs.
func much(t *testing.T, c net.Conn) {
	go func() { _, _ = c.Write(make([]byte, 100<<10)) }()
	if _, err := io.ReadFull(c, make([]byte, 100<<10)); err != nil {
		t.Error(err)
	}
}

// The desktop of a server with our agent: the agent names the certificate, records, and shows it to others.
func TestOwnDesktop(t *testing.T) {
	x := newWorld(t)
	w := fake.New()
	o, err := x.opensOwn(t, x.a.Admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, d := x.link(t, o)
	cast, p, device := x.own(t, d, o, w)
	watched := make(chan []string, 9)
	s := vectors.Must(reach.Open(a, reach.Options{Kind: text.SessionDesktop, Device: x.keys, Watched: func(n []string) { watched <- n }, Whole: func() {}}))
	app := make(chan error, 1)
	go func() { app <- s.Run() }()
	certificate, err := s.Certificate(t.Context())
	if err != nil || *certificate != w.Certificate() {
		t.Fatal(certificate, err)
	}
	h, err := fake.SignIn(vectors.Must(s.Desktop(t.Context())), *certificate, fake.User, fake.Password)
	if err != nil {
		t.Fatal(err)
	}
	drawn(t, h, 1)

	sees, err := x.opensOwn(t, x.a.Admin, func(k *text.TicketSession) { k.Kind, k.Watched = text.SessionWatch, &o.Ticket.Session })
	if err != nil {
		t.Fatal(err)
	}
	va, vd := x.link(t, sees)
	go cast.Watch(t.Context(), vd, sees.By.Username)
	v := vectors.Must(screen.Watch(va, x.keys))
	if n := <-watched; !slices.Equal(n, []string{"anna"}) {
		t.Errorf("the person who works reads %q", n)
	}
	if st, ok := vectors.Must(v.Receive()).(screen.State); !ok || st.Monitors[0].Width != 320 {
		t.Errorf("first comes %+v", st)
	}
	if p, ok := vectors.Must(v.Receive()).(screen.Picture); !ok || !p.First { // although nothing is drawn now
		t.Errorf("then comes %+v", p)
	}
	v.Close()
	if n := <-watched; len(n) != 0 {
		t.Errorf("nobody watches, but the person reads %q", n)
	}
	s.Close()
	within(t, app)
	if err := within(t, device); err != nil { // it was closed here
		t.Error(err)
	}
	p.sees.Half = p.half
	if papers.InApp(text.SessionDesktop, false) || p.Len() == 0 {
		t.Error("the agent has recorded it, not the app")
	}
}

// What nobody has approved, or what isn't there, doesn't open.
func TestNoOtherDesktop(t *testing.T) {
	x := newWorld(t)
	_, target := x.windows(t)
	page := x.oldSwitch(t)
	peter := x.a.Person(t, "peter")
	x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) {
		c.People = []text.AccessPerson{peter.AccessPerson}
		c.Grants = []text.AccessGrant{{Who: access.PersonName(peter.ID), Group: x.a.Group.ID, Kinds: []string{text.SessionTerminal, text.SessionScreen, text.SessionWeb, text.SessionVNC, text.AbilityCopyTo}}}
	}))
	only := target
	only.Found = &text.Found{Entry: target.Found.Entry, Address: target.Found.Address, VNC: true}
	for what, c := range map[string]struct {
		person waytest.Person
		target access.Target
		kind   string
		change func(*text.TicketSession)
	}{
		"a person without the right":        {peter, target, text.SessionDesktop, nil},
		"the same, on the server itself":    {peter, target, text.SessionDesktop, func(k *text.TicketSession) { k.Target = nil }},
		"a device that has only a page":     {x.a.Admin, page, text.SessionDesktop, nil},
		"VNC of a device without it":        {x.a.Admin, page, text.SessionVNC, nil},
		"a page of a device without one":    {x.a.Admin, target, text.SessionWeb, nil},
		"a terminal of a device without":    {x.a.Admin, target, text.SessionTerminal, nil},
		"VNC on the server itself":          {x.a.Admin, target, text.SessionVNC, func(k *text.TicketSession) { k.Target = nil }},
		"another kind":                      {x.a.Admin, target, "desktop-files", nil},
		"another kind on the server itself": {x.a.Admin, target, "rdp", func(k *text.TicketSession) { k.Target = nil }},
		"files without that right":          {x.a.Admin, target, text.SessionDesktop, func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyTo} }},
		"the same, on the server":           {x.a.Admin, target, text.SessionDesktop, func(k *text.TicketSession) { k.Target, k.Abilities = nil, []string{text.AbilityCopyTo} }},
		"a page with files":                 {peter, page, text.SessionWeb, func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyTo} }},
		"another name of the server":        {x.a.Admin, target, text.SessionDesktop, func(k *text.TicketSession) { k.Target, k.Device = nil, "SRV-02" }},
		"another name of the device":        {x.a.Admin, target, text.SessionDesktop, func(k *text.TicketSession) { k.Target = &text.Target{Entry: k.Target.Entry, Name: "NEW-SRV"} }},
	} {
		if _, err := x.opens(t, c.person, c.target, c.kind, c.change); err == nil {
			t.Errorf("%s: opened", what)
		}
	}
	if only.Has(text.SessionDesktop) || !only.Has(text.SessionVNC) {
		t.Error("only what was found can be opened")
	}
	more := *page.Found
	if more.RDP = (&text.FoundRDP{}); page.CheckFound(more) == nil {
		t.Error("found on a port that nobody has asked for")
	}

	// The touch was for the device behind SRV-01, and the server leads it to SRV-01 itself.
	id := papers.NewID()
	k := x.a.Ticket(x.app, x.appKeys, x.a.Admin.AccessPerson, x.agent, "SRV-01", x.keys, id, x.values.Give(id))
	k.Kind, k.Target = text.SessionDesktop, target.Named()
	yes := x.a.Admin.Sign(t, access.Connection(k))
	k.Target = nil
	door := access.Door{Policy: x.a.Policy, Working: x.s.Working, Self: x.agent.Self.ID, List: x.a.List, Device: x.device, Targets: x.targets}
	if _, err := door.Open(&x.values, id, x.s.Sign(k), yes); err == nil {
		t.Error("another device than the approved one: opened")
	}

	// The dialer goes only to the port of this kind.
	for kind, port := range map[string]uint32{text.SessionDesktop: 5900, text.SessionVNC: 3389, text.SessionWeb: 3389, "other": 3389} {
		if _, err := x.dialer.To(target, kind)(t.Context(), port); !errors.Is(err, reach.ErrElsewhere) {
			t.Errorf("%s reaches port %d: %v", kind, port, err)
		}
	}
}

// The app is hacked and says what it likes.
func TestHackedAppWithDesktop(t *testing.T) {
	x := newWorld(t)
	w, target := x.windows(t)
	connect := func(stream, port uint32) func(*link.Messages) error {
		return func(m *link.Messages) error {
			return terminal.Send(m, link.ReachConnect, reach.Connect{Stream: stream, Port: port})
		}
	}
	twice := func(port uint32) func(*link.Messages) error {
		return func(m *link.Messages) error { return errors.Join(connect(1, port)(m), connect(2, port)(m)) }
	}
	opened := func(m *link.Messages) error {
		return m.Send(link.ReachOpened, []byte("http://"+desktopAddress+":3389/"))
	}
	saved := func(m *link.Messages) error {
		return terminal.Send(m, link.ReachSaved, reach.Saved{How: reach.Saving, Name: "a.zip"})
	}
	picture := func(m *link.Messages) error { return terminal.Send(m, link.ScreenPicture, first) }
	copies := func(m *link.Messages) error { return terminal.Send(m, link.ReachCopying, reach.Copying{Files: 1}) }
	file := func(f files.Fact) func(*link.Messages) error {
		return func(m *link.Messages) error { return m.Send(link.ReachFile, f.Bytes()) }
	}
	for what, c := range map[string]struct {
		own     bool
		picture bool // it sends one first, as it should
		does    func(*link.Messages) error
	}{
		"the port of VNC":                  {false, true, connect(1, 5900)},
		"another port":                     {false, true, connect(1, 22)},
		"a second connection":              {false, true, twice(3389)},
		"no picture before the connection": {false, false, connect(1, 3389)},
		"an address of a page":             {false, true, opened},
		"a file of a page":                 {false, true, saved},
		"files":                            {false, true, func(m *link.Messages) error { return m.Send(link.FilesLook, nil) }},
		"a copy that nobody has approved":  {false, true, copies},
		"a file that nobody has approved":  {false, true, file(files.Fact{Do: files.From, Path: "a.txt"})},
		"a file under another name":        {false, true, file(files.Fact{Do: files.To, Path: "../a.txt"})},
		"a file that is renamed":           {false, true, file(files.Fact{Do: "rename", Path: "a.txt", Name: "b.txt"})},
		"own: a copy beside the RDP":       {true, false, copies},
		"own: a file beside the RDP":       {true, false, file(files.Fact{Do: files.To, Path: "a.txt"})},
		"own: a port":                      {true, false, connect(1, 3389)},
		"own: a second connection":         {true, false, twice(0)},
		"own: pictures of the app":         {true, false, picture},
		"own: nothing has changed":         {true, false, func(m *link.Messages) error { return m.Send(link.ReachSame, nil) }},
		"own: files":                       {true, false, func(m *link.Messages) error { return m.Send(link.FilesLook, nil) }},
		"own: input beside the RDP":        {true, false, func(m *link.Messages) error { return m.Send(link.ScreenInput, nil) }},
		"own: it says that the server is up": {true, false, func(m *link.Messages) error {
			return terminal.Send(m, link.DesktopReady, reach.Ready{Certificate: make([]byte, 32)})
		}},
	} {
		t.Run(what, func(t *testing.T) {
			o, err := x.opens(t, x.a.Admin, target, text.SessionDesktop, func(k *text.TicketSession) {
				if c.own {
					k.Target = nil
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			a, d := x.link(t, o)
			done := make(chan error, 1)
			if c.own {
				_, _, done = x.own(t, d, o, w)
			} else {
				go func() {
					done <- reach.Serve(t.Context(), d, reach.Device{Kind: text.SessionDesktop, Target: o.Target, Connect: x.dialer.To(*o.Target, text.SessionDesktop), Shows: desk.NewCast(x.record(t, o).w), Note: func(string) {},
						Files: &files.Device{Abilities: []string{text.AbilityCopyTo}, Note: func(files.Fact) error { t.Error("it stands in the recording"); return nil }}})
				}()
			}
			m, _, err := a.Channel()
			if err != nil {
				t.Fatal(err)
			}
			if c.picture {
				err = picture(m)
			}
			if err := errors.Join(err, c.does(m)); err != nil {
				t.Fatal(err)
			}
			for err == nil {
				var k link.Type
				if k, _, err = m.Receive(); k == link.End {
					a.Close()
				}
			}
			word(t, within(t, done), reach.WhyForbidden)
		})
	}
}

// Through a device in between only the app sees files, so it says what goes over. If that can't be noted, the session
// ends.
func TestFilesThroughADevice(t *testing.T) {
	x := newWorld(t)
	_, target := x.windows(t)
	for _, refuse := range []string{"", "Control", "recording"} {
		o, err := x.opens(t, x.a.Admin, target, text.SessionDesktop, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, d := x.link(t, o)
		noted, done := make(chan string, 9), make(chan error, 1)
		no := func(who string) error {
			if refuse == who {
				return errors.New("no")
			}
			return nil
		}
		go func() {
			done <- reach.Serve(t.Context(), d, reach.Device{Kind: text.SessionDesktop, Target: o.Target, Connect: x.dialer.To(*o.Target, text.SessionDesktop), Shows: desk.NewCast(x.record(t, o).w), Note: func(string) {},
				Files: &files.Device{Abilities: []string{text.AbilityCopyTo, text.AbilityCopyFrom}, Begin: func(_ context.Context, to bool, n uint32, bytes uint64) error {
					noted <- fmt.Sprintf("%v %d %d", to, n, bytes)
					return no("Control")
				}, Note: func(f files.Fact) error {
					noted <- fmt.Sprintf("%s %s %d %s", f.Do, f.Path, f.Came, f.Why)
					return no("recording")
				}}})
		}()
		s := vectors.Must(reach.Open(a, reach.Options{Kind: text.SessionDesktop, Device: x.keys, Target: o.Target, Watched: func([]string) {}, Whole: func() {}}))
		go s.Run()
		if err := errors.Join(s.Copying(false, 2, 7, nil), s.File(files.Fact{Do: files.From, Path: "x/a.txt", Size: 7}), s.File(files.Fact{Do: files.From, Path: "x/a.txt", Size: 7, Over: true, Came: 3, Why: "a word of a hacked app\nand a line"})); err != nil {
			t.Fatal(err)
		}
		if refuse == "" {
			if got := []string{<-noted, <-noted, <-noted}; !slices.Equal(got, []string{"false 2 7", "from x/a.txt 0 ", "from x/a.txt 3 " + files.WhyError}) {
				t.Errorf("%q", got)
			}
			s.Close()
			if err := within(t, done); err != nil {
				t.Error(err)
			}
			continue
		}
		word(t, within(t, done), terminal.WhyNoRecording)
		s.Close()
	}
}

// What a scanner has signed for this copy stands in the recording, and what the app says about it alone counts as not checked. Never more goes over than
// was announced.
func TestCheckedThroughADevice(t *testing.T) {
	x := newWorld(t)
	_, target := x.windows(t)
	scanner, random := text.Hash(vectors.Seed("scanner")), vectors.Seed("copy")
	check := &files.Check{MainKey: x.s.Working.MainKey, Rule: func() scan.Rule { return scan.Only }, Scanner: func(h text.Hash) (text.Pair, bool) { return vectors.Pair("scanner"), h == scanner }}
	signed := func(copy text.Random, v scan.Verdict) []byte {
		return scan.Pack(vectors.Must(vectors.Key("scanner").Sign(text.ScanResults{MainKey: check.MainKey, Scanner: scanner, Copy: copy, Files: []text.ScannedFile{scan.Entry(sha256.Sum256([]byte("a")), 1, v)}})))
	}
	virus, file := scan.Verdict{Result: scan.Threat, Word: "Eicar"}, func(path string, over bool) files.Fact {
		f := files.Fact{Do: files.From, Path: path, Size: 1, Over: over}
		if over {
			f.Came, f.Sum = 1, sha256.Sum256([]byte("a"))
		}
		return f
	}
	for what, c := range map[string]struct {
		does func(*reach.Session) error
		want []string // nil: it ends the session
	}{
		"a result": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, random[:]), s.File(file("a", false)), s.File(file("a", true)), s.Checked(false, signed(random, virus)), s.Checked(false, nil))
		}, []string{"a threat Eicar"}},
		"a threat, and nothing is offered": {func(s *reach.Session) error {
			return errors.Join(s.Copying(true, 1, 1, random[:]), s.Checked(true, signed(random, virus)), s.Refused(true, "b.exe"))
		}, []string{"b.exe threat Eicar"}},
		"none, and then the next copy": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, random[:]), s.File(file("a", false)), s.File(file("a", true)), s.Copying(false, 1, 1, nil))
		}, []string{"a unchecked no-scanner"}},
		"it doesn't say anything about scanners": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, nil), s.File(file("a", false)), s.File(file("a", true)))
		}, []string{"a unchecked no-scanner"}},
		"a result of another copy": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, random[:]), s.Checked(false, signed(vectors.Seed("before"), scan.Verdict{Result: scan.Clean})))
		}, nil},
		"more than was announced": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, random[:]), s.File(file("a", false)), s.File(file("b", false)))
		}, nil},
		"too many files": {func(s *reach.Session) error { return s.Copying(false, files.MaxFiles+1, 1, random[:]) }, nil},
		"too many bytes": {func(s *reach.Session) error { return s.Copying(false, 1, 1<<63, random[:]) }, nil},
		"an end without a beginning": {func(s *reach.Session) error {
			return errors.Join(s.Copying(false, 1, 1, random[:]), s.File(file("a", true)))
		}, nil},
	} {
		t.Run(what, func(t *testing.T) {
			o := vectors.Must(x.opens(t, x.a.Admin, target, text.SessionDesktop, nil))
			a, d := x.link(t, o)
			noted, done := make(chan string, 9), make(chan error, 1)
			go func() {
				done <- reach.Serve(t.Context(), d, reach.Device{Kind: text.SessionDesktop, Target: o.Target, Connect: x.dialer.To(*o.Target, text.SessionDesktop), Shows: desk.NewCast(x.record(t, o).w), Note: func(string) {},
					Files: &files.Device{Abilities: []string{text.AbilityCopyTo, text.AbilityCopyFrom}, Check: check, Begin: func(context.Context, bool, uint32, uint64) error { return nil }, Note: func(f files.Fact) error {
						if f.Do == files.Checking {
							noted <- fmt.Sprintf("%s %s %s", f.Path, f.Result, f.Word)
						}
						return nil
					}}})
			}()
			s := vectors.Must(reach.Open(a, reach.Options{Kind: text.SessionDesktop, Device: x.keys, Target: o.Target, Watched: func([]string) {}, Whole: func() {}}))
			go s.Run()
			defer s.Close()
			if err := c.does(s); err != nil && c.want != nil {
				t.Fatal(err)
			}
			if c.want == nil {
				word(t, within(t, done), reach.WhyForbidden)
				return
			}
			for _, want := range c.want {
				got := "nothing"
				select {
				case got = <-noted:
				case <-time.After(5 * time.Second):
				}
				if got != want {
					t.Errorf("%q, want %q", got, want)
				}
			}
		})
	}
}

// Another certificate than the one from the list, and a Remote Desktop that shows its screen to everybody.
func TestDesktopChanged(t *testing.T) {
	x := newWorld(t)
	w, target := x.windows(t)
	w.Renew()
	o, err := x.opens(t, x.a.Admin, target, text.SessionDesktop, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _, _ := x.page(t, o)
	defer s.Close()
	if _, err := fake.SignIn(vectors.Must(s.Desktop(t.Context())), *vectors.Must(s.Certificate(t.Context())), fake.User, fake.Password); !errors.Is(err, fake.ErrCertificate) {
		t.Errorf("another certificate: %v", err)
	}
	// What a Windows of a company says about a right password: other hours or another computer (0x20009), Protected Users, no NTLM.
	for _, n := range []uint32{0x20009, 0x20017, 0x2001f} {
		if reach.WhyOf(n) != reach.WhyRestricted {
			t.Errorf("%#x: %s", n, reach.WhyOf(n))
		}
	}
	if reach.WhyOf(0x2000b) != reach.WhyChanged {
		t.Error("the word for it")
	}
	open := fake.New()
	open.NoNLA = true
	x.listen(t, otherAddress+":3389", open.Serve)
	_, err = x.add(t, text.AccessTarget{Name: "OPEN", Address: otherAddress, RDP: 3389}, true)
	if why, ok := errors.AsType[*through.Trouble](err); !ok || why.Why != papers.LookNoNLA {
		t.Errorf("without NLA: %v", err)
	}
	// Nothing of what the device in between hasn't found itself.
	target.Found.RDP = &text.FoundRDP{Certificate: w.Certificate()}
	if err := target.SeenBy(x.keys); err == nil || !strings.Contains(err.Error(), "found there") {
		t.Errorf("a certificate that a hacked app has put in: %v", err)
	}
	if _, err := s.Dial(context.Background(), "tcp", desktopAddress+":3389"); err == nil {
		t.Error("a session with a desktop opens pages")
	}
}
