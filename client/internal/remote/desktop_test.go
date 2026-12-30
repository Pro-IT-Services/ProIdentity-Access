package remote

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
	"unsafe"

	"wg-client/internal/remote/browse"

	"proidentity/remote/agent/rdp/fakewindows"
	"proidentity/remote/link"
	"proidentity/remote/papers"
	"proidentity/remote/rdphelper"
	"proidentity/remote/reach"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

const oldAddress = "192.0.2.20" // a Windows without a program of ours

// helpers plays the RDP helper: its language as rdphelper.go describes it, and package fakewindows for what it
// says to Windows.
type helpers struct {
	mu      sync.Mutex
	heard   []string // all lines from the app, without the password
	started int
	ended   int
	says    string // instead of all that: one that a hostile server has taken over
	breaks  bool   // with a key it says something that the agent never lets through
}

func (f *helpers) lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.heard)
}

func (f *helpers) start() (*DesktopHelper, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	here, there := net.Pipe()
	memory := make([]byte, rdphelper.Memory)
	f.mu.Lock()
	f.started++
	f.mu.Unlock()
	go func() {
		defer outW.Close()
		f.serve(inR, outW, there, memory)
	}()
	return &DesktopHelper{Helper: rdphelper.New(inW, outR, memory), Socket: here, Layout: 0x41b, Forget: func() {}, End: func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ended++
		inR.Close()
		outR.Close()
		here.Close()
		there.Close()
	}}, nil
}

func (f *helpers) serve(in io.Reader, out io.Writer, c net.Conn, memory []byte) {
	given := map[string]string{}
	r := bufio.NewReader(in)
	next := func() (word, rest string) {
		l, _ := r.ReadString('\n')
		word, rest, _ = strings.Cut(strings.TrimSpace(l), " ")
		if word != "password" {
			f.mu.Lock()
			f.heard = append(f.heard, strings.TrimSpace(l))
			f.mu.Unlock()
		}
		return word, rest
	}
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	for word, rest := next(); word != "go"; word, rest = next() {
		if word == "" {
			return
		}
		given[word] = rest
	}
	if f.says != "" {
		say("%s", f.says)
		return
	}
	plain := func(name string) string { b, _ := base64.StdEncoding.DecodeString(given[name]); return string(b) }
	var sum text.Hash
	_, _ = hex.Decode(sum[:], []byte(given["certificate"]))
	a, err := fakewindows.SignIn(c, sum, plain("domain")+`\`+plain("user"), plain("password"))
	if errors.Is(err, fakewindows.ErrCertificate) {
		say("ended %d", 0x2000b)
		return
	} else if err != nil {
		say("ended %d", 0x20014)
		return
	}
	clip := fakewindows.NewClipHelper(given["files"], a, say)
	say("size %s", given["size"])
	say("open")
	go func() {
		n := (*uint32)(unsafe.Pointer(&memory[16]))
		for {
			b, err := fakewindows.Read(a.C)
			switch {
			case err != nil:
				say("ended 0")
				return
			case clip.Packet(b):
			case b[0] == 0: // a picture: the next colour
				*n++
				for i := 64; i < 64+4*3840*300; i += 4 {
					memory[i]++
				}
				*n++
				say("drawn")
			case len(b) >= 37 && b[0] == 3 && b[7] == 0x68 && b[29] == 47:
				say("ended %d", 0x10000|binary.LittleEndian.Uint32(b[33:]))
				return
			}
		}
	}()
	for word, rest := next(); word != ""; word, rest = next() {
		switch word {
		case "key":
			if _ = a.Send(fakewindows.Key()); f.breaks {
				_ = a.Send(fakewindows.Opened(5, 0))
			}
			if rest == "46 1" { // C
				say("news")
			}
		case "size":
			say("size %s", rest)
		case "paste":
			say("offered")
		case "copy":
			say("text %s", base64.StdEncoding.EncodeToString([]byte("čo je tam")))
		default:
			clip.Line(word, rest)
		}
	}
}

// behindWindows is a server with an old Windows behind it, and an app with a helper.
func behindWindows(t *testing.T) (s *standIn, w *fakewindows.Server, a *app, h *helpers, d Device) {
	s = newStandIn(t)
	srv := s.add("SRV-01", "srv01", "Debian GNU/Linux 12 (bookworm)", true)
	w, h = fakewindows.New(), &helpers{}
	s.opens(oldAddress+":3389", w.Serve)
	s.opens(oldAddress+":5900", func(c net.Conn) { _, _ = io.WriteString(c, "RFB 003.008\n"); _, _ = io.Copy(io.Discard, c) })
	a = s.app(t, "anna")
	a.host.Desktop = h.start
	a.devices(t)
	n := NewTarget{Through: a.idOf(srv), Name: "OLD-SRV", Group: a.access(t).Groups[0].ID, Address: oldAddress, RDP: 3389, VNC: 5900}
	id, err := a.SetTarget(n)
	if err != nil {
		t.Fatal(err)
	}
	if seen, err := a.LookThere(id); err != nil || seen != (Seen{RDP: true, VNC: true}) {
		t.Fatalf("%+v %v", seen, err)
	}
	if err := a.KeepTarget(id, false); err != nil {
		t.Fatal(err)
	}
	if d = a.one(t, "OLD-SRV"); !d.Desktop || d.Page || d.Terminal || d.Target.RDP != 3389 {
		t.Fatalf("%+v %+v", d, d.Target)
	}
	return s, w, a, h, d
}

// desktop opens one until Windows waits for the login.
func (a *app) desktop(t *testing.T, device string) *page {
	t.Helper()
	id, err := a.Desktop(device, false, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if st := a.Next(id); st.Do != doApprove || st.Approve.Kind != text.SessionDesktop || st.Approve.CopyTo {
		t.Fatalf("%+v", st)
	}
	expect(t, a.Next(id), doApproved, "")
	expect(t, a.Next(id), doLogin, "")
	return &page{TB: t, app: a, id: id}
}

var room = Room{Width: 1001, Height: 700, Scale: 150}

func (p *page) logIn(password string) {
	p.Helper()
	if err := p.LogIn(p.id, fakewindows.User, password, room); err != nil {
		p.Fatal(err)
	}
}

// waits looks again and again, for something that isn't a step.
func waits(t testing.TB, what string, f func() bool) {
	t.Helper()
	for range 250 {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("waited for", what)
}

// Through a device in between: adding, opening, working, somebody who watches, and the recording of the app.
func TestDesktop(t *testing.T) {
	s, w, a, h, d := behindWindows(t)
	a.touches = 0
	p := a.desktop(t, d.ID)
	if a.touches != 1 || h.started != 0 || len(w.Got()) != 0 {
		t.Error("before the login:", a.touches, h.started, len(w.Got()))
	}
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil && p.image.W == 1000 && p.state.Now == screen.Open })
	if got := h.lines(); !slices.Contains(got, "layout 41b") || !slices.Contains(got, "scale 150") || !slices.Contains(got, "size 1000 700") {
		t.Errorf("%q", got)
	}

	p.does(Act{Do: "locks", Code: 4}, Act{Do: "key", Code: 29, Down: true}, Act{Do: "paste", Text: "odtiaľto"}, Act{Do: "key", Code: 47, Down: true}, Act{Do: "key", Code: 47},
		Act{Do: "copy", Key: "c"}, Act{Do: "key", Code: 46, Down: true}, Act{Do: "key", Code: 46}, Act{Do: "button", X: 5000, Y: 20, Code: 1, Down: true}, Act{Do: "let-go"})
	p.until("the copied text", func() bool { return len(p.copied) == 1 })
	if p.copied[0] != "čo je tam" {
		t.Errorf("%q", p.copied)
	}
	lines := h.lines()
	from := slices.Index(lines, "locks 4")
	if from < 0 || !slices.Equal(lines[from:from+6], []string{"locks 4", "key 29 1", "paste " + base64.StdEncoding.EncodeToString([]byte("odtiaľto")), "key 47 1", "key 47 0", "key 46 1"}) || !slices.Contains(lines, "button 1 1 999 20") {
		t.Errorf("%q", lines)
	}
	if err := a.Act(p.id, []Act{{Do: "char", Text: "a"}}); code(err) != codeRequest {
		t.Error("characters:", err)
	}
	if err := a.Act(p.id, []Act{{Do: "paste", Text: strings.Repeat("x", screen.MaxText+1)}}); code(err) != "too-long" {
		t.Error(err)
	}
	p.does(Act{Do: "size", X: 801, Y: 600})
	p.until("another size", func() bool { return p.state.Monitors[0].Width == 800 })

	s.may("jana", text.SessionWatch)
	j := s.app(t, "jana")
	running := j.running(t)
	if len(running) != 1 || running[0].Kind != text.SessionDesktop || running[0].Name != "OLD-SRV" || running[0].Through != "SRV-01" || !running[0].Watch {
		t.Fatalf("%+v", running)
	}
	v := &page{TB: t, app: j, id: must(j.Watch(running[0].ID, false, ""))}
	p.until("who watches", func() bool { return slices.Equal(p.watched, []string{"jana"}) })
	v.until("the desktop, for jana", func() bool { return v.image != nil })
	if err := a.Close(p.id); err != nil {
		t.Fatal(err)
	}
	v.until("the end, for jana", func() bool { return v.end != nil })
	waits(t, "the end of the helper", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.ended == 1 })

	s.quiet()
	all := a.recordings(t).Recordings
	if len(all) != 1 || all[0].Kind != text.SessionDesktop || all[0].State != papers.RecordingComplete || all[0].Size < 1000 {
		t.Fatalf("%+v", all)
	}
	if o := must(a.Open(all[0].ID, "a test")); o.Kind != text.SessionDesktop || !o.Complete || o.Through != "SRV-01" {
		t.Errorf("%+v", o)
	}
}

// On a Windows Server with our agent: that one records, and the app sends no pictures.
func TestOwnDesktop(t *testing.T) {
	s := newStandIn(t)
	d := s.add("SRV-WIN", "srvwin", "Windows Server 2022", true)
	d.System, d.rdp = "windows-amd64", fakewindows.New()
	a, h := s.app(t, "anna"), &helpers{}
	a.host.Desktop = h.start
	if x := a.one(t, "SRV-WIN"); x.Desktop {
		t.Error("Remote Desktop is switched off there")
	}
	d.Desktop = true
	x := a.one(t, "SRV-WIN")
	if !x.Desktop || !x.Screen {
		t.Fatalf("%+v", x)
	}
	p := a.desktop(t, x.ID)
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil })
	s.may("jana", text.SessionWatch)
	j := s.app(t, "jana")
	v := &page{TB: t, app: j, id: must(j.Watch(j.running(t)[0].ID, false, ""))}
	v.until("the desktop, for jana", func() bool { return v.image != nil })
	d.rdp.Ends = 5
	p.does(Act{Do: "key", Code: 30, Down: true})
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != ofDesktop+reach.WhyTaken {
		t.Errorf("%+v", p.end)
	}
	v.until("the end, for jana", func() bool { return v.end != nil })
	if v.end.Why != whyLeft || v.end.Detail != "" { // what it is about, only the person needs to know
		t.Errorf("%+v", v.end)
	}

	d.rdp.Ends, h.breaks = 0, true
	p = a.desktop(t, x.ID)
	p.logIn(fakewindows.Password)
	p.until("the desktop", func() bool { return p.image != nil })
	p.does(Act{Do: "key", Code: 30, Down: true})
	p.until("the end by our agent", func() bool { return p.end != nil })
	if p.end.Why != reach.WhyForbidden {
		t.Errorf("%+v", p.end)
	}
}

// VNC goes the way of a page: a window with a page of ours, pictures of it, and no address and no file.
func TestVNC(t *testing.T) {
	s, _, a, _, d := behindWindows(t)
	if d.VNC {
		t.Error("this app has no windows")
	}
	windows := make(chan *pageWindow, 1)
	a.host.Pages = fstest.MapFS{browse.VNCPage: {Data: []byte("our page")}}
	a.host.Window = func(b browse.Begin) (PageWindow, error) {
		w := &pageWindow{Begin: b, news: make(chan browse.News, 99), orders: make(chan browse.Order, 99), closed: make(chan struct{})}
		windows <- w
		return w, nil
	}
	if d = a.one(t, "OLD-SRV"); !d.VNC {
		t.Fatalf("%+v", d)
	}
	id := must(a.VNC(d.ID, true, map[string]string{"plain": "not encrypted"}, false, ""))
	if st := a.Next(id); st.Do != doApprove || st.Approve.Kind != text.SessionVNC || st.Approve.Device != "OLD-SRV" {
		t.Fatalf("%+v", st)
	}
	expect(t, a.Next(id), doApproved, "")
	expect(t, a.Next(id), doReady, "")
	w := <-windows
	before, connects := w, func(w *pageWindow) io.Writer { // as the page in the window does
		roots := x509.NewCertPool()
		roots.AddCert(must(x509.ParseCertificate(w.Certificate)))
		w.Client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: w.Proxy, User: url.UserPassword(w.User, w.Password)}), TLSClientConfig: &tls.Config{RootCAs: roots}}}
		q := must(http.NewRequest("GET", w.Start+"vnc", nil))
		q.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Origin": {strings.TrimSuffix(w.Start, "/")}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
		r := must(w.Do(q))
		if r.StatusCode != http.StatusSwitchingProtocols {
			t.Fatal("VNC:", r.Status)
		}
		return r.Body.(io.Writer)
	}
	if w.Start != "https://192.0.2.20/" || !w.Ours || w.Unsafe != "not encrypted" || !slices.Equal(w.Own, []string{"https://192.0.2.20 443"}) {
		t.Errorf("%+v", w.Begin)
	}
	w.shows(1, 200, true)
	w.news <- browse.News{Do: browse.Opened, Address: w.Start} // our own page. The device would end the session with it
	connects(w)
	w.shows(2, 90, false) // the page asks for the password
	time.Sleep(200 * time.Millisecond)
	w.news <- browse.News{Do: browse.Closed}
	if st := a.last(id); st.Why != terminal.WhyClosed {
		t.Errorf("%+v", st)
	}
	s.quiet()
	s.signsVersion(s.devices[0], "0.9.0", time.Now(), nil)
	if all := a.recordings(t).Recordings; len(all) != 1 || all[0].Nothing != terminal.WhyClosed {
		t.Errorf("VNC hasn't taken a login, so there was nothing to see: %+v", all)
	}

	// It is open as soon as the page says so, or more passes than a refused login has, whatever the page says. Then every picture counts.
	for n, how := range []string{"the page says so", "much is sent", "much comes"} {
		if how == "much comes" {
			s.opens(oldAddress+":5900", func(c net.Conn) { _, _ = c.Write(make([]byte, 300)); _, _ = io.Copy(io.Discard, c) })
		}
		id = must(a.VNC(d.ID, true, map[string]string{"plain": "not encrypted"}, false, ""))
		if w = <-windows; w == before {
			t.Fatal("the same window")
		}
		go a.last(id)
		w.shows(1, 200, true)
		switch to := connects(w); how {
		case "the page says so":
			must(w.Post(w.Start+"open", "", nil)).Body.Close()
		case "much is sent":
			must(to.Write([]byte("\x82\x9e\x00\x00\x00\x00RFB 003.008\n\x02the 16 byte test\x01"))) // one message of a web socket
		}
		for asked := false; !asked; {
			select {
			case o := <-w.orders:
				asked = o.Do == browse.Whole
			case <-time.After(5 * time.Second):
				t.Fatal("the app doesn't want a whole picture, although VNC is open:", how)
			}
		}
		for i := range uint32(5) {
			w.shows(2+i, byte(90+i), i == 0)
		}
		time.Sleep(200 * time.Millisecond)
		w.news <- browse.News{Do: browse.Closed}
		s.quiet()
		all := slices.DeleteFunc(a.recordings(t).Recordings, func(r Recording) bool { return r.Nothing != "" })
		if len(all) != n+1 || all[0].Kind != text.SessionVNC || all[0].State != papers.RecordingComplete {
			t.Fatalf("%+v", all)
		}
		o := must(a.Open(all[0].ID, "a test"))
		if !o.Complete {
			t.Errorf("%+v", o)
		}
		must(0, a.Play(o.ID, 0))
		pictures := 0
		for _, x := range must(a.Shown(o.ID)) {
			if x.Picture != nil {
				pictures++
			}
		}
		if pictures != 6 {
			t.Errorf("%s, and of 6 pictures %d are recorded", how, pictures)
		}
	}
}

// A slow server: the desktop is open for the page only with its first picture, and until then nothing is done there. The
// recording counts from then on. If it doesn't come, the page hears exactly that, and the recording is one of an attempt.
func TestSlowDesktop(t *testing.T) {
	s, w, a, _, d := behindWindows(t)
	before := opening
	defer func() { opening = before }()
	opening = 3 * time.Second
	w.Late = time.Second
	p := a.desktop(t, d.ID)
	begun := time.Now()
	p.logIn(fakewindows.Password)
	time.AfterFunc(w.Late/2, func() {
		if err := a.Act(p.id, []Act{{Do: "key", Code: 30, Down: true}}); err == nil {
			t.Error("a key goes to a desktop that nobody sees")
		}
	})
	s.signsVersion(s.devices[0], "0.9.0", time.Now(), nil)
	p.until("a first step", func() bool { return p.state.Now == screen.Open })
	if time.Since(begun) < w.Late {
		t.Error("the page believes that it is open already")
	}
	p.until("the desktop", func() bool { return p.image != nil })
	s.quietly(a, p.id)
	all := a.recordings(t).Recordings
	if len(all) != 1 || all[0].State != papers.RecordingComplete || all[0].Nothing != "" || all[0].Began < begun.Add(w.Late/2).Unix() {
		t.Fatalf("%+v", all)
	}
	o := must(a.Open(all[0].ID, "a test"))
	if o.Began < begun.Add(w.Late).UnixMilli() || o.Until < o.Began || slices.ContainsFunc(o.Marks, func(m Mark) bool { return m.At > o.Until-o.Began }) {
		t.Errorf("it doesn't count from the first picture: %+v, asked at %d", o, begun.UnixMilli())
	}
	must(0, a.Play(o.ID, 0))
	if list := must(a.Shown(o.ID)); !slices.ContainsFunc(list, func(x Shown) bool { return x.Picture != nil && x.Picture.Number > 1 && x.At < 500 }) {
		t.Errorf("%d steps, and no picture at the beginning", len(list))
	}

	w.Late, w.Empty = 0, true
	p = a.desktop(t, d.ID)
	begun = time.Now()
	p.logIn(fakewindows.Password)
	p.until("the end", func() bool { return p.end != nil })
	if waited := time.Since(begun); waited < opening/2 || waited > opening*9/10 {
		t.Errorf("an empty desktop, and the app has waited for %v", waited)
	}
	if p.end.Why != ofDesktop+reach.WhyNotOpened || p.state.Now != "" {
		t.Errorf("%+v %+v", p.end, p.state)
	}
	s.quiet()
	if all := a.recordings(t).Recordings; len(all) != 2 || !slices.ContainsFunc(all, func(r Recording) bool { return r.Nothing == reach.ByApp+reach.WhyNotOpened }) {
		t.Errorf("%+v", all)
	}
}

// quietly closes a session and waits until its recording is there.
func (s *standIn) quietly(a *app, id string) {
	_ = a.Close(id)
	s.quiet()
}

// Why there is no desktop, in words that the page has. The password goes only to the right server.
func TestNoDesktop(t *testing.T) {
	s, w, a, h, d := behindWindows(t)
	p := a.desktop(t, d.ID)
	p.logIn("another one")
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != ofDesktop+terminal.WhyLogin || p.end.Detail != "" {
		t.Errorf("a wrong password: %+v", p.end)
	}

	w.Renew()
	p = a.desktop(t, d.ID)
	p.logIn(fakewindows.Password)
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != codeIdentity || len(w.Got()) != 0 {
		t.Errorf("another certificate: %+v", p.end)
	}

	// The helper was taken over.
	for _, says := range []string{"trust this certificate? y", "size 100000 100000", "text !", "size 1280 800\nopen\ntext " + base64.StdEncoding.EncodeToString([]byte("evil"))} {
		h.says = says
		p = a.desktop(t, d.ID)
		p.logIn(fakewindows.Password)
		p.until("the end", func() bool { return p.end != nil })
		if p.end.Why != codeNoHelper || len(p.copied) != 0 {
			t.Errorf("%q: %+v %q", says, p.end, p.copied)
		}
	}

	p = a.desktop(t, d.ID)
	_ = a.Close(p.id) // instead of a password
	if err := a.LogIn(p.id, "x", "y", room); err == nil {
		t.Error("a login for a session that has ended")
	}
	s.mu.Lock()
	delete(s.net, oldAddress+":3389")
	s.mu.Unlock()
	p = a.desktop(t, d.ID)
	p.logIn(fakewindows.Password)
	p.until("the end", func() bool { return p.end != nil })
	if p.end.Why != codeSilent {
		t.Errorf("nothing answers there: %+v", p.end)
	}

	s.quiet()
	s.signsVersion(s.devices[0], "0.9.0", time.Now(), nil)
	why := map[string]int{}
	for _, r := range a.recordings(t).Recordings {
		why[r.Nothing]++
	}
	if why[""] != 0 || why[reach.ByApp+terminal.WhyLogin] != 1 || why[reach.ByApp+reach.WhyChanged] != 1 || len(why) != 3 {
		t.Errorf("there was nothing to see each time: %v", why)
	}

	s.may("jana", text.SessionTerminal, text.SessionWeb, text.SessionScreen)
	j := s.app(t, "jana")
	j.host.Desktop = h.start
	if _, err := j.Desktop(d.ID, false, "", "", false); len(j.devices(t)) != 1 || code(err) != papers.CodeNotFound { // only SRV-01, on which she has something
		t.Errorf("without the right: %+v, %v", j.devices(t), err)
	}
	s.old = true // an older server still names it
	if list := j.devices(t); len(list) != 1 {
		t.Errorf("%+v", list)
	}
	if st := j.last(must(j.Desktop(d.ID, false, "", "", false))); st.Why != codeNoRight {
		t.Errorf("without the right: %+v", st)
	}
}

// The device in between asks for a picture before anything goes to Windows, and hears something every few
// seconds, also while the person thinks about the password.
func TestDesktopIsRecorded(t *testing.T) {
	s, _, a, _, d := behindWindows(t)
	got := make(chan link.Type, 99)
	s.hacked = func(c *link.Conn) {
		m, _, err := c.Channel()
		for err == nil {
			var k link.Type
			if k, _, err = m.Receive(); err == nil {
				got <- k
			}
		}
	}
	p := a.desktop(t, d.ID)
	if k := <-got; k != link.ScreenPicture {
		t.Errorf("first comes %x", k)
	}
	for k := range got {
		if k == link.ReachSame {
			break
		} else if k != link.ScreenPicture {
			t.Fatalf("then comes %x", k)
		}
	}
	p.logIn(fakewindows.Password)
	for k := range got {
		if k == link.ReachConnect {
			break
		}
	}
	_ = a.Close(p.id)
}
