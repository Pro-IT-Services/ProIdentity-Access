package remote

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"wg-client/internal/remote/browse"

	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/papers"
	"proidentity/remote/screen"
	"proidentity/remote/screen/tiles"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// pageWindow is the window without a browser: a test does what the browser would.
type pageWindow struct {
	browse.Begin
	*http.Client
	news   chan browse.News
	orders chan browse.Order
	closed chan struct{}
	dir    string
}

func (w *pageWindow) Dir() string { return w.dir }
func (w *pageWindow) Tell(o browse.Order) error { w.orders <- o; return nil }
func (w *pageWindow) Close()                    { close(w.closed) }
func (w *pageWindow) Next() (browse.News, error) {
	select {
	case n := <-w.news:
		return n, nil
	case <-w.closed:
		return browse.News{}, io.EOF
	}
}

// windows has this app open such windows, and gives them.
func (a *app) windows(t *testing.T) <-chan *pageWindow {
	opened := make(chan *pageWindow, 9)
	a.host.Window = func(b browse.Begin) (PageWindow, error) {
		roots := x509.NewCertPool()
		roots.AddCert(must(x509.ParseCertificate(b.Certificate)))
		way := &url.URL{Scheme: "http", Host: b.Proxy, User: url.UserPassword(b.User, b.Password)}
		w := &pageWindow{b, &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(way), TLSClientConfig: &tls.Config{RootCAs: roots}}}, make(chan browse.News, 99), make(chan browse.Order, 99), make(chan struct{}), t.TempDir()}
		// Nothing goes to the device before the first picture.
		early := make(chan string, 1)
		go func() {
			r, err := w.Get(b.Start)
			if err == nil {
				r.Body.Close()
			}
			early <- fmt.Sprint(err)
		}()
		go func() {
			select {
			case got := <-early:
				t.Error("the page was there before a picture was recorded:", got)
			case <-time.After(150 * time.Millisecond):
				w.shows(1, 200, true)
				<-early
			}
			opened <- w
		}()
		return w, nil
	}
	return opened
}

// shows sends a picture in one colour.
func (w *pageWindow) shows(number uint32, colour byte, whole bool) {
	m := tiles.New(320, 200)
	for i := range m.Pix {
		if i%4 != 3 {
			m.Pix[i] = colour
		}
	}
	parts, _, err := tiles.NewEncoder().Encode(m, true)
	for i, p := range must(parts, err) {
		w.news <- browse.News{Do: browse.Picture, Picture: &screen.Picture{Number: number, Width: 320, Height: 200, First: whole && i == 0, Last: i == len(parts)-1, Data: p}}
	}
}

func (w *pageWindow) get(t *testing.T, address string) string {
	t.Helper()
	r, err := w.Get(address)
	if err != nil {
		return err.Error()
	}
	defer r.Body.Close()
	return string(must(io.ReadAll(r.Body)))
}

// behindSRV is a server with an old switch and a printer behind it.
func behindSRV(t *testing.T) (s *standIn, srv *device, a *app) {
	s = newStandIn(t)
	srv = s.add("SRV-01", "srv01", "Debian GNU/Linux 12 (bookworm)", true)
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the switch") })
	m.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello ", r.FormValue("user")) })
	s.at(switchAddress+":443", m, true, true)
	s.sshAt(switchAddress+":22", &faketarget.Server{Shell: smallShell("switch3"), Config: oldSSH})
	s.at(printerAddress+":80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the printer") }), false, false)
	return s, srv, s.app(t, "anna")
}

func (a *app) one(t *testing.T, name string) Device {
	t.Helper()
	for _, d := range a.devices(t) {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("%s isn't in the list", name)
	return Device{}
}

// adds is the whole way in the app. It returns the page's ID.
func (a *app) adds(t *testing.T, n NewTarget, old bool) string {
	t.Helper()
	id, err := a.SetTarget(n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.LookThere(id); err != nil {
		t.Fatal(err)
	}
	if err := a.KeepTarget(id, old); err != nil {
		t.Fatal(err)
	}
	a.devices(t)
	return id
}

// A switch is added with one touch, and then its page and its terminal are used, watched, recorded and played.
func TestTarget(t *testing.T) {
	s, srv, a := behindSRV(t)
	windows := a.windows(t)
	a.devices(t)
	group := a.access(t).Groups[0].ID
	a.touches = 0
	id, err := a.SetTarget(NewTarget{Through: a.idOf(srv), Name: "SWITCH-3", Group: group, Address: switchAddress, Web: []uint64{443}, SSH: 22})
	if err != nil || a.touches != 1 {
		t.Fatal(err, a.touches)
	}
	if d := a.one(t, "SWITCH-3"); d.Page || d.Terminal || d.Target == nil || d.Target.Found || d.Target.Through != "SRV-01" || !d.Connected || d.ID != id {
		t.Errorf("before anybody has looked there: %+v %+v", d, d.Target)
	}
	if seen, err := a.LookThere(id); err != nil || seen != (Seen{Web: true, SSH: true, Old: true}) {
		t.Fatalf("%+v %v", seen, err)
	}
	if err := a.KeepTarget(id, false); code(err) != codeNothing { // the person doesn't want old encryption, and there is nothing else
		t.Fatal(err)
	}
	if err := a.KeepTarget(id, true); err != nil || a.touches != 1 {
		t.Fatal(err, a.touches)
	}
	if err := a.KeepTarget(id, true); code(err) != codeNothing {
		t.Error("twice:", err)
	}
	d := a.one(t, "SWITCH-3")
	if !d.Page || !d.Terminal || !d.Target.Found || !d.Target.Password || d.Group != "Servers" || d.Target.At != "" {
		t.Fatalf("%+v %+v", d, d.Target)
	}
	if x := a.one(t, "SRV-01"); x.Page || x.Target != nil {
		t.Errorf("%+v", x)
	}

	x := must(a.Page(d.ID, false, map[string]string{"old": "only old encryption"}, false, ""))
	st := a.Next(x)
	if st.Do != doApprove || st.Approve.Device != "SWITCH-3" || st.Approve.Through != "SRV-01" || st.Approve.Kind != text.SessionWeb {
		t.Fatalf("%+v", st)
	}
	expect(t, a.Next(x), doApproved, "")
	expect(t, a.Next(x), doReady, "")
	if a.touches != 2 {
		t.Error("one connection needs one touch, and there were", a.touches-1)
	}
	w := <-windows
	if w.Start != "https://192.0.2.7/" || w.Name != "SWITCH-3" || w.Unsafe != "only old encryption" || !w.Say {
		t.Errorf("%+v", w.Begin)
	}
	if got := w.get(t, w.Start); got != "the switch" {
		t.Error(got)
	}
	w.news <- browse.News{Do: browse.Opened, Address: "https://192.0.2.7/login?user=admin&password=correct+horse"}
	w.news <- browse.News{Do: browse.Opened, Address: "https://192.0.2.7/" + strings.Repeat("%C4%8D", 500)}
	w.news <- browse.News{Do: browse.Saving, Detail: "záloha\u00a01.zip"}
	w.news <- browse.News{Do: browse.Saved, Detail: "záloha\u00a01.zip", Size: 900 << 20}
	r, err := w.PostForm("https://192.0.2.7/login", url.Values{"user": {"admin"}})
	if err != nil || string(must(io.ReadAll(r.Body))) != "hello admin" {
		t.Error(err)
	}
	for _, away := range []string{"http://192.0.2.8/", "http://" + ownAddress + "/", "http://127.0.0.1/"} {
		if got := w.get(t, away); !strings.Contains(got, "EOF") {
			t.Errorf("%s: %s", away, got)
		}
	}
	if err := a.Front(x); err != nil || (<-w.orders).Do != browse.Front {
		t.Error(err)
	}

	mine := a.running(t)
	if len(mine) != 1 || mine[0].Name != "SWITCH-3" || mine[0].Through != "SRV-01" || mine[0].Kind != text.SessionWeb || !mine[0].Watch {
		t.Fatalf("%+v", mine)
	}
	v := must(a.Watch(mine[0].ID, false))
	if st := a.Next(v); st.Approve == nil || st.Approve.Device != "SWITCH-3" || st.Approve.Through != "SRV-01" || st.Approve.Kind != text.SessionWatch {
		t.Fatalf("%+v", st)
	}
	expect(t, a.Next(v), doApproved, "")
	expect(t, a.Next(v), doReady, "")
	if o := <-w.orders; o.Do != browse.Watched || !slices.Equal(o.Names, []string{"anna"}) {
		t.Errorf("%+v", o)
	}
	if o := <-w.orders; o.Do != browse.Whole {
		t.Errorf("%+v", o)
	}
	w.shows(2, 90, true)
	if st := a.skipTo(v, doPictures); st.Pictures[0].Width != 320 {
		t.Errorf("%+v", st)
	}
	w.news <- browse.News{Do: browse.Closed}
	if st := a.last(x); st.Why != terminal.WhyClosed {
		t.Errorf("%+v", st)
	}
	<-w.closed
	if st := a.last(v); st.Why != whyLeft {
		t.Errorf("%+v", st)
	}

	id = must(a.Connect(d.ID, Login{User: "admin", Cols: 80, Rows: 24}))
	if st := a.Next(id); st.Approve == nil || st.Approve.Through != "SRV-01" || st.Approve.CopyTo {
		t.Fatalf("%+v", st)
	}
	expect(t, a.after(id), doPassword, "")
	if err := a.Service.Password(id, password); err != nil {
		t.Fatal(err)
	}
	expect(t, a.after(id), doReady, "")
	a.until(t, id, "# ")
	a.input(t, id, "exit\r", "")
	if st := a.last(id); st.Why != terminal.WhyExit {
		t.Errorf("%+v", st)
	}
	s.quiet()

	kinds := map[string]bool{}
	list := a.recordings(t)
	if len(list.Doubtful) > 0 || slices.ContainsFunc(list.Lists, func(l DeviceList) bool { return l.Name == "SWITCH-3" }) {
		t.Errorf("a switch has no list of its own: %+v", list)
	}
	for _, r := range list.Recordings {
		kinds[r.Kind] = true
		if r.Name != "SWITCH-3" || r.Through != "SRV-01" || !r.OK {
			t.Errorf("%+v", r)
		}
		o, err := a.Open(r.ID, "a test")
		if err != nil || o.Device != "SWITCH-3" || o.Through != "SRV-01" || o.Differs || !o.Complete {
			t.Fatalf("%+v %v", o, err)
		}
		if r.Kind != text.SessionWeb {
			continue
		}
		notes := ""
		for _, m := range o.Marks {
			notes += m.Note + "\n"
		}
		if !strings.Contains(notes, "opened https://192.0.2.7/login?…\n") || strings.Contains(notes, "horse") || !strings.Contains(notes, "saving 0 záloha\\u00a01.zip\n") || !strings.Contains(notes, "saved 943718400 záloha\\u00a01.zip\n") {
			t.Errorf("%q", notes)
		}
		if err := a.Play(o.ID, 0); err != nil {
			t.Fatal(err)
		}
		pictures := 0
		for part := must(a.Shown(o.ID)); len(part) > 0; part = must(a.Shown(o.ID)) {
			for _, x := range part {
				if x.Picture != nil {
					pictures++
				}
			}
		}
		if pictures != 2 {
			t.Errorf("%d pictures", pictures)
		}
	}
	if len(kinds) != 2 {
		t.Errorf("%v", kinds)
	}
}

// What can't be reached or used, in words that the page has.
func TestTargetTrouble(t *testing.T) {
	s, srv, a := behindSRV(t)
	windows := a.windows(t)
	s.names["to-itself"], s.names["printer.example"] = ownAddress, printerAddress
	a.devices(t)
	n := NewTarget{Through: a.idOf(srv), Name: "PRINTER", Group: a.access(t).Groups[0].ID, Web: []uint64{80}}
	a.touches = 0
	for _, x := range []struct {
		change func(*NewTarget)
		code   string
	}{
		{func(n *NewTarget) { n.Address = "http://printer/" }, codeAddress}, {func(n *NewTarget) { n.Address = "" }, codeAddress}, {func(n *NewTarget) { n.Address = "Printer.Example" }, codeAddress},
		{func(n *NewTarget) { n.Web = nil }, codePorts}, {func(n *NewTarget) { n.Web = []uint64{80, 80} }, codePorts}, {func(n *NewTarget) { n.SSH = 70000 }, codePorts},
		{func(n *NewTarget) { n.Name = "srv-01" }, codeNameTaken}, {func(n *NewTarget) { n.Name = " " }, codeName}, {func(n *NewTarget) { n.Through = "x" }, papers.CodeNotFound}, {func(n *NewTarget) { n.Group = "x" }, codeRequest},
	} {
		n := n
		n.Address = printerAddress
		x.change(&n)
		if _, err := a.SetTarget(n); code(err) != x.code {
			t.Errorf("%+v: %v", n, err)
		}
	}
	if a.touches != 0 {
		t.Error("a touch for something that can't be")
	}
	for address, want := range map[string]string{"nobody": "look-no-name", "to-itself": "look-own", ownAddress: "look-own", "127.0.0.1": "look-own", "192.0.2.99": "look-no-answer"} {
		n.Address = address
		id, err := a.SetTarget(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.LookThere(id); code(err) != want {
			t.Errorf("%s: %v", address, err)
		}
		if n.ID != "" && n.ID != id {
			t.Error("another address is another device")
		}
		a.devices(t)
		n.ID = id // the person corrects it
	}
	n.Address = "printer.example"
	id, err := a.SetTarget(n)
	if err != nil {
		t.Fatal(err)
	}
	if seen, err := a.LookThere(id); err != nil || seen != (Seen{Web: true, Plain: true, At: printerAddress}) {
		t.Errorf("%+v %v", seen, err)
	}
	// The device in between is hacked, or the server that passes it on.
	for what, lie := range map[string]func(*text.LinkSeen){"another address": func(l *text.LinkSeen) { l.Web[0].Port = 8080 }, "for another entry": func(l *text.LinkSeen) { l.Entry = text.Hash{1} }, "another device": func(l *text.LinkSeen) { l.Agent = text.Hash{1} }} {
		s.targets[0].lie = lie
		if _, err := a.LookThere(id); code(err) != codeServer {
			t.Errorf("%s: %v", what, err)
		}
	}
	s.targets[0].lie = nil
	must(a.LookThere(id))
	if err := a.KeepTarget(id, false); err != nil {
		t.Fatal(err)
	}
	d := a.one(t, "PRINTER")
	if d.ID != id || !d.Page || d.Terminal || d.Target.Password || d.Target.Address != "printer.example" || d.Target.At != printerAddress {
		t.Fatalf("%+v", d)
	}
	x := must(a.Page(id, true, map[string]string{"plain": "not encrypted"}, false, ""))
	expect(t, a.after(x), doReady, "")
	w := <-windows
	if w.Start != "http://192.0.2.8/" || w.get(t, "http://printer.example/") != "the printer" || !w.Light || w.Unsafe != "not encrypted" || w.get(t, w.Start) != "the printer" {
		t.Errorf("%+v", w.Begin)
	}
	w.news <- browse.News{Do: browse.Failed, Detail: "the browser has ended"}
	if st := a.last(x); st.Why != codeNoWindow || !strings.Contains(st.Detail, "browser") {
		t.Errorf("%+v", st)
	}

	// The switch gets another certificate and another host key: nothing is opened.
	id = a.adds(t, NewTarget{Through: n.Through, Name: "SWITCH-3", Group: n.Group, Address: switchAddress, Web: []uint64{443}, SSH: 22}, true)
	s.at(switchAddress+":443", http.NotFoundHandler(), true, true)
	x = must(a.Page(id, true, nil, false, ""))
	expect(t, a.after(x), doReady, "")
	w = <-windows
	_ = w.get(t, w.Start)
	if st := a.last(x); st.Why != codeIdentity {
		t.Errorf("%+v", st)
	}
	s.sshAt(switchAddress+":22", &faketarget.Server{Shell: smallShell("other"), Config: oldSSH})
	x = must(a.Connect(id, Login{User: "admin", Cols: 80, Rows: 24}))
	if st := a.after(x); st.Do != doEnd || st.Why != codeIdentity {
		t.Errorf("%+v", st)
	}
	// Somebody looks again, with one touch, and it counts from then on.
	a.adds(t, NewTarget{ID: id, Through: n.Through, Name: "SWITCH-3", Group: n.Group, Address: switchAddress, SSH: 22}, true)
	if d := a.one(t, "SWITCH-3"); d.ID != id || d.Page || !d.Terminal {
		t.Errorf("%+v", d)
	}
	x = must(a.Connect(id, Login{User: "admin", Cols: 80, Rows: 24}))
	expect(t, a.after(x), doPassword, "")
	_ = a.Close(x)
}

// Who may only use what stands behind a device gets to it, and to nothing on the device itself.
func TestTargetRights(t *testing.T) {
	s, srv, a := behindSRV(t)
	a.devices(t)
	if err := a.SetGroup("", "Printers"); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(a.access(t).Groups, func(g Group) bool { return g.Name == "Printers" })
	printers := a.access(t).Groups[i].ID
	id := a.adds(t, NewTarget{Through: a.idOf(srv), Name: "PRINTER", Group: printers, Address: printerAddress, Web: []uint64{80}}, false)
	a.adds(t, NewTarget{Through: a.idOf(srv), Name: "SWITCH-3", Group: a.access(t).Groups[1-i].ID, Address: switchAddress, Web: []uint64{443}}, true)
	if err := a.SetPerson("id-jana", Rights{Groups: []Grant{{Group: printers, Web: true}}}); err != nil {
		t.Fatal(err)
	}
	jana := s.app(t, "jana")
	windows := jana.windows(t)
	list := jana.devices(t)
	if len(list) != 3 || list[1].Name != "PRINTER" || !list[1].Page || list[1].Target.Through != "SRV-01" || list[2].Page || !slices.Equal(list[2].Ask, []string{text.SessionWeb}) {
		t.Fatalf("%+v", list)
	}
	x := must(jana.Page(id, false, nil, false, ""))
	expect(t, jana.after(x), doReady, "")
	w := <-windows
	if got := w.get(t, w.Start); got != "the printer" {
		t.Error(got)
	}
	_ = jana.Close(x)
	<-w.closed
	if st := jana.after(must(jana.Connect(jana.idOf(srv), Login{User: "root"}))); st.Why != codeNoRight {
		t.Errorf("%+v", st)
	}
	// The server shows another device in between, or none: nothing is asked and nothing sent.
	jana.touches = 0
	s.lie = func(l []papers.Device) []papers.Device {
		return slices.DeleteFunc(slices.Clone(l), func(d papers.Device) bool { return d.ID == srv.ID })
	}
	jana.devices(t)
	if st := jana.after(must(jana.Page(id, false, nil, false, ""))); st.Why != codeDevice || jana.touches != 0 {
		t.Errorf("%+v", st)
	}
	s.lie = nil
	// The server wants another target approved than the one that the person has clicked.
	other := s.targets[slices.IndexFunc(s.targets, func(x *target) bool { return x.Name == "SWITCH-3" })]
	s.Ask = func(v *text.ApprovalConnection) { v.Target = other.is(s).Named() }
	jana.devices(t)
	if st := jana.after(must(jana.Page(id, false, nil, false, ""))); st.Why != codeAsks || jana.touches != 0 {
		t.Errorf("%+v", st)
	}
	s.Ask = nil

	// Whoever signs out has no window any more.
	jana.devices(t)
	x = must(jana.Page(id, false, nil, false, ""))
	expect(t, jana.after(x), doReady, "")
	w = <-windows
	jana.SignedOut()
	<-w.closed

	// Whoever quits the app leaves no window behind, and nothing that a page has stored: the app waits for that.
	jana.devices(t)
	x = must(jana.Page(id, false, nil, false, ""))
	expect(t, jana.after(x), doReady, "")
	w = <-windows
	jana.CloseAll()
	select {
	case <-w.closed:
	default:
		t.Error("the app ends before the window of the page")
	}

	// Whoever removes the one in between removes what stands behind it, with the same touch.
	a.devices(t)
	a.touches = 0
	if err := a.RemoveDevice(a.idOf(srv)); err != nil || a.touches != 1 {
		t.Fatal(err, a.touches)
	}
	if len(s.list.Devices) != 0 {
		t.Errorf("%d devices are left", len(s.list.Devices))
	}
}
