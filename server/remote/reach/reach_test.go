package reach_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"proidentity/remote/access"
	"proidentity/remote/agent/desk"
	"proidentity/remote/agent/shell"
	"proidentity/remote/agent/shell/faketarget"
	"proidentity/remote/agent/through"
	"proidentity/remote/appside"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/recording"
	"proidentity/remote/screen"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
	"proidentity/remote/way"
	"proidentity/remote/way/waytest"
)

const (
	switchAddress = "192.0.2.7" // has a page, encrypted in the old way, and an old SSH server
	otherAddress  = "192.0.2.8" // is on the same network, and nobody has approved it
	ownAddress    = "192.0.2.1" // of the device in between
	serverAddress = "192.0.2.2" // ours
	password      = "correct horse battery staple"
)

// world is a server, a person with an app, a device in between and the network behind it.
type world struct {
	s       *waytest.Server
	a       *waytest.Access
	app     way.Way
	appKeys text.Hash
	login   ssh.Signer // an SSH key that the switch takes, too
	agent   way.Way
	keys    text.KeyAgent
	device  text.AccessDevice
	dialer  through.Dialer
	targets []access.Target
	values  access.Values

	mu    sync.Mutex
	net   map[string]string       // what really answers at an address of the network
	names map[string][]netip.Addr // its DNS
	went  []string                // every address that the device in between has connected to
}

func newWorld(t *testing.T) *world {
	s := waytest.New(t)
	x := &world{s: s, a: s.Access(t), net: map[string]string{}, names: map[string][]netip.Addr{}, login: faketarget.NewKey()}
	x.app, x.appKeys = s.App("PC-TEST")
	x.agent, x.keys = s.Agent()
	x.device = vectors.Must(x.a.List.Device(x.a.Device(t, "SRV-01", x.keys)))
	x.dialer = through.Dialer{Server: through.Addresses(serverAddress + ":7443"),
		Own: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ownAddress)}, nil },
		Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			return x.names[name], nil
		},
		Connect: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			x.mu.Lock()
			x.went = append(x.went, to.String())
			real := x.net[to.String()]
			x.mu.Unlock()
			if real == "" {
				return nil, errors.New("connection refused")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", real)
		}}
	return x
}

// serve puts something at an address of the network.
func (x *world) serve(t *testing.T, address string, s *httptest.Server, old bool) {
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if s.TLS != nil {
		if old { // as switches of 2010
			s.TLS.MinVersion, s.TLS.MaxVersion, s.TLS.CipherSuites = tls.VersionTLS10, tls.VersionTLS10, []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
		}
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	x.net[address] = s.Listener.Addr().String()
}

func selfMade() *tls.Config {
	k := vectors.Must(rsa.GenerateKey(rand.Reader, 2048))
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switch"}, NotAfter: time.Now().Add(-time.Hour)}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{vectors.Must(x509.CreateCertificate(rand.Reader, c, c, k.Public(), k))}, PrivateKey: k}}}
}

// ssh puts an SSH server at an address of the network.
func (x *world) ssh(t *testing.T, address string, f *faketarget.Server) {
	f.Host, f.User, f.Password, f.Key = []ssh.Signer{faketarget.NewKey()}, "admin", password, x.login.PublicKey()
	l := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	t.Cleanup(func() { l.Close() })
	x.net[address] = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s := vectors.Must(f.Dial(context.Background()))
				defer s.Close()
				go func() { _, _ = io.Copy(s, c); s.Close() }()
				_, _ = io.Copy(c, s)
			}()
		}
	}()
}

// add is the whole way of a new device: the person types it in, one touch, the device in between looks
// there, and the app makes fast what was found.
func (x *world) add(t *testing.T, v text.AccessTarget, old bool) (access.Target, error) {
	t.Helper()
	v.MainKey, v.Through = x.s.Working.MainKey, vectors.Must(text.Sum(x.keys))
	if v.Group == (text.ID{}) {
		v.Group = x.a.Group.ID
	}
	a, err := appside.NewTarget(v)
	if err != nil {
		return a.Target, err
	}
	x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{a.Stands} }))
	entry := vectors.Must(text.Bytes(a.AccessTarget))
	there := vectors.Must(x.a.List.Target(entry, nil)) // in the device in between
	found, err := x.dialer.Look(t.Context(), there)
	if err != nil {
		return there, err
	}
	seen := vectors.Must(x.agent.Key.Sign(text.LinkSeen{MainKey: v.MainKey, Agent: v.Through, Found: found}))
	if _, err := a.Saw(seen, x.keys); err != nil {
		return there, err
	}
	fast, err := a.Finish(old)
	if err != nil {
		return there, err
	}
	if _, err := a.Finish(old); err == nil {
		t.Error("the key for what was found signs twice")
	}
	target, err := x.a.List.Target(entry, &fast)
	if err == nil {
		err = target.SeenBy(x.keys) // in the device in between
	}
	x.targets = append(x.targets, target)
	return target, err
}

func (x *world) mustAdd(t *testing.T, v text.AccessTarget) access.Target {
	t.Helper()
	target, err := x.add(t, v, true)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// opens is a touch of this person for a session, the ticket for it, and the check of the device in
// between, which knows only its own list and targets.
func (x *world) opens(t *testing.T, p waytest.Person, target access.Target, kind string, change func(*text.TicketSession)) (access.Opened, error) {
	t.Helper()
	id := papers.NewID()
	k := x.a.Ticket(x.app, x.appKeys, p.AccessPerson, x.agent, "SRV-01", x.keys, id, x.values.Give(id))
	k.Kind, k.Target = kind, target.Named()
	if change != nil {
		change(&k)
	}
	door := access.Door{Policy: x.a.Policy, Working: x.s.Working, Self: x.agent.Self.ID, List: x.a.List, Device: x.device, Targets: x.targets}
	return door.Open(&x.values, id, x.s.Sign(k), p.Sign(t, access.Connection(k)))
}

// link is the way of both through the relay.
func (x *world) link(t *testing.T, o access.Opened) (app, device *link.Conn) {
	t.Helper()
	got := make(chan *link.Conn, 1)
	go func() {
		c, err := x.agent.ToApp(context.Background(), o.Ticket)
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()
	app, err := x.app.ToAgent(t.Context(), o.Ticket, x.keys)
	if err != nil {
		t.Fatal(err)
	}
	device = <-got
	t.Cleanup(func() { app.Close(); device.Close() })
	return app, device
}

// tape keeps the pieces of a recording. It is a recording.Marks.
type tape struct {
	bytes.Buffer
	seen    atomic.Bool
	nothing string // it has ended before that
	half    text.Random
	sees    recording.Keys
	w       *recording.Writer
}

func (p *tape) Seen()              { p.seen.Store(true) }
func (p *tape) Nothing(why string) { p.nothing = why }

func (p *tape) Begin(piece []byte, half text.Random) error {
	p.half = half
	return p.Piece(0, piece)
}
func (p *tape) Piece(_ uint64, piece []byte) error { _, err := p.Write(piece); return err }

func (x *world) record(t *testing.T, o access.Opened) *tape {
	k := vectors.Must(lock.NewKey())
	p := &tape{sees: recording.Keys{Private: k, Server: x.s.Server, List: text.RecordingViewers{MainKey: x.s.Working.MainKey, Server: x.a.List.Server, Key: lock.Public(k)}}}
	p.w = vectors.Must(recording.NewWriter(p, x.agent.Key, p.sees.List, o.Ticket.Signed))
	if o.Ticket.Kind != text.SessionTerminal {
		p.w.Blank()
	}
	return p
}

func (p *tape) play(t *testing.T, x *world, o access.Opened) (all string, pictures int) {
	t.Helper()
	p.sees.Half = p.half
	r := recording.Play(&p.Buffer, x.keys, o.Ticket.Session, &p.sees, func(e recording.Event) error {
		if e.Kind == recording.Picture {
			pictures++
		} else {
			all += string(e.Data) + "\n"
		}
		return nil
	})
	if !r.Complete || r.Ticket.Target == nil || r.Ticket.Target.Name != o.Target.Name {
		t.Errorf("recording: %v, of %v", r, r.Ticket.Target)
	}
	return all, pictures
}

// first is what the app sends before anything goes to the target.
var first = screen.Picture{Number: 1, Width: 800, Height: 600, First: true, Last: true, Data: []byte{1}}

// page opens a session with a page or a desktop as app and device in between do it.
func (x *world) page(t *testing.T, o access.Opened) (s *reach.Session, p *tape, app, device chan error) {
	t.Helper()
	a, d := x.link(t, o)
	p, app, device = x.record(t, o), make(chan error, 1), make(chan error, 1)
	go func() {
		device <- reach.Serve(t.Context(), d, reach.Device{Kind: o.Ticket.Kind, Target: o.Target, Connect: x.dialer.To(*o.Target, o.Ticket.Kind), Shows: desk.NewCast(p.w), Note: p.w.Note})
	}()
	s, err := reach.Open(a, reach.Options{Kind: o.Ticket.Kind, Device: x.keys, Target: o.Target, Watched: func([]string) {}, Whole: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Picture(first); err != nil {
		t.Fatal(err)
	}
	go func() { app <- s.Run() }()
	return s, p, app, device
}

// Somebody else sees the page live, and the person who works knows it. Without news from the window it ends.
func TestLiveView(t *testing.T) {
	reach.Quiet(t, 6*time.Second)
	x := newWorld(t)
	target := x.oldSwitch(t)
	works, err := x.opens(t, x.a.Admin, target, text.SessionWeb, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, d := x.link(t, works)
	cast, device, watched, whole := desk.NewCast(x.record(t, works).w), make(chan error, 1), make(chan []string, 9), make(chan bool, 9)
	go func() {
		device <- reach.Serve(t.Context(), d, reach.Device{Kind: text.SessionWeb, Target: works.Target, Connect: x.dialer.To(target, text.SessionWeb), Shows: cast, Note: func(string) {}})
	}()
	s := vectors.Must(reach.Open(a, reach.Options{Kind: text.SessionWeb, Device: x.keys, Target: &target, Watched: func(n []string) { watched <- n }, Whole: func() { whole <- true }}))
	app := make(chan error, 1)
	go func() { app <- s.Run() }()
	picture := screen.Picture{Number: 1, Width: 800, Height: 600, First: true, Last: true, Data: []byte("picture")}
	if err := s.Picture(picture); err != nil {
		t.Fatal(err)
	}

	sees, err := x.opens(t, x.a.Admin, target, text.SessionWatch, func(k *text.TicketSession) { k.Watched = &works.Ticket.Session })
	if err != nil {
		t.Fatal(err)
	}
	a, d = x.link(t, sees)
	go cast.Watch(t.Context(), d, sees.By.Username)
	v := vectors.Must(screen.Watch(a, x.keys))
	if n := <-watched; !slices.Equal(n, []string{"anna"}) {
		t.Errorf("the person who works reads %q", n)
	}
	<-whole
	picture.Number = 2
	if err := s.Picture(picture); err != nil {
		t.Fatal(err)
	}
	if st, ok := vectors.Must(v.Receive()).(screen.State); !ok || st.Monitors[0].Width != 800 {
		t.Errorf("first comes %+v", st)
	}
	if p, ok := vectors.Must(v.Receive()).(screen.Picture); !ok || string(p.Data) != "picture" {
		t.Errorf("then comes %+v", p)
	}
	word(t, within(t, app), reach.WhyLost)
	word(t, within(t, device), reach.WhyLost)
}

func browser(s *reach.Session) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: s.Dial, DialTLSContext: s.DialTLS}}
}

func get(t *testing.T, c *http.Client, address string) (string, error) {
	r, err := c.Get(address)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	return string(b), err
}

func word(t *testing.T, err error, why string) {
	t.Helper()
	if e, ok := errors.AsType[*terminal.Ended](err); !ok || e.Why != why {
		t.Errorf("ended with %v, expected %q", err, why)
	}
}

func within(t *testing.T, c chan error) error {
	t.Helper()
	select {
	case err := <-c:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("it doesn't end")
		return nil
	}
}

func echo(c *faketarget.Terminal) uint32 {
	b := make([]byte, 100)
	n, _ := c.Read(b)
	fmt.Fprintf(c, "you: %s", b[:n])
	return 0
}

// oldSwitch is a switch with a login page over https with a self-made certificate and old encryption, a
// page without it that leads there, and an old SSH server.
func (x *world) oldSwitch(t *testing.T) access.Target {
	big := strings.Repeat("firmware", 1<<18) // 2 MB, more than one window
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>Switch</title>") })
	m.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.FormValue("user")) })
	m.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%x", sha256.Sum256(b))
	})
	m.HandleFunc("GET /image", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, big) })
	m.HandleFunc("GET /away", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("to"), http.StatusFound) })
	secure := httptest.NewUnstartedServer(m)
	secure.TLS = selfMade()
	named := selfMade() // to whoever says a name it shows another certificate
	secure.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &named.Certificates[0], nil }
	x.serve(t, switchAddress+":443", secure, true)
	x.serve(t, switchAddress+":80", httptest.NewUnstartedServer(http.RedirectHandler("https://"+switchAddress+"/", http.StatusFound)), false)
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "another device") }))
	x.serve(t, otherAddress+":80", other, false)
	x.net[switchAddress+":8080"] = x.net[otherAddress+":80"]
	x.net["127.0.0.1:80"], x.net[ownAddress+":80"], x.net[serverAddress+":80"] = x.net[otherAddress+":80"], x.net[otherAddress+":80"], x.net[otherAddress+":80"]

	old := &faketarget.Server{Shell: echo, Config: ssh.Config{KeyExchanges: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"3des-cbc"}, MACs: []string{"hmac-sha1"}}}
	x.ssh(t, switchAddress+":22", old)
	target := x.mustAdd(t, text.AccessTarget{Name: "SWITCH-3", Address: switchAddress, Web: []uint64{443, 80}, SSH: 22})
	if f := target.Found; len(f.Web) != 2 || f.Web[0].Certificate == nil || !f.Web[0].Old || f.Web[1].Certificate != nil || f.SSH == nil || !f.SSH.Old {
		t.Fatalf("found %+v", f)
	}
	return target
}

// The main way: a page of a switch is loaded, used and recorded, and an SSH session opened, both through
// a device in between.
func TestThroughADevice(t *testing.T) {
	x := newWorld(t)
	target := x.oldSwitch(t)
	if a := reach.Start(target); a != "https://"+switchAddress+"/" {
		t.Errorf("the window begins with %q", a)
	}

	t.Run("page", func(t *testing.T) {
		o, err := x.opens(t, x.a.Admin, target, text.SessionWeb, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, p, app, device := x.page(t, o)
		c := browser(s)
		if b, err := get(t, c, "http://"+switchAddress+"/"); err != nil || !strings.Contains(b, "Switch") {
			t.Fatalf("page: %q, %v", b, err)
		}
		r, err := c.PostForm("https://"+switchAddress+"/login", url.Values{"user": {"admin"}, "password": {password}})
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(r.Body); string(b) != "hello admin" {
			t.Errorf("login: %q", b)
		}
		var several sync.WaitGroup // big things in both directions at once
		file := bytes.Repeat([]byte("config"), 1<<18)
		for range 4 {
			several.Go(func() {
				if b, err := get(t, c, "https://"+switchAddress+"/image"); err != nil || len(b) != 2<<20 {
					t.Errorf("image: %d bytes, %v", len(b), err)
				}
			})
			several.Go(func() {
				r, err := c.Post("https://"+switchAddress+"/upload", "", bytes.NewReader(file))
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Body.Close()
				if b, _ := io.ReadAll(r.Body); string(b) != fmt.Sprintf("%x", sha256.Sum256(file)) {
					t.Errorf("upload: %q", b)
				}
			})
		}
		several.Wait()
		if err := s.Opened(vectors.Must(url.Parse("https://user:" + url.QueryEscape(password) + "@" + switchAddress + "/login?password=" + url.QueryEscape(password) + "#" + url.QueryEscape(password)))); err != nil {
			t.Fatal(err)
		}
		for _, f := range []reach.Saved{{How: reach.Saving, Name: "Záloha 1.zip"}, {How: reach.IsSaved, Name: "Záloha 1.zip", Size: 900 << 20}} {
			if err := s.Saved(f); err != nil {
				t.Fatal(err)
			}
		}
		s.Same()
		s.Close()
		within(t, app)
		if err := within(t, device); err != nil {
			t.Error(err)
		}
		all, pictures := p.play(t, x, o)
		if !strings.Contains(all, "opened https://"+switchAddress+"/login?…\n") || strings.Contains(all, "correct") || !strings.Contains(all, "saving 0 Záloha 1.zip\n") || !strings.Contains(all, "saved 943718400 Záloha 1.zip\n") || pictures != 1 {
			t.Errorf("%d pictures, notes %q", pictures, all)
		}
	})

	t.Run("terminal", func(t *testing.T) {
		o, err := x.opens(t, x.a.Admin, target, text.SessionTerminal, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x.terminal(t, o, o.Target.Found.SSH, o.Target.Found.SSH, nil)
		if !strings.Contains(out, "you: hi") {
			t.Errorf("terminal: %q, %v", out, err)
		}
		word(t, err, terminal.WhyExit)
	})

	if w := slices.Compact(slices.Sorted(slices.Values(x.went))); !slices.Equal(w, []string{switchAddress + ":22", switchAddress + ":443", switchAddress + ":80"}) {
		t.Errorf("the device in between was at %v", w)
	}
}

// terminal logs in by password, or by key. app and device are what each of them believes about the host key.
func (x *world) terminal(t *testing.T, o access.Opened, app, device *text.FoundSSH, key ssh.Signer) (string, error) {
	t.Helper()
	a, d := x.link(t, o)
	p := x.record(t, o)
	go shell.Serve(t.Context(), d, shell.Target{Dial: x.dialer.SSH(*o.Target), Other: device, MainKey: x.s.Working.MainKey, Agent: o.Ticket.AgentKeys, Screen: shell.NewScreen(p.w)})
	options := terminal.Options{Device: x.keys, Other: app, User: "admin", Key: key, Watched: func([]string) {}}
	if key == nil {
		options.Password = func() ([]byte, error) { return []byte(password), nil }
	}
	c, err := terminal.Connect(a, options)
	if err != nil {
		return "", err
	}
	if err := c.Input([]byte("hi")); err != nil {
		return "", err
	}
	var out strings.Builder
	for {
		b, err := c.Receive()
		if err != nil {
			return out.String(), err
		}
		out.Write(b)
	}
}

// Another target, port, address, kind or person is refused by the device in between, whatever the
// server has signed. The person's touch is genuine each time.
func TestNothingElse(t *testing.T) {
	x := newWorld(t)
	target := x.oldSwitch(t)
	x.net[otherAddress+":22"] = x.net[switchAddress+":22"]
	page := x.mustAdd(t, text.AccessTarget{Name: "PRINTER", Address: otherAddress, Web: []uint64{80}})
	peter := x.a.Person(t, "peter") // may use the device in between, and nothing behind it
	servers := text.AccessGroup{ID: papers.NewID(), Name: "Switches"}
	x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) {
		c.People = []text.AccessPerson{peter.AccessPerson}
		c.Groups = []text.AccessGroup{servers}
		c.Grants = []text.AccessGrant{{Who: access.PersonName(peter.ID), Group: x.a.Group.ID, Kinds: []string{text.SessionTerminal, text.SessionWeb, text.SessionWatch}}}
	}))
	x.net[otherAddress+":443"] = x.net[switchAddress+":443"]
	apart := x.mustAdd(t, text.AccessTarget{Name: "CORE", Group: servers.ID, Address: otherAddress, Web: []uint64{443}, SSH: 22})

	// One that is confirmed, but reached through another device.
	_, others := x.s.Agent()
	elsewhere := vectors.Must(appside.NewTarget(text.AccessTarget{MainKey: x.s.Working.MainKey, Name: "FAR", Group: x.a.Group.ID, Through: vectors.Must(text.Sum(others)), Address: "192.0.2.9", Web: []uint64{80}}))
	x.a.Add(t, x.a.Step(t, x.a.Admin, func(c *text.ApprovalAccess) { c.Devices = []text.AccessDeviceHash{elsewhere.Stands} }))
	far := vectors.Must(x.a.List.Target(vectors.Must(text.Bytes(elsewhere.AccessTarget)), nil))
	far.Found = &text.Found{Entry: far.Stands.Entry, Address: "192.0.2.9", Web: []text.FoundWeb{{Port: 80}}}
	x.targets = append(x.targets, far) // the server hands it to this one, too

	for what, c := range map[string]struct {
		person waytest.Person
		target access.Target
		kind   string
		change func(*text.TicketSession)
		want   error
	}{
		"a target through another device":  {x.a.Admin, far, text.SessionWeb, nil, access.ErrTarget},
		"a target with another name":       {x.a.Admin, target, text.SessionWeb, func(k *text.TicketSession) { k.Target.Name = "PRINTER" }, access.ErrTarget},
		"SSH where there is none":          {x.a.Admin, page, text.SessionTerminal, nil, access.ErrTarget},
		"the screen of a target":           {x.a.Admin, target, text.SessionScreen, nil, nil},
		"a page of the device itself":      {x.a.Admin, target, text.SessionWeb, func(k *text.TicketSession) { k.Target = nil }, nil},
		"files of a target":                {x.a.Admin, target, text.SessionTerminal, func(k *text.TicketSession) { k.Abilities = []string{text.AbilityCopyTo} }, nil},
		"an unknown kind":                  {x.a.Admin, target, "rdp", nil, nil},
		"a person without the right":       {peter, apart, text.SessionWeb, nil, access.ErrNoRight},
		"the same with a terminal":         {peter, apart, text.SessionTerminal, nil, access.ErrNoRight},
		"the same with a live view":        {peter, apart, text.SessionWatch, func(k *text.TicketSession) { k.Watched = &text.ID{1} }, access.ErrNoRight},
		"another person than the approver": {peter, target, text.SessionWeb, func(k *text.TicketSession) { k.Person, k.Username = x.a.Admin.ID, "anna" }, nil},
	} {
		t.Run(what, func(t *testing.T) {
			_, err := x.opens(t, c.person, c.target, c.kind, c.change)
			if err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("%v, expected %v", err, c.want)
			}
		})
	}
	if _, err := x.opens(t, peter, target, text.SessionWeb, nil); err != nil {
		t.Errorf("peter has the right on the group of this one: %v", err)
	}

	// The touch was for one target, and the server puts another one into the ticket.
	t.Run("another target than the approved one", func(t *testing.T) {
		id := papers.NewID()
		k := x.a.Ticket(x.app, x.appKeys, x.a.Admin.AccessPerson, x.agent, "SRV-01", x.keys, id, x.values.Give(id))
		k.Kind, k.Target = text.SessionWeb, page.Named()
		yes := x.a.Admin.Sign(t, access.Connection(k))
		k.Target = target.Named()
		door := access.Door{Policy: x.a.Policy, Working: x.s.Working, Self: x.agent.Self.ID, List: x.a.List, Device: x.device, Targets: x.targets}
		if _, err := door.Open(&x.values, id, x.s.Sign(k), yes); err == nil {
			t.Error("opened")
		}
	})

	t.Run("a target that has changed since", func(t *testing.T) {
		moved := x.mustAdd(t, text.AccessTarget{ID: page.ID, Name: page.Name, Address: otherAddress, Web: []uint64{80, 8080}})
		if _, err := x.opens(t, x.a.Admin, page, text.SessionWeb, nil); !errors.Is(err, access.ErrTarget) {
			t.Error(err)
		}
		if _, err := x.opens(t, x.a.Admin, moved, text.SessionWeb, nil); err != nil {
			t.Error(err)
		}
	})
}

// A page can't lead anywhere else: not by a link, a redirect, another port or a name.
func TestNoWayOut(t *testing.T) {
	x := newWorld(t)
	x.names["switch.example"] = []netip.Addr{netip.MustParseAddr(switchAddress)}
	x.oldSwitch(t)
	target := x.mustAdd(t, text.AccessTarget{Name: "BY NAME", Address: "switch.example", Web: []uint64{443}})
	if a := reach.Start(target); a != "https://"+switchAddress+"/" { // some names a browser doesn't open at all
		t.Errorf("the window begins with %q", a)
	}
	x.names["switch.example"] = []netip.Addr{netip.MustParseAddr(otherAddress)} // from now on the name leads elsewhere
	x.went = nil
	o, err := x.opens(t, x.a.Admin, target, text.SessionWeb, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, app, device := x.page(t, o)
	c := browser(s)
	if b, err := get(t, c, "https://switch.example/"); err != nil || !strings.Contains(b, "Switch") {
		t.Fatalf("%q, %v", b, err)
	}
	for _, to := range []string{"http://" + otherAddress + "/", "http://127.0.0.1/", "http://localhost/", "http://" + ownAddress + "/", "http://" + serverAddress + "/", "http://switch.example/",
		"http://switch.example:8080/", "https://switch.example:8080/", "http://switch.example:443/", "https://" + otherAddress + "/", "http://169.254.169.254/latest/", "https://switch.example.:443/", "https://switch.example@" + otherAddress + "/"} {
		if b, err := get(t, c, "https://switch.example/away?to="+url.QueryEscape(to)); !errors.Is(err, reach.ErrElsewhere) {
			t.Errorf("%s: %q, %v", to, b, err)
		}
	}
	for _, w := range x.went {
		if w != switchAddress+":443" {
			t.Errorf("the device in between was at %s", w)
		}
	}
	s.Close()
	within(t, app)
	within(t, device)
}

// The app is hacked and says what it likes. The device in between ends the session at once.
func TestHackedApp(t *testing.T) {
	x := newWorld(t)
	target := x.oldSwitch(t)
	deaf := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	defer deaf.Close()
	x.net[switchAddress+":80"], x.went = deaf.Addr().String(), nil
	type connect struct{ Stream, Port uint32 }
	type data struct {
		Stream uint32
		Data   []byte
	}
	begins := func(m *link.Messages, port uint32) {
		_ = terminal.Send(m, link.ReachConnect, connect{1, port})
		for {
			if k, _, err := m.Receive(); err != nil || k == link.ReachConnected {
				return
			}
		}
	}
	for what, does := range map[string]func(m *link.Messages) error{
		"another port":            func(m *link.Messages) error { return terminal.Send(m, link.ReachConnect, connect{1, 8080}) },
		"the port of SSH":         func(m *link.Messages) error { return terminal.Send(m, link.ReachConnect, connect{1, 22}) },
		"a port with a long tail": func(m *link.Messages) error { return terminal.Send(m, link.ReachConnect, connect{1, 443 + 1<<16}) },
		"a number twice": func(m *link.Messages) error {
			begins(m, 443)
			return terminal.Send(m, link.ReachConnect, connect{1, 443})
		},
		"bytes without a connection": func(m *link.Messages) error { return terminal.Send(m, link.ReachBytes, data{1, []byte("x")}) },
		"more than the window": func(m *link.Messages) error { // to a device that takes nothing
			begins(m, 80)
			for range 1000 {
				if err := terminal.Send(m, link.ReachBytes, data{1, bytes.Repeat([]byte{22}, reach.MaxBytes)}); err != nil {
					return nil
				}
			}
			return nil
		},
		"room for more than the window": func(m *link.Messages) error {
			begins(m, 443)
			return terminal.Send(m, link.ReachTaken, connect{1, 1 << 20})
		},
		"keys":            func(m *link.Messages) error { return m.Send(link.Input, []byte("reload\n")) },
		"files":           func(m *link.Messages) error { return m.Send(link.FilesLook, nil) },
		"a wrong picture": func(m *link.Messages) error { return m.Send(link.ScreenPicture, []byte("x")) },
		"typed text in an note": func(m *link.Messages) error {
			return m.Send(link.ReachOpened, []byte("https://"+switchAddress+"/login?password=x"))
		},
		"half a picture, and nothing has changed": func(m *link.Messages) error {
			_ = terminal.Send(m, link.ScreenPicture, screen.Picture{Number: 2, Width: 800, Height: 600, First: true, Data: []byte{1}})
			return m.Send(link.ReachSame, nil)
		},
		"no picture, and a page":              func(m *link.Messages) error { return terminal.Send(m, link.ReachConnect, connect{1, 443}) },
		"no picture, and nothing has changed": func(m *link.Messages) error { return m.Send(link.ReachSame, nil) },
		"a file with a line break": func(m *link.Messages) error {
			return terminal.Send(m, link.ReachSaved, reach.Saved{How: reach.Saving, Name: "a.zip\nsaved 1 b.zip"})
		},
		"a file with a direction mark": func(m *link.Messages) error {
			return terminal.Send(m, link.ReachSaved, reach.Saved{How: reach.IsSaved, Name: "a\u202egpj.exe"})
		},
		"a note of another place": func(m *link.Messages) error {
			return m.Send(link.ReachOpened, []byte("https://"+otherAddress+"/"))
		},
	} {
		t.Run(what, func(t *testing.T) {
			o, err := x.opens(t, x.a.Admin, target, text.SessionWeb, nil)
			if err != nil {
				t.Fatal(err)
			}
			a, d := x.link(t, o)
			done := make(chan error, 1)
			go func() {
				done <- reach.Serve(t.Context(), d, reach.Device{Kind: text.SessionWeb, Target: o.Target, Connect: x.dialer.To(*o.Target, text.SessionWeb), Shows: desk.NewCast(x.record(t, o).w), Note: func(string) {}})
			}()
			m, _, err := a.Channel()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(what, "no picture") {
				if err := terminal.Send(m, link.ScreenPicture, first); err != nil {
					t.Fatal(err)
				}
			}
			if err := does(m); err != nil {
				t.Fatal(err)
			}
			for err == nil {
				var k link.Type
				var b []byte
				if k, b, err = m.Receive(); k == link.End && err == nil {
					e := vectors.Must(terminal.Read[terminal.Ended](b))
					err = &e
					a.Close()
				}
			}
			word(t, err, reach.WhyForbidden)
			word(t, within(t, done), reach.WhyForbidden)
			for _, w := range x.went {
				if w != switchAddress+":443" && w != switchAddress+":80" {
					t.Errorf("the device in between was at %s", w)
				}
			}
		})
	}
}

// Another certificate or host key than from when the device was added is refused.
func TestChanged(t *testing.T) {
	x := newWorld(t)
	target := x.oldSwitch(t)
	x.ssh(t, otherAddress+":22", &faketarget.Server{Shell: echo})
	now := x.mustAdd(t, text.AccessTarget{Name: "MODERN", Address: otherAddress, SSH: 22})
	if now.Found.SSH.Old {
		t.Fatal("this one has no old encryption")
	}
	key := func(target access.Target, app, device *text.FoundSSH, login ssh.Signer) error {
		t.Helper()
		o, err := x.opens(t, x.a.Admin, target, text.SessionTerminal, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.terminal(t, o, app, device, login)
		return err
	}
	right, wrong := now.Found.SSH, &text.FoundSSH{HostKey: faketarget.NewKey().PublicKey().Marshal()}
	word(t, key(now, right, right, nil), terminal.WhyExit)
	word(t, key(now, wrong, wrong, nil), terminal.WhyHostKey)
	if err := key(now, wrong, right, nil); err == nil || !strings.Contains(err.Error(), "host key") { // a hacked device in between
		t.Errorf("the app takes another host key: %v", err)
	}
	// With old encryption a key would sign something that opens another server.
	word(t, key(target, target.Found.SSH, target.Found.SSH, x.login), terminal.WhyLoginKind)
	word(t, key(now, right, right, x.login), terminal.WhyExit)
	if err := key(now, &text.FoundSSH{HostKey: right.HostKey, Old: true}, right, x.login); err == nil || !strings.Contains(err.Error(), "only a password") {
		t.Errorf("the app signs without a check: %v", err)
	}
	// Old encryption only where the list says so, whatever the device in between says.
	if err := key(now, right, &text.FoundSSH{HostKey: right.HostKey, Old: true}, nil); err == nil || strings.Contains(err.Error(), terminal.WhyExit) {
		t.Errorf("the app gives its password without a check: %v", err)
	}

	secure := httptest.NewUnstartedServer(http.NotFoundHandler())
	secure.TLS = selfMade()
	x.serve(t, switchAddress+":443", secure, true)
	o, err := x.opens(t, x.a.Admin, target, text.SessionWeb, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _, _ := x.page(t, o)
	if _, err := get(t, browser(s), "https://"+switchAddress+"/"); !errors.Is(err, reach.ErrChanged) {
		t.Errorf("another certificate: %v", err)
	}
}

// What can't be added, and what was found for another entry or by another device.
func TestAdding(t *testing.T) {
	x := newWorld(t)
	target := x.oldSwitch(t)
	x.names["to-itself"] = []netip.Addr{netip.MustParseAddr("::ffff:" + ownAddress)}
	x.names["to-server"] = []netip.Addr{netip.MustParseAddr(serverAddress)}
	x.went = nil
	for address, why := range map[string]string{"127.0.0.1": papers.LookOwn, "::1": papers.LookOwn, "0.0.0.0": papers.LookOwn, ownAddress: papers.LookOwn, serverAddress: papers.LookOwn,
		"169.254.169.254": papers.LookOwn, "224.0.0.1": papers.LookOwn, "to-itself": papers.LookOwn, "to-server": papers.LookOwn, "nobody": papers.LookNoName, "192.0.2.99": papers.LookNoAnswer} {
		_, err := x.add(t, text.AccessTarget{Name: "X", Address: address, Web: []uint64{80}}, true)
		if e, ok := errors.AsType[*through.Trouble](err); !ok || e.Why != why {
			t.Errorf("%s: %v, expected %q", address, err, why)
		}
	}
	if slices.ContainsFunc(x.went, func(w string) bool { return w != "192.0.2.99:80" }) {
		t.Errorf("the device in between was at %v", x.went)
	}
	for _, v := range []text.AccessTarget{{Address: "http://switch"}, {Address: "switch/login"}, {Address: "switch:80"}, {Address: "::ffff:192.0.2.7"}, {Address: "fe80::1%eth0"}, {Address: ""},
		{Address: switchAddress, Web: []uint64{80, 80}}, {Address: switchAddress, Web: []uint64{70000}}, {Address: switchAddress, Web: []uint64{22}, SSH: 22}} {
		v.Name = "X"
		if v.Web == nil {
			v.Web = []uint64{80}
		}
		if _, err := appside.NewTarget(func() text.AccessTarget {
			v.MainKey, v.Through, v.Group = target.MainKey, target.Through, target.Group
			return v
		}()); err == nil {
			t.Errorf("%q with %v was taken", v.Address, v.Web)
		}
	}
	// Whoever breaks the line while a device is added gets no page without encryption out of it. An old
	// printer that hangs up when somebody speaks TLS to its port 80 is found all the same.
	rude := vectors.Must(net.Listen("tcp", "127.0.0.1:0"))
	defer rude.Close()
	go func() {
		for {
			c, err := rude.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 1000) // more would make Windows throw away the answer
			if n, _ := c.Read(b); strings.HasPrefix(string(b[:n]), "HEAD ") {
				_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\n")
			}
			c.Close()
		}
	}()
	for _, port := range []uint64{443, 8443, 80} {
		x.net[fmt.Sprint("192.0.2.60:", port)] = rude.Addr().String()
		if port != 80 {
			if _, err := x.add(t, text.AccessTarget{Name: "RUDE", Address: "192.0.2.60", Web: []uint64{port}}, true); err == nil {
				t.Errorf("%d without encryption because the line broke", port)
			}
		}
	}
	// An encrypted page answers a plain question with 400, and that isn't a page without encryption.
	x.serve(t, "192.0.2.61:80", httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) })), false)
	if _, err := x.add(t, text.AccessTarget{Name: "NO PAGE", Address: "192.0.2.61", Web: []uint64{80}}, true); err == nil {
		t.Error("a 400 counts as a page without encryption")
	}
	if p, err := x.add(t, text.AccessTarget{Name: "RUDE", Address: "192.0.2.60", Web: []uint64{80}}, true); err != nil || p.Found.Web[0].Certificate != nil {
		t.Errorf("printer: %v, %+v", err, p.Found)
	}
	if _, err := x.add(t, text.AccessTarget{Name: "OLD", Address: switchAddress, Web: []uint64{443}, SSH: 22}, false); !errors.Is(err, access.ErrNothing) {
		t.Errorf("old encryption without a yes: %v", err)
	}

	a := vectors.Must(appside.NewTarget(target.AccessTarget))
	good := text.LinkSeen{MainKey: target.MainKey, Agent: target.Through, Found: *target.Found}
	good.Entry = a.Stands.Entry
	_, others := x.s.Agent()
	for what, change := range map[string]func(*text.LinkSeen){
		"for another entry": func(s *text.LinkSeen) { s.Entry = target.Stands.Entry },
		"another address":   func(s *text.LinkSeen) { s.Address = otherAddress },
		"another port":      func(s *text.LinkSeen) { s.Web = []text.FoundWeb{{Port: 8080}} },
		"another device":    func(s *text.LinkSeen) { s.Agent = vectors.Must(text.Sum(others)) },
	} {
		s := good
		change(&s)
		if _, err := a.Saw(vectors.Must(x.agent.Key.Sign(s)), x.keys); err == nil {
			t.Errorf("found %s was taken", what)
		}
	}
	if _, err := a.Saw(vectors.Must(x.app.Key.Sign(good)), x.keys); err == nil {
		t.Error("the word of somebody else about what was found was taken")
	}
	seen := vectors.Must(x.agent.Key.Sign(good))
	if _, err := a.Saw(seen, x.keys); err != nil {
		t.Error(err)
	}
	// Later the device in between is hacked, and the server helps it: they can't put another certificate there.
	forged := vectors.Must(x.agent.Key.Sign(text.AccessFound{Found: *target.Found, Seen: seen}))
	if _, err := x.a.List.Target(vectors.Must(text.Bytes(target.AccessTarget)), &forged); err == nil {
		t.Error("what was found can be exchanged later")
	}
}
