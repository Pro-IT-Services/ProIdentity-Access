package remote

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"wg-client/internal/remote/browse"

	"proidentity/remote/papers"
	"proidentity/remote/reach"
	"proidentity/remote/scan"
	"proidentity/remote/terminal"
	"proidentity/remote/text"
)

// PageWindow is a *browse.Window.
type PageWindow interface {
	Dir() string
	Tell(browse.Order) error
	Next() (browse.News, error)
	Close()
}

// webPage is a session with the web page of a device, in a window of its own.
type webPage struct {
	*reach.Session
	window PageWindow
}

// maxPath is about how much of the path of a page the recording has room for.
const maxPath = 400

// Page opens the web page of a device without a program of ours. The window belongs to a process of its own, and
// its browser gets only to a proxy in this one, which knows only this device. words are what stands
// around the page, and why is as in Login. Everything else comes from Next, as with a terminal.
func (s *Service) Page(device string, light bool, words map[string]string, phone bool, why string) (string, error) {
	return s.page(text.SessionWeb, device, light, words, phone, why)
}

// VNC is the same for a device with VNC. In the window stands a page of ours, whose browser reads what VNC sends.
func (s *Service) VNC(device string, light bool, words map[string]string, phone bool, why string) (string, error) {
	return s.page(text.SessionVNC, device, light, words, phone, why)
}

func (s *Service) page(kind, device string, light bool, words map[string]string, phone bool, why string) (string, error) {
	in, ok := s.host.SignIn()
	if !ok {
		return "", problem(codeSignedOut, nil)
	}
	d, listed := s.listed(device)
	if !listed || s.host.Window == nil {
		return "", problem(papers.CodeNotFound, nil)
	}
	if s.host.OldMac {
		return "", problem(codeOldMac, nil)
	}
	return s.start(&session{signIn: in.Client, device: d.ID, phone: phone, why: why, kind: kind}, func(x *session) (err error) {
		c, keys, target, err := s.open(x, papers.AskSession{Kind: kind, Agent: d.ID}, d)
		if err != nil {
			return err
		}
		defer context.AfterFunc(x.ended, func() { c.Close() })()
		over := make(chan error, 5) // whatever ends it first
		ends := func(err error) {
			select {
			case over <- err:
			default:
			}
		}
		orders := make(chan browse.Order, 100)
		r, err := reach.Open(c, reach.Options{Kind: kind, Device: keys, Target: target,
			Watched: func(names []string) {
				x.step(Step{Do: doWatched, Watchers: names})
				orders <- browse.Order{Do: browse.Watched, Names: names}
			},
			Whole: func() { orders <- browse.Order{Do: browse.Whole} }})
		if err != nil {
			return err
		}
		defer func() { r.End(wordOf(err)) }()
		go func() { ends(r.Run()) }()

		there := make(chan struct{})
		var open *atomic.Bool // VNC
		begin := browse.Begin{Folder: s.pages(), Name: target.Name, Light: light, Words: words, Say: s.first(device)}
		var proxy *browse.Proxy
		if kind == text.SessionVNC {
			open = new(atomic.Bool)
			opens := sync.OnceFunc(func() {
				open.Store(true)
				orders <- browse.Order{Do: browse.Whole}
			})
			begin.Ours, begin.Unsafe = true, words["plain"]
			start := url.URL{Scheme: "https", Host: strings.TrimSuffix(net.JoinHostPort(target.Found.Address, ""), ":"), Path: "/"}
			begin.Start, begin.Own = start.String(), []string{browse.Place(&start)}
			proxy, err = browse.NewVNC(browse.Screen{Address: target.Found.Address, Files: s.host.Pages, Words: words, Light: light, Dial: recorded{r, there, opens}.Desktop, Open: opens, Over: func(refused bool) {
				if refused {
					ends(&Problem{Code: codeVNCLogin})
				}
				ends(&Problem{Code: codeVNCEnded})
			}})
		} else {
			begin.Start, begin.Own = reach.Start(*target), browse.Places(*target)
			for _, w := range target.Found.Web {
				if w.Old {
					begin.Unsafe = words["old"]
				}
			}
			if strings.HasPrefix(begin.Start, "http:") {
				begin.Unsafe = words["plain"]
			}
			proxy, err = browse.NewProxy(*target, recorded{r, there, nil}, words, func(error) { ends(&Problem{Code: codeIdentity}) })
		}
		if err != nil {
			return err
		}
		defer proxy.Close()
		checks := &pageFiles{s: s, x: x, r: r, words: words, tell: func(o browse.Order) { orders <- o }}
		if kind == text.SessionWeb { // for each file the newest list says whether it is checked, also if the first scanner comes while the window is open
			begin.Checks, proxy.Sends, proxy.Folder = true, checks.sends, s.waitingRoom()
			proxy.Checks = func() bool { return x.check.Rule() != scan.Free }
			if err := os.MkdirAll(proxy.Folder, 0o700); err != nil {
				return problem(codeNoWindow, err)
			}
			gone, over := context.WithCancel(x.ended)
			defer over()
			checks.list = s.copiesOf(x, gone, nil)
			x.copies.Store(checks.list)
		}
		begin.Proxy, begin.User, begin.Password, begin.Certificate = proxy.Address, proxy.User, proxy.Password, proxy.Certificate
		w, err := s.host.Window(begin)
		if err != nil {
			return problem(codeNoWindow, err)
		}
		defer w.Close()
		checks.folder = w.Dir()
		x.live.Store(webPage{r, w})
		x.step(Step{Do: doReady})
		go func() {
			for {
				select {
				case o := <-orders:
					_ = w.Tell(o)
				case <-x.ended.Done():
					return
				}
			}
		}()
		go func() { ends(shown(r, w, checks, open, sync.OnceFunc(func() { close(there) }))) }()
		return <-over
	}), nil
}

const (
	codeNoWindow = "no-window"
	codeOldMac   = "old-mac"
	codeVNCLogin = "vnc-login" // the password was wrong
	codeVNCEnded = "vnc-ended" // VNC has ended the connection
)

// first says whether this page is opened for the first time since the person has signed in.
func (s *Service) first(device string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.visited[device]
	s.visited[device] = true
	return !before
}

// recorded lets nothing through to the device before the first picture has gone to the recording.
type recorded struct {
	*reach.Session
	there <-chan struct{}
	open  func() // see heard
}

func (r recorded) wait(ctx context.Context) error {
	select {
	case <-r.there:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r recorded) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	return r.Session.Dial(ctx, network, address)
}

func (r recorded) DialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	return r.Session.DialTLS(ctx, network, address)
}

func (r recorded) Desktop(ctx context.Context) (net.Conn, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	c, err := r.Session.Desktop(ctx)
	if err != nil {
		return nil, err
	}
	return &heard{c, reach.Login{Kind: r.Kind}, r.open}, nil
}

// heard sees what passes between our page and VNC. After the login the page may show a desktop, whatever it says itself: it
// reads what a hostile server sends. The device in between goes by the same rule.
type heard struct {
	net.Conn
	login reach.Login
	open  func()
}

func (h *heard) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	if h.login.Came(n) {
		h.open()
	}
	return n, err
}

func (h *heard) Write(b []byte) (int, error) {
	if h.login.Sent(b) {
		h.open()
	}
	return h.Conn.Write(b)
}

// shown passes on what the window shows, until it is closed. there is called when the first picture is on its way.
// With VNC the window has only a page of ours, which opens nothing and gives no files. Until VNC is open it shows only
// its own words, and they belong into no recording. It is open when the page says so, or with the bytes that have come
// (heard), whichever is first.
func shown(r *reach.Session, w PageWindow, checks *pageFiles, open *atomic.Bool, there func()) error {
	own := false // only words of ours have come since the first picture
	for {
		n, err := w.Next()
		if err != nil {
			return problem(codeNoWindow, err)
		}
		switch n.Do {
		case browse.Picture:
			if n.Picture == nil {
				continue
			}
			if own = own && !(open.Load() && n.Picture.First); own {
				err = r.Same()
			} else if err = r.Picture(*n.Picture); err == nil && n.Picture.Last {
				there()
				own = open != nil && !open.Load()
			}
		case browse.Same:
			err = r.Same()
		case browse.Opened:
			if r.Kind == text.SessionVNC {
				continue
			}
			if u, e := url.Parse(n.Address); e == nil {
				err = r.Opened(short(u))
			}
		case browse.Saving, browse.Saved, browse.Unsaved:
			err = r.Saved(reach.Saved{How: n.Do, Name: n.Detail, Size: n.Size})
		case browse.Arrived:
			checks.saves(n)
		case browse.Closed:
			return &terminal.Ended{Why: terminal.WhyClosed}
		case browse.Failed:
			return &Problem{codeNoWindow, n.Detail}
		}
		if err != nil {
			return err
		}
	}
}

func short(u *url.URL) *url.URL {
	for len(u.EscapedPath()) > maxPath {
		b := u.Path[:len(u.Path)*3/4]
		for !utf8.ValidString(b) && len(b) > 0 {
			b = b[:len(b)-1]
		}
		u.Path, u.RawPath = b, ""
	}
	return u
}

// Front brings the window of a page to the front.
func (s *Service) Front(id string) error {
	return with(s, id, func(p webPage) error { return p.window.Tell(browse.Order{Do: browse.Front}) })
}
