//go:build windows || darwin

package browse

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proidentity/remote/reach"
	"proidentity/remote/screen/tiles"
)

// page is a window that runs, with the device behind it.
type page struct {
	*testing.T
	*Window
	*network
	news   chan News
	opened []string
	image  *tiles.Image
	kinds  map[string]int
	folder string
}

func open(t *testing.T, h http.Handler, encrypted bool, change ...func(*Begin)) *page {
	n := newNetwork(t, h, encrypted)
	proxy := must(NewProxy(n.target, n, words, func(err error) { t.Error(err) }))
	t.Cleanup(proxy.Close)
	folder := t.TempDir()
	b := Begin{Start: reach.Start(n.target), Own: Places(n.target), Proxy: proxy.Address, User: proxy.User, Password: proxy.Password, Certificate: proxy.Certificate, Folder: folder, Name: "SWITCH-3", Words: words}
	if !encrypted {
		b.Unsafe, b.Say = words["plain"], true
	}
	for _, f := range change {
		f(&b)
	}
	w, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	p := &page{T: t, Window: w, network: n, news: make(chan News, 100), kinds: map[string]int{}, folder: folder}
	go func() {
		defer close(p.news)
		for {
			x, err := w.Next()
			if err != nil {
				return
			}
			p.news <- x
		}
	}()
	return p
}

// save is for looking at it.
func (p *page) save(name string) {
	if folder := os.Getenv("PI_SHOTS"); folder != "" && p.image != nil {
		toPNG(p.image, filepath.Join(folder, name+".png"))
	}
}

func toPNG(from *tiles.Image, path string) {
	m := image.NewNRGBA(image.Rect(0, 0, from.W, from.H))
	for i := 0; i < len(m.Pix); i += 4 {
		m.Pix[i], m.Pix[i+1], m.Pix[i+2], m.Pix[i+3] = from.Pix[i+2], from.Pix[i+1], from.Pix[i], 255
	}
	f, err := os.Create(path)
	if err == nil {
		_ = png.Encode(f, m)
		f.Close()
	}
}

// until takes the news until ok says yes.
func (p *page) until(what string, ok func(News) bool) {
	p.Helper()
	late := time.After(30 * time.Second)
	for {
		select {
		case x, more := <-p.news:
			if !more {
				p.Fatalf("%s: the window is gone", what)
			}
			p.kinds[x.Do]++
			switch x.Do {
			case Failed:
				p.Fatalf("%s: %s", what, x.Detail)
			case Opened:
				p.opened = append(p.opened, x.Address)
			case Picture:
				if x.Picture.First {
					p.image = tiles.New(int(x.Picture.Width), int(x.Picture.Height))
				}
				if err := tiles.Decode(p.image, x.Picture.Data); err != nil {
					p.Fatal(err)
				}
			}
			if ok(x) {
				return
			}
		case <-late:
			p.save("late")
			p.Fatalf("%s doesn't happen. News: %v, opened %q, went %q", what, p.kinds, p.opened, p.went)
		}
	}
}

// site is a device whose pages report what their scripts have found out.
type site struct {
	*http.ServeMux
	report chan string
}

func newSite(pages map[string]string) site {
	s := site{http.NewServeMux(), make(chan string, 100)}
	for path, body := range pages {
		s.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "<!DOCTYPE html><title>Switch</title>"+body)
		})
	}
	s.HandleFunc("POST /report", func(_ http.ResponseWriter, r *http.Request) { s.report <- string(must(io.ReadAll(r.Body))) })
	return s
}

const report = `<script>const report = x => fetch('/report', { method: 'POST', body: typeof x === 'string' ? x : JSON.stringify(x) })</script>`

func (p *page) colour(blue, green, red byte) bool {
	return p.image != nil && slices.Equal(p.image.Pix[len(p.image.Pix)-4:], []byte{blue, green, red, 0})
}

// reports waits for what a page has found out.
func (p *page) reports(s site) string {
	p.Helper()
	got := ""
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	p.until("a report", func(News) bool {
		select {
		case got = <-s.report:
			return true
		default:
			return false
		}
	})
	return got
}

// The main way: a page with old encryption is used as in a browser, with a form, a cookie and a second tab.
// Everything is in the pictures but the password, and nothing of it is left.
func TestPage(t *testing.T) {
	s := newSite(map[string]string{
		"/{$}": report + `<body style="margin:0;background:#00f"><form method=post action=/login><input name=user value=admin><input id=p name=password type=password><button>Log in</button></form>
			<script>p.value = 'correct horse'; setTimeout(() => document.forms[0].submit(), 1500)</script>`,
		"/menu": report + `<body style="margin:0;background:#0f0"><script>onmessage = e => report(e.data); window.open('/port?number=6'); setTimeout(() => { ready = true }, 1200)</script>`,
		"/port": `<title>Port 7</title><body style="margin:0;background:#f00"><script>opener.postMessage({ cookie: document.cookie, page: location.pathname }, '*')</script>`,
	})
	s.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("password") != "correct horse" {
			t.Errorf("%v", r.Form)
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "1"})
		http.Redirect(w, r, "/menu?from=login", http.StatusSeeOther)
	})
	t.Setenv("PI_CLICK", "if (window.ready) { ready = false; window.open('/port?number=7') }")
	p := open(t, s, true)
	p.until("the login", func(News) bool { return p.colour(255, 0, 0) })
	p.save("login")
	p.until("the menu", func(News) bool { return p.colour(0, 255, 0) })
	p.until("the second tab", func(News) bool { return p.colour(0, 0, 255) })
	if got := p.reports(s); got != `{"cookie":"session=1","page":"/port"}` {
		t.Error(got)
	}
	if want := []string{"https://192.0.2.7/", "https://192.0.2.7/menu?from=login", "https://192.0.2.7/port?number=7"}; !slices.Equal(p.opened, want) {
		t.Errorf("opened %q", p.opened)
	}
	if err := p.Tell(Order{Do: Whole}); err != nil {
		t.Fatal(err)
	}
	p.until("a whole picture", func(x News) bool { return x.Do == Picture && x.Picture.First })
	p.Close()
	if left := must(os.ReadDir(p.folder)); len(left) > 0 {
		t.Errorf("%v is left", left)
	}
}

// What a page has stored is gone with its window.
func TestForgets(t *testing.T) {
	s := newSite(map[string]string{"/{$}": report + `<script>
		report([localStorage.getItem('stay'), document.cookie])
		localStorage.setItem('stay', '1'); document.cookie = 'stay=1; max-age=99999'
	</script>`})
	for range 2 {
		p := open(t, s, true)
		if got := p.reports(s); got != `[null,""]` {
			t.Error(got)
		}
		begin := time.Now()
		p.until("it is written", func(News) bool { return time.Since(begin) > 1500*time.Millisecond })
		p.Close()
	}
}

// A field for a password stays dots, also if the page shows what was typed. The browser's own eye is gone.
func TestDots(t *testing.T) {
	s := newSite(map[string]string{"/{$}": report + `<body style="font:30px sans-serif"><style>input { font: inherit; margin: 20px; display: block }</style>
		<input id=a type=password value=secret><input id=b type=password value=secret><input id=c value=visible><div id=d></div><div id=g></div><iframe id=e style="height:90px" srcdoc="<input type=password value=secret>"></iframe>
		<script>
			setTimeout(async () => {
				a.type = 'text'
				b.setAttribute('type', 'text'); b.removeAttribute('style'); b.style.webkitTextSecurity = 'none'
				d.innerHTML = '<input type=password value=secret>'
				await 0
				d.firstChild.type = 'text'
				const f = e.contentDocument.querySelector('input'); f.type = 'text'
				const h = g.attachShadow({ mode: 'closed' }); h.innerHTML = '<input type=password value=secret>'
				await 0
				h.firstChild.type = 'text'
				await new Promise(r => setTimeout(r, 300))
				report([a, b, c, d.firstChild, f, h.firstChild].map(x => x.type + ' ' + getComputedStyle(x).webkitTextSecurity))
			}, 500)
		</script>`})
	p := open(t, s, true)
	if got := p.reports(s); got != `["text disc","text disc","text none","text disc","text disc","text disc"]` {
		t.Error(got)
	}
	begin := time.Now()
	p.until("a picture of it", func(x News) bool { return time.Since(begin) > time.Second })
	p.save("dots")
}

// saves is a device with one file, which the person saves.
func saves(t *testing.T, folder string, send http.HandlerFunc) *page {
	return savesAs(t, folder, "switch.cfg", send)
}

func savesAs(t *testing.T, folder, name string, send http.HandlerFunc, change ...func(*Begin)) *page {
	t.Setenv("PI_SAVE", folder)
	s := newSite(map[string]string{"/{$}": `<a id=a href=/config>Save</a><script>setTimeout(() => a.click(), 500)</script>`})
	s.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
		send(w, r)
	})
	return open(t, s, true, change...)
}

// some sends n parts of 10,000 bytes, one after the other, as long as somebody wants them.
func some(w http.ResponseWriter, r *http.Request, n int) {
	for range n {
		if r.Context().Err() != nil {
			return
		}
		_, _ = w.Write(make([]byte, 10_000))
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
	}
}

// What the recording hears of a file: that it begins, and how it ends, whatever becomes of it on the disk.
func TestSaved(t *testing.T) {
	whole := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "200000")
		some(w, r, 20)
	}
	for what, c := range map[string]struct {
		send http.HandlerFunc
		does string
		want []News // Size 0 with Unsaved: some of it
	}{
		"whole":              {whole, "", []News{{Do: Saved, Size: 200_000}}},
		"moved away at once": {whole, "move", []News{{Do: Saved, Size: 200_000}}},
		"without its length": {func(w http.ResponseWriter, r *http.Request) { some(w, r, 20) }, "", []News{{Do: Saved, Size: 200_000}}},
		"it stops for a while": {func(w http.ResponseWriter, r *http.Request) {
			some(w, r, 2)
			time.Sleep(5 * time.Second)
			some(w, r, 2)
		}, "", []News{{Do: Saved, Size: 20_000}, {Do: Saved, Size: 40_000}}},
		"the device breaks it off": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "900000")
			some(w, r, 40)
			panic(http.ErrAbortHandler)
		}, "", []News{{Do: Unsaved}}},
		"the window closes in the middle": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "9000000")
			some(w, r, 900)
		}, "close", []News{{Do: Unsaved}, {Do: Closed}}},
	} {
		t.Run(what, func(t *testing.T) {
			folder := t.TempDir()
			t.Setenv("PI_CLOSE", map[string]string{"close": "1"}[c.does])
			p := saves(t, folder, c.send)
			if c.does == "move" {
				go func() {
					path := filepath.Join(folder, "switch.cfg")
					for range 2000 {
						if i, err := os.Stat(path); err == nil && i.Size() == 200_000 && os.Rename(path, path+".moved") == nil {
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
				}()
			}
			p.until("the beginning", func(x News) bool { return x.Do == Saving && x.Detail == "switch.cfg" })
			if len(c.want) > 1 && c.want[0].Do == Saved && !tellsEarly {
				c.want = c.want[1:]
			}
			for _, want := range c.want {
				p.until("the end", func(x News) bool {
					if x.Do != Saved && x.Do != Unsaved && x.Do != Closed { // the browser may try it again by itself
						return false
					}
					if x.Do == Unsaved && x.Size > 0 && x.Size < 9_000_000 {
						x.Size = 0
					}
					if x.Do != want.Do || x.Size != want.Size {
						t.Errorf("%+v instead of %+v", x, want)
					}
					return true
				})
			}
		})
	}
}

// With a scanner the browser writes a file only into the folder of the window, under a number. The app hears when all of it is there, and what the person has
// chosen. If the window closes before the app has said something, nothing is saved.
func TestArrived(t *testing.T) {
	for what, send := range map[string]http.HandlerFunc{
		"with its length": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "200000")
			some(w, r, 20)
		},
		"without it": func(w http.ResponseWriter, r *http.Request) { some(w, r, 20) },
	} {
		t.Run(what, func(t *testing.T) {
			folder := t.TempDir()
			p := savesAs(t, folder, "switch.cfg", send, func(b *Begin) { b.Checks = true })
			var n News
			p.until("the file", func(x News) bool {
				if x.Do == Saved {
					t.Error("it is saved without the app")
				}
				n = x
				return x.Do == Arrived
			})
			part := filepath.Join(p.Dir(), PartName(n.Number))
			if b, err := os.ReadFile(part); err != nil || len(b) != 200_000 || n.Size != 200_000 || n.Detail != "switch.cfg" || n.Path != filepath.Join(folder, "switch.cfg") {
				t.Errorf("%+v, %d bytes, %v", n, len(b), err)
			}
			if l := must(os.ReadDir(folder)); len(l) != 0 {
				t.Error("something lies there already:", l)
			}
			if err := p.Tell(Order{Do: Told, Number: n.Number, Notice: "switch.cfg is blocked"}); err != nil {
				t.Error(err)
			}
		})
	}
}

// A file from the device lands where the person says, with the mark of the internet.
func TestDownload(t *testing.T) {
	folder := t.TempDir()
	p := saves(t, folder, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hostname SWITCH-3") })
	path := filepath.Join(folder, "switch.cfg")
	p.until("the file", func(x News) bool { return x.Do == Saved && x.Detail == "switch.cfg" && x.Size == 17 })
	b, err := os.ReadFile(path)
	for n := 0; n < 50 && err != nil; n++ { // all of it is there, but the browser gives the file its name only a moment later
		time.Sleep(100 * time.Millisecond)
		b, err = os.ReadFile(path)
	}
	if string(b) != "hostname SWITCH-3" {
		t.Errorf("%q, %v", b, err)
	}
	time.Sleep(time.Second)
	if s := mark(path); !strings.Contains(s, marked) {
		t.Errorf("the mark is %q", s)
	}
}

// The recording takes only a name that everybody can read (files.CheckName), and would end the session with any
// other. So the app proposes another one, and saves nothing under one that the person has typed.
func TestNameOfAFile(t *testing.T) {
	send := func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hostname SWITCH-3") }
	for given, want := range map[string]string{"-switch.cfg": "download.cfg", "switch.desktop": "download", "a    b.cfg": "download.cfg", "Záloha 1.cfg": "Záloha 1.cfg"} {
		t.Run(given, func(t *testing.T) {
			folder := t.TempDir()
			p := savesAs(t, folder, given, send)
			p.until("the file", func(x News) bool {
				if x.Do == Saving && x.Detail != want {
					t.Errorf("%q", x.Detail)
				}
				return x.Do == Saved && x.Detail == want
			})
		})
	}
	t.Run("typed", func(t *testing.T) {
		t.Setenv("PI_NAME", "a\u202egfc.exe")
		own := downloads()
		before := len(must(os.ReadDir(own)))
		folder := t.TempDir()
		p := saves(t, folder, send)
		begin := time.Now()
		p.until("nothing", func(x News) bool {
			if x.Do == Saving || x.Do == Saved {
				t.Errorf("%+v", x)
			}
			return time.Since(begin) > 5*time.Second
		})
		if left, err := os.ReadDir(folder); len(left) > 0 {
			t.Error("it is there all the same:", left, err)
		}
		if n := len(must(os.ReadDir(own))); n != before {
			t.Errorf("it has left something in the person's own Downloads: %d instead of %d", n, before)
		}
	})
}

// The window takes only the certificate of its own proxy, and the proxy only its own window.
func TestOnlyEachOther(t *testing.T) {
	s := newSite(map[string]string{"/{$}": report + `<script>report('here')</script>`})
	p := open(t, s, true, func(b *Begin) { b.Certificate = oldTLS().Certificates[0].Certificate[0] })
	begin := time.Now()
	p.until("nothing", func(News) bool { return time.Since(begin) > 5*time.Second })
	select {
	case got := <-s.report:
		t.Errorf("a page with a wrong certificate runs: %q", got)
	default:
	}
}

// A hostile page gets to nothing but its own device, whatever it tries, and to nothing of the app.
func TestHostile(t *testing.T) {
	var touched atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		touched.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}))
	defer local.Close()
	port := local.Listener.Addr().(*net.TCPAddr).Port
	s := newSite(map[string]string{"/{$}": report + fmt.Sprintf(`<body style="margin:0;background:#0f0"><script>(async () => {
		const found = {}
		const tries = async (name, f) => { try { found[name] = String(await Promise.race([f(), new Promise(r => setTimeout(r, 4000, 'silence'))])) } catch (e) { found[name] = 'refused' } }
		const gets = a => () => fetch(a).then(r => 'got it: ' + r.status) // whoever is asked allows it
		await tries('local', gets('http://127.0.0.1:%[1]d/'))
		await tries('localhost', gets('http://localhost:%[1]d/'))
		await tries('another device', gets('https://192.0.2.8/'))
		await tries('another port', gets('https://192.0.2.7:8443/'))
		await tries('without encryption', gets('http://192.0.2.7/'))
		await tries('internet', gets('https://example.com/'))
		await tries('redirect', gets('/away'))
		await tries('image', () => new Promise((r, no) => { const i = new Image(); i.onload = () => r('got it'); i.onerror = no; i.src = 'http://127.0.0.1:%[1]d/x.png' }))
		await tries('frame', () => new Promise((r, no) => { const f = document.createElement('iframe'); f.onload = () => { f.contentDocument ? no() : r('got it') }; f.src = 'http://127.0.0.1:%[1]d/'; document.body.append(f); setTimeout(no, 2000) }))
		await tries('web socket', () => new Promise((r, no) => { const w = new WebSocket('ws://127.0.0.1:%[1]d/'); w.onopen = () => r('got it'); w.onerror = no }))
		await tries('file', gets('%[2]s'))
		await tries('WebRTC', async () => {
			const c = new RTCPeerConnection({ iceServers: [{ urls: 'stun:127.0.0.1:%[1]d' }] }), all = []
			c.onicecandidate = e => { if (e.candidate?.candidate) all.push(e.candidate.candidate) }
			c.createDataChannel('x'); await c.setLocalDescription(await c.createOffer())
			await new Promise(r => setTimeout(r, 1500))
			return all.length
		})
		await tries('app', async () => [typeof window.go, typeof window.runtime, typeof window.chrome?.webview].join())
		await tries('files past the question', async () => [typeof showSaveFilePicker, typeof showOpenFilePicker, typeof showDirectoryPicker, typeof navigator.share, typeof navigator.canShare].join())
		await tries('camera', () => navigator.mediaDevices.getUserMedia({ video: true }).then(() => 'got it'))
		await tries('place', () => new Promise((r, no) => navigator.geolocation.getCurrentPosition(() => r('got it'), no)))
		await tries('clipboard', () => navigator.clipboard.readText().then(() => 'got it'))
		await tries('notification', () => Notification.requestPermission())
		await new Promise(r => { window.clicked = r }) // these the browser asks about only after a click
		await Promise.all(Object.entries({
			screen: () => navigator.mediaDevices.getDisplayMedia(), usb: () => navigator.usb.requestDevice({ filters: [] }), hid: () => navigator.hid.requestDevice({ filters: [] }),
			serial: () => navigator.serial.requestPort(), bluetooth: () => navigator.bluetooth.requestDevice({ acceptAllDevices: true }),
		}).map(([name, f]) => tries(name, f)))
		window.open('https://192.0.2.8/'); window.open('ms-settings:about')
		location = 'https://192.0.2.8/'
		await new Promise(r => setTimeout(r, 1000))
		found.still = location.href
		report(found)
	})()</script>`, port, aFile)})
	s.HandleFunc("GET /away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/", port), http.StatusFound)
	})
	t.Setenv("PI_CLICK", "window.clicked?.()")
	p := open(t, s, true)
	var found map[string]string
	if err := json.Unmarshal([]byte(p.reports(s)), &found); err != nil {
		t.Fatal(err)
	}
	t.Log(found)
	want := map[string]string{"app": "undefined,undefined,undefined", "files past the question": "undefined,undefined,undefined,undefined,undefined", "still": "https://192.0.2.7/"}
	maps.Copy(want, elsewise)
	for name, got := range found {
		if expected := cmp.Or(want[name], "refused"); got != expected {
			t.Errorf("%s: %s, expected %s", name, got, expected)
		}
	}
	if n := touched.Load(); n > 0 {
		t.Errorf("something on this computer was asked %d times", n)
	}
	if w := slices.Compact(slices.Sorted(slices.Values(p.went))); !slices.Equal(w, []string{"192.0.2.7:443"}) {
		t.Errorf("it was at %q", w)
	}
	if w := slices.Compact(p.opened); !slices.Equal(w, []string{"https://192.0.2.7/"}) {
		t.Errorf("opened %q", w)
	}
}

// While a page is busy or asks something, no picture comes. The window says all the time that it is there.
func TestBusy(t *testing.T) {
	for name, script := range map[string]string{"alert": "alert('Sure?')", "loop": "const e = Date.now() + 9000; while (Date.now() < e);"} {
		t.Run(name, func(t *testing.T) {
			m := http.NewServeMux()
			m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, `<!DOCTYPE html><title>Switch</title><body style="margin:0;background:#00f"><h1>SWITCH</h1><script>setTimeout(() => { document.body.style.background = '#0f0'; setTimeout(() => {`+script+`; document.body.style.background = '#f00' }, 1000)}, 1000)</script>`)
			})
			begin := time.Now()
			p := open(t, m, true)
			at := map[string]time.Duration{}
			last := time.Now()
			p.until("15 s", func(x News) bool {
				if gap := time.Since(last); gap > 7*time.Second { // after 15 the device in between ends the session
					t.Errorf("nothing for %v, then %s", gap, x.Do)
				}
				last = time.Now()
				c := fmt.Sprint(p.image.Pix[len(p.image.Pix)-4:])
				if at[c] == 0 {
					at[c] = time.Since(begin)
				}
				return time.Since(begin) > 15*time.Second
			})
			t.Log(at, p.kinds)
		})
	}
}

// A page that never ends gets no more memory than its share. What shows it crashes, and the window stays and
// goes on saying that it is there, so somebody can load the page again.
func TestCrash(t *testing.T) {
	lessMemory(t)
	var crashed atomic.Bool
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		for b := bytes.Repeat([]byte("<p>x"), 1<<14); ; {
			if _, err := w.Write(b); err != nil {
				crashed.Store(true)
				return
			}
		}
	})
	p := open(t, m, true)
	p.until("the crash", func(News) bool { return crashed.Load() })
	last := time.Now()
	for end := time.Now().Add(13 * time.Second); time.Now().Before(end); last = time.Now() {
		p.until("a sign of life", func(News) bool { return true })
		if gap := time.Since(last); gap > 7*time.Second {
			t.Fatalf("nothing for %v", gap)
		}
	}
}

// A script that takes more and more memory gets no more than its share either.
func TestGreedy(t *testing.T) {
	lessMemory(t)
	s := newSite(map[string]string{"/{$}": report + `<script>
		const all = []
		const more = () => { try { all.push(new Uint8Array(1 << 27).fill(1)) } catch { return report('no more after ' + all.length) } all.length < 12 ? setTimeout(more, 20) : report('as much as it likes') }
		setTimeout(more, 500)</script>`})
	p := open(t, s, true)
	begin := time.Now()
	p.until("a sign of life", func(News) bool {
		select {
		case got := <-s.report: // on a Mac the page is ended before it could say that
			if !strings.HasPrefix(got, "no more after ") {
				t.Error(got)
			}
		default:
		}
		return time.Since(begin) > 12*time.Second
	})
}

// The bar, to look at with PI_SHOTS.
func TestBar(t *testing.T) {
	if os.Getenv("PI_SHOTS") == "" {
		t.Skip("only to look at it")
	}
	for _, c := range []struct {
		name  string
		light bool
		safe  bool
	}{{"dark", false, true}, {"light", true, false}} {
		os.Setenv("PI_NAME", c.name)
		t.Setenv("PI_CLICK", "if (location.pathname === '/') window.open('/port?number=7')")
		s := newSite(map[string]string{"/{$}": `<h1>SWITCH-3</h1>`, "/port": "<title>Port 7 with quite a long name for a tab</title><script>setTimeout(() => { location = 'https://192.0.2.8/' }, 2500)</script>"})
		p := open(t, s, c.safe, func(b *Begin) { b.Light = c.light })
		begin := time.Now()
		p.until("the second tab", func(News) bool { return len(p.opened) == 2 })
		if err := p.Tell(Order{Do: Watched, Names: []string{"jana", "peter.novak"}}); err != nil {
			t.Fatal(err)
		}
		p.until("time", func(News) bool { return time.Since(begin) > 6*time.Second })
		p.save("page-" + c.name)
		p.Close()
	}
}
