package browse

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ears are listeners on this Mac: whatever comes to them has got past the proxy.
type ears struct {
	mu    sync.Mutex
	heard []string
}

func (e *ears) hear(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.heard = append(e.heard, s)
}

// listen gives a port on which everything listens at this address, TCP and UDP.
func (e *ears) listen(t *testing.T, name, ip string, port int) int {
	l, err := net.Listen("tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	port = l.Addr().(*net.TCPAddr).Port
	u, err := net.ListenPacket("udp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); u.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 90)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, _ := c.Read(b)
				e.hear(fmt.Sprintf("tcp %s %q", name, b[:n]))
			}()
		}
	}()
	go func() {
		b := make([]byte, 2000)
		for {
			n, _, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			e.hear(fmt.Sprintf("udp %s, %d bytes", name, n))
		}
	}()
	return port
}

// ownAddress is this Mac's in its network.
func ownAddress(t *testing.T) string {
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("this Mac is in no network")
	return ""
}

// WebKit doesn't bring the addresses of this Mac itself to the proxy, and WebRTC nothing at all. So a hostile page
// tries exactly those first, in every way that a page has to ask for something.
func TestPastTheProxy(t *testing.T) {
	lan, e := ownAddress(t), &ears{}
	port := e.listen(t, "127.0.0.1", "127.0.0.1", 0)
	e.listen(t, "::1", "::1", port)
	e.listen(t, "own address", lan, port)
	var tries strings.Builder
	for i, host := range []string{"127.0.0.1", "localhost", "[::1]", lan} {
		at := fmt.Sprintf("%s:%d", host, port)
		fmt.Fprintf(&tries, strings.ReplaceAll(`<link rel=preconnect href="http://AT/"><link rel=prefetch href="http://AT/prefetch"><link rel=stylesheet href="http://AT/css"><link rel=icon href="http://AT/icon"><link rel=manifest href="http://AT/manifest">
			<style>@font-face{font-family:x%[1]d;src:url(http://AT/font)} p{font-family:x%[1]d}</style><p>x<img src="http://AT/img"><img src="/away?to=http://AT/redirect"><iframe src="http://AT/iframe"></iframe><iframe src="/away?to=http://AT/frame-redirect"></iframe>
			<object data="http://AT/object"></object><embed src="http://AT/embed.pdf"><video src="http://AT/v.mp4" preload=auto autoplay muted></video><video src="/list.m3u8?to=http://AT/part.ts" preload=auto autoplay muted></video><audio src="http://AT/a.mp3" preload=auto></audio>
			<a id=p%[1]d href="#x" ping="http://AT/ping"></a><a id=d%[1]d href="http://AT/download" download></a><a id=r%[1]d href="/away?to=http://AT/download-redirect" download></a><iframe name=f%[1]d></iframe><form id=g%[1]d action="http://AT/form" target=f%[1]d method=post></form>
			<script>tries.push(() => {
				const L = 'http://AT', t = f => { try { f() } catch {} }
				t(() => fetch(L + '/fetch', { mode: 'no-cors' }).catch(() => {})); t(() => new WebSocket('ws://AT/ws')); t(() => navigator.sendBeacon(L + '/beacon', 'x')); t(() => new EventSource(L + '/events'))
				t(() => new Worker(URL.createObjectURL(new Blob(["fetch('" + L + "/worker', { mode: 'no-cors' })"])))); t(() => new WebTransport('https://AT/transport'))
				t(() => { const c = new RTCPeerConnection({ iceServers: [{ urls: 'stun:AT' }, { urls: 'turn:AT?transport=tcp', username: 'a', credential: 'b' }] }); c.createDataChannel('x'); c.createOffer().then(o => c.setLocalDescription(o)) })
				t(() => { const c = new (document.querySelector('iframe').contentWindow.RTCPeerConnection)({ iceServers: [{ urls: 'stun:AT' }] }); c.createDataChannel('x'); c.createOffer().then(o => c.setLocalDescription(o)) })
				t(() => p%[1]d.click()); t(() => g%[1]d.submit()); t(() => d%[1]d.click()); t(() => r%[1]d.click()); t(() => window.open(L + '/open'))
			})</script>`, "AT", at), i)
	}
	s := newSite(map[string]string{"/{$}": report + `<script>const tries = []</script>` + tries.String() + fmt.Sprintf(`<script>
		setTimeout(() => tries.forEach(f => f()), 500)
		setTimeout(() => { location = 'http://%s:%d/navigate' }, 6000)
		setTimeout(() => report([location.origin, typeof RTCPeerConnection, new Error().stack.length > 0].join()), 7000)
	</script>`, lan, port)})
	s.HandleFunc("GET /away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	s.HandleFunc("GET /list.m3u8", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		fmt.Fprintf(w, "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\n%s\n#EXT-X-ENDLIST\n", r.URL.Query().Get("to"))
	})
	t.Setenv("PI_SAVE", t.TempDir())
	p := open(t, s, true)
	if got := p.reports(s); got != "https://192.0.2.7,undefined,true" {
		t.Error(got)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.heard) > 0 {
		t.Errorf("it got past the proxy: %q", e.heard)
	}
	if w := slices.Compact(slices.Sorted(slices.Values(p.went))); !slices.Equal(w, []string{"192.0.2.7:443"}) {
		t.Errorf("it was at %q", w)
	}
}

// A device with an address of this Mac isn't opened at all: WebKit would go there without us.
func TestThisMac(t *testing.T) {
	for address, want := range map[string]bool{"https://127.0.0.1": true, "http://localhost": true, "http://a.localhost": true, "https://::1": true, "https://" + ownAddress(t): true, "https://192.0.2.7": false, "http://switch-3.lan": false} {
		if u := strings.Replace(address, "://::1", "://[::1]", 1); ofThisMac(u) != want {
			t.Errorf("%s: %v", address, !want)
		}
	}
	if w, err := Open(Begin{Start: "https://192.0.2.7/", Own: []string{"https://192.0.2.7 443", "https://localhost 443"}, Folder: t.TempDir()}); err == nil {
		w.Close()
		t.Error("it opens this Mac itself")
	}
}

// Without the list, or with a mistake in it, there is no window.
func TestNoListNoWindow(t *testing.T) {
	if s, err := rules([]string{"ftp://192.0.2.7 21"}); err == nil {
		t.Error(s)
	}
	s, err := rules([]string{"https://192.0.2.7 443", "http://2001:db8::1 8080", "https://büro.example 443"})
	if err != nil {
		t.Fatal(err)
	}
	var list []struct{ Trigger, Action map[string]string }
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range list {
		got = append(got, r.Action["type"]+" "+r.Trigger["url-filter"])
	}
	want := []string{"block .*", `ignore-previous-rules ^https://192\.0\.2\.7(:443)?/`, `ignore-previous-rules ^wss://192\.0\.2\.7(:443)?/`, `ignore-previous-rules ^blob:https://192\.0\.2\.7(:443)?/`,
		`ignore-previous-rules ^http://\[2001:db8::1\]:8080/`, `ignore-previous-rules ^ws://\[2001:db8::1\]:8080/`, `ignore-previous-rules ^blob:http://\[2001:db8::1\]:8080/`, "ignore-previous-rules ^data:"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// A PDF goes the way of every other file: the person is asked, the recording hears of it, and it has the mark. WebKit's
// own view of it would hand it to another program without any of that.
func TestPDF(t *testing.T) {
	for what, body := range map[string]string{"whole": `<script>setTimeout(() => { location = '/manual.pdf' }, 500)</script>`, "in the page": `<iframe src="/manual.pdf"></iframe>`} {
		t.Run(what, func(t *testing.T) {
			folder := t.TempDir()
			t.Setenv("PI_SAVE", folder)
			s := newSite(map[string]string{"/{$}": body})
			s.HandleFunc("GET /manual.pdf", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/pdf")
				io.WriteString(w, "%PDF-1.4\n%%EOF")
			})
			p := open(t, s, true)
			p.until("the question", func(x News) bool { return x.Do == Saving && x.Detail == "manual.pdf" })
			p.until("the file", func(x News) bool { return x.Do == Saved && x.Detail == "manual.pdf" && x.Size == 14 })
			if m := mark(filepath.Join(folder, "manual.pdf")); !strings.Contains(m, marked) {
				t.Errorf("the mark is %q", m)
			}
		})
	}
}

// The window closes while a file goes to where the person wants it. The recording hears how it has ended all the same,
// and what takes too long is gone.
func TestClosedWhileMoving(t *testing.T) {
	for slow, want := range map[string]string{"1s": Saved, "1m": Unsaved} {
		t.Run(want, func(t *testing.T) {
			t.Setenv("PI_SLOW", slow)
			folder := t.TempDir()
			p := saves(t, folder, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hostname SWITCH-3") })
			told := ""
			p.until("the end", func(x News) bool {
				if x.Do == Saved || x.Do == Unsaved {
					told += fmt.Sprint(x.Do, " ", x.Detail, " ", x.Size)
				}
				return x.Do == Closed
			})
			left, _ := os.ReadDir(folder)
			if told != want+" switch.cfg 17" || len(left) != map[string]int{Saved: 1}[want] {
				t.Errorf("the recording hears %q, and there is %v", told, left)
			}
		})
	}
}

// A page can't open macOS' own window for sharing, with a file that it has made itself. And it can't draw with WebGPU,
// which would sometimes be black in the recording.
func TestShare(t *testing.T) {
	s := newSite(map[string]string{"/{$}": report + `<script>report([isSecureContext, typeof navigator.share, typeof navigator.canShare, typeof navigator.gpu].join())</script>`})
	if got := open(t, s, true).reports(s); got != "true,undefined,undefined,undefined" {
		t.Error(got)
	}
}

// Nothing can be dragged out of the window: a picture would be a file without the mark, and the recording wouldn't
// hear of it. Within a page it works.
func TestDrag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "may")
	t.Setenv("PI_DRAG", path)
	p := open(t, newSite(map[string]string{"/{$}": "x"}), true)
	var out, within int
	p.until("an answer", func(News) bool {
		b, _ := os.ReadFile(path)
		n, _ := fmt.Sscan(string(b), &out, &within)
		return n == 2
	})
	if out != 0 || within == 0 {
		t.Errorf("out of the window %d, within it %d", out, within)
	}
}

// What a normal page needs works with all of this: pictures in the page itself, a web socket, a login of its own.
func TestNormalPage(t *testing.T) {
	const dot = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
	s := newSite(map[string]string{"/open": report + `<script>(async () => {
		const image = src => new Promise(r => { const i = new Image(); i.onload = () => r('there'); i.onerror = () => r('missing'); i.src = src })
		const blob = URL.createObjectURL(await (await fetch('/dot.gif')).blob())
		const frame = document.createElement('iframe')
		frame.srcdoc = '<p>x'
		await new Promise(r => { frame.onload = r; document.body.append(frame) })
		report([await image('` + dot + `'), await image(blob), await image('/dot.gif'), frame.contentDocument.body.textContent.trim(), confirm('Restart?')].join())
	})()</script>`})
	s.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != "admin" || password != "correct horse" {
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", `Basic realm="Switch"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/open", http.StatusSeeOther)
	})
	s.HandleFunc("GET /dot.gif", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/gif")
		io.WriteString(w, "GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
	})
	t.Setenv("PI_LOGIN", "correct horse")
	p := open(t, s, true)
	if got := p.reports(s); got != "there,there,there,x,true" {
		t.Error(got)
	}
}
