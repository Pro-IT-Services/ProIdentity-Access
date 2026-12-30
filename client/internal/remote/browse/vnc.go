package browse

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// Screen is what the window for VNC needs.
type Screen struct {
	Address string            // the one that was found. It only stands in the bar
	Files   fs.FS             // the app's pages. Of them the window gets only VNCPage and what lies in assets
	Words   map[string]string // on the page
	Light   bool
	Dial    func(context.Context) (net.Conn, error) // to VNC, once
	Open    func()                                  // VNC has taken the login. From now on the page shows something of it
	Over    func(refused bool)                      // when that has ended. refused: VNC doesn't take the login
}

// VNCPage is where our page lies.
const VNCPage = "src/remote/vnc.html"

// NewVNC is the proxy of a window that shows VNC. Its browser gets a page of ours and one web socket, which
// carries the bytes of VNC, and nothing else. What the server at the other end sends is read only in there.
func NewVNC(s Screen) (*Proxy, error) {
	place := net.JoinHostPort(s.Address, "443")
	p := &Proxy{encrypted: func(host string) bool { return host == place }}
	files := http.FileServerFS(s.Files)
	var once sync.Once
	refused, open := make(chan struct{}, 1), sync.OnceFunc(s.Open)
	p.answer = func(w http.ResponseWriter, r *http.Request, scheme, host string) {
		if scheme != "https" || host != place {
			panic(http.ErrAbortHandler) // as if nobody were there
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", noPermissions)
		switch at := r.Method + " " + path.Clean(r.URL.Path); {
		case at == "GET /":
			http.ServeFileFS(w, r, s.Files, VNCPage)
		case strings.HasPrefix(at, "GET /assets/"):
			files.ServeHTTP(w, r)
		case at == "GET /words":
			h.Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"words": s.Words, "light": s.Light})
		case at == "POST /refused":
			select {
			case refused <- struct{}{}:
			default:
			}
		case at == "POST /open":
			open()
		case at == "GET /vnc":
			first := false
			once.Do(func() { first = true })
			if !first { // the page was loaded once more, and the device in between carries only one connection
				http.Error(w, "", http.StatusGone)
				return
			}
			websocket.Server{Handler: func(c *websocket.Conn) {
				c.PayloadType = websocket.BinaryFrame
				carry(r.Context(), c, s.Dial)
				select {
				case <-refused:
					s.Over(true)
				case <-time.After(time.Second): // the page may just be saying it
					s.Over(false)
				}
			}}.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}
	return p, p.listen(s.Address)
}

// carry takes the bytes both ways until one side ends it.
func carry(ctx context.Context, c net.Conn, dial func(context.Context) (net.Conn, error)) {
	defer c.Close()
	to, err := dial(ctx)
	if err != nil {
		return
	}
	defer to.Close()
	go func() { _, _ = io.Copy(to, c); to.Close() }()
	_, _ = io.Copy(c, to)
}
