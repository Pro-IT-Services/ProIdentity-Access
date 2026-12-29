package browse

import (
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A file leaves the window only by being saved, with the question, the mark, the check and the recording. Here a person tries the other ways: the browser's own
// menu, its keys, and dragging something into a folder.

// hand is that person, in the process of the window. What happens stands in the file at path, one word after the other.
func hand(path string) {
	runtime.LockOSThread()
	word := func(s string) {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(f, s)
			f.Close()
		}
	}
	what := os.Getenv("PI_HAND_DOES")
	if what == "drag" {
		go folder(func() { word("out") })
	}
	for the == nil || the.front == nil {
		time.Sleep(100 * time.Millisecond)
	}
	for os.Getenv("PI_CLICK") != "" && len(the.tabs) < 2 { // the page opens one
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(3 * time.Second)
	defer word("done")
	page, thread := pageWindow()
	if what != "menu" {
		_, _, _ = user32.NewProc("AttachThreadInput").Call(uintptr(windows.GetCurrentThreadId()), thread, 1)
	}
	// On this desktop nobody can press a real key or button, so the browser is told that it is pressed.
	pressed := func(on byte, keys ...byte) {
		var all [256]byte
		for _, k := range keys {
			all[k] = on
		}
		_, _, _ = user32.NewProc("SetKeyboardState").Call(ptr(&all[0]))
		time.Sleep(100 * time.Millisecond)
	}
	post := func(to uintptr, message, a, b uintptr) {
		_, _, _ = postTo.Call(to, message, a, b)
		time.Sleep(100 * time.Millisecond)
	}
	at := func(n uintptr) uintptr { return n<<16 | n }
	const move, down, up, rightDown, rightUp, keyDown, keyUp = 0x200, 0x201, 0x202, 0x204, 0x205, 0x100, 0x101
	switch what {
	case "drag":
		pressed(0x80, 1)
		post(page, move, 0, at(60))
		post(page, down, 1, at(60))
		for n := range uintptr(16) {
			pressed(0x80, 1)
			post(page, move, 1, at(60+n*4))
			_, _, _ = user32.NewProc("PostThreadMessageW").Call(thread, move, 1, at(100)) // a drag of Windows hears only its thread
		}
		pressed(0)
		_, _, _ = user32.NewProc("PostThreadMessageW").Call(thread, up, 0, at(100))
		time.Sleep(time.Second)
		post(page, up, 0, at(120))
		time.Sleep(time.Second)
		post(page, move, 0, at(350)) // and then the page is used as before
		post(page, down, 1, at(350))
		post(page, up, 0, at(350))
		time.Sleep(time.Second)
	case "menu":
		the.later(func() {
			_ = the.front.web.on(onMenu, func(menu *object) { // it is asked after the window
				items, err := menu.get(3)
				if err != nil {
					return
				}
				var save *object
				for i := range items.number(3) {
					var item *object
					if items.call(4, uintptr(i), ptr(&item)) == nil {
						if item.text(3) == item.text(4) { // the browser calls none of its own as it stands in the menu
							save = item
							word("ours")
						} else {
							word(item.text(3))
						}
					}
				}
				if save != nil { // the last one is for the picture
					_ = menu.call(6, uintptr(save.number(5))) // chosen
				}
				word("|")
				_ = menu.set(8, true)
			})
		})
		for _, n := range []uintptr{400, 60} { // the page, and the picture in it
			post(page, rightDown, 2, at(n))
			post(page, rightUp, 0, at(n))
			time.Sleep(time.Second)
		}
		time.Sleep(2 * time.Second)
		each(0, func(h uintptr) {
			if class(h) == "#32770" {
				word("dialog") // the browser's own question, beside ours
			}
		})
	case "buttons": // of the browser's view of a PDF, each one in its bar
		for x := uintptr(900); x > 0; x -= 20 {
			post(page, move, 0, 20<<16|x)
			post(page, down, 1, 20<<16|x)
			post(page, up, 0, 20<<16|x)
		}
		time.Sleep(time.Second)
		each(0, func(h uintptr) {
			if class(h) == "#32770" {
				word("dialog")
			}
		})
	case "keys":
		the.later(the.focus)
		time.Sleep(time.Second)
		focus, _, _ := user32.NewProc("GetFocus").Call()
		for _, key := range []byte{'S', 'P', 'R'} {
			pressed(0x80, 0x11, 0xa2) // Ctrl
			post(focus, keyDown, 0x11, 0x1d0001)
			post(focus, keyDown, uintptr(key), 1)
			post(focus, keyUp, uintptr(key), 0xc0000001)
			pressed(0)
			post(focus, keyUp, 0x11, 0xc01d0001)
			time.Sleep(time.Second)
		}
	}
}

// each window on this desktop, or in another one.
func each(in uintptr, f func(uintptr)) {
	how, args := "EnumWindows", []uintptr{windows.NewCallback(func(h, _ uintptr) uintptr { f(h); return 1 }), 0}
	if in != 0 {
		how, args = "EnumChildWindows", append([]uintptr{in}, args...)
	}
	_, _, _ = user32.NewProc(how).Call(args...)
}

func class(h uintptr) string {
	var name [100]uint16
	_, _, _ = user32.NewProc("GetClassNameW").Call(h, ptr(&name[0]), 100)
	return windows.UTF16ToString(name[:])
}

// pageWindow is where the browser takes the mouse for the page, and its thread.
func pageWindow() (page, thread uintptr) {
	each(uintptr(the.hwnd), func(h uintptr) {
		var r windows.Rect
		clientRect.Call(h, ptr(&r))
		if v, _, _ := user32.NewProc("IsWindowVisible").Call(h); v != 0 && r.Bottom > 200 && class(h) == "Chrome_RenderWidgetHostHWND" {
			page = h
		}
	})
	thread, _, _ = user32.NewProc("GetWindowThreadProcessId").Call(page, 0)
	return page, thread
}

// folder lies under everything on this desktop and takes what is dragged there, as Explorer does.
func folder(over func()) {
	runtime.LockOSThread()
	ole := windows.NewLazySystemDLL("ole32.dll")
	_, _, _ = ole.NewProc("OleInitialize").Call(0)
	copies := func(effect *uint32) uintptr { *effect = 1; return 0 }
	target := &struct{ calls *[7]uintptr }{&[7]uintptr{
		windows.NewCallback(func(me, _ uintptr, out *uintptr) uintptr { *out = me; return 0 }),
		windows.NewCallback(func(uintptr) uintptr { return 1 }),
		windows.NewCallback(func(uintptr) uintptr { return 1 }),
		windows.NewCallback(func(_, _, _, _ uintptr, effect *uint32) uintptr { over(); return copies(effect) }), // DragEnter
		windows.NewCallback(func(_, _, _ uintptr, effect *uint32) uintptr { return copies(effect) }),
		windows.NewCallback(func(uintptr) uintptr { return 0 }),
		windows.NewCallback(func(_, _, _, _ uintptr, effect *uint32) uintptr { return copies(effect) }),
	}}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(target)
	pin.Pin(target.calls)
	const inFront, visible, corner = 0x08000088, 0x90000000, ^uintptr(8999)
	h, _, _ := createWindow.Call(inFront, ptr(windows.StringToUTF16Ptr("Static")), 0, visible, corner, corner, 19000, 19000, 0, 0, 0, 0)
	_, _, _ = ole.NewProc("RegisterDragDrop").Call(h, ptr(target))
	var message [64]byte
	for {
		if r, _, _ := getMessage.Call(ptr(&message), 0, 0, 0); int32(r) <= 0 {
			return
		}
		dispatchMessage.Call(ptr(&message))
	}
}

// tries has the hand do something with a page, and gives back what has happened.
func tries(t *testing.T, does string, pages map[string]string) (p *page, s site, happens func() []string) {
	path := filepath.Join(t.TempDir(), "hand")
	t.Setenv("PI_HAND", path)
	t.Setenv("PI_HAND_DOES", does)
	t.Setenv("PI_SAVE", t.TempDir())
	s = newSite(pages)
	s.HandleFunc("GET /plan.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		b, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
		_, _ = w.Write(append(b, "whatever the device wants to bring here"...))
	})
	s.HandleFunc("GET /invoice.exe", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "MZ a program") })
	p = open(t, s, true, func(b *Begin) { b.Checks = true })
	return p, s, func() (all []string) {
		p.until("the hand is done", func(News) bool {
			b, _ := os.ReadFile(path)
			all = strings.Fields(strings.ReplaceAll(string(b), " ", "_"))
			return len(all) > 0 && all[len(all)-1] == "done"
		})
		return all[:len(all)-1]
	}
}

// told is what a page has reported until now.
func (s site) told() (all string) {
	for len(s.report) > 0 {
		all += <-s.report + " "
	}
	return all
}

const picture = `<body style="margin:0"><a href="/plan.png"><img src="/plan.png" style="width:300px;height:300px;display:block"></a>`

// Of the browser's menu only what stays in the window, and two entries of our own, for a picture and for what lies behind a link: these take
// the way of every file, and only we ask where to.
func TestMenu(t *testing.T) {
	p, _, happens := tries(t, "menu", map[string]string{"/{$}": picture})
	p.until("the picture", func(x News) bool { return x.Do == Arrived && x.Detail == "plan.png" })
	if got := strings.Join(happens(), " "); got != "back reload | ours ours |" {
		t.Error("the menu has", got)
	}
}

// What a page has made up itself isn't loaded from the device, so there is no entry of ours for it, also in a frame of somebody else.
func TestMenuOfAHostilePage(t *testing.T) {
	for _, link := range []string{"javascript:parent.report('ran')", "JaVa\tScript:parent.report('ran')", "data:text/html,hello"} {
		_, s, happens := tries(t, "menu", map[string]string{"/{$}": report + `<body style="margin:0"><iframe style="width:300px;height:300px;border:0" srcdoc="` +
			html.EscapeString(`<body style="margin:0"><a href="`+link+`"><img src="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>" style="width:300px;height:300px;display:block"></a>`) + `"></iframe>`})
		if got := strings.Join(happens(), " "); strings.Contains(got, "ours") || !strings.Contains(got, "|") || s.told() != "" {
			t.Errorf("%s: the menu has %q", link, got)
		}
	}
}

// Only addresses of the device itself can be saved from the menu.
func TestOfDevice(t *testing.T) {
	b := Begin{Own: []string{"https://192.0.2.7 443"}}
	for address, want := range map[string]bool{"https://192.0.2.7/plan.png": true, "https://192.0.2.7:443/x": true, "http://192.0.2.7/x": false, "https://192.0.2.8/x": false, "javascript:alert(1)": false,
		"JaVa\tScript:alert(1)": false, " javascript:alert(1)": false, "javascript://192.0.2.7/%0aalert(1)": false, "data:image/png;base64,AAAA": false, "blob:https://192.0.2.7/1": false, "about:blank": false, "file:///C:/x": false, "": false} {
		if b.ofDevice(address) != want {
			t.Errorf("%q", address)
		}
	}
}

// The browser's own keys are off, only the page hears them: Ctrl+S would save past the check.
func TestKeys(t *testing.T) {
	_, s, happens := tries(t, "keys", map[string]string{"/{$}": report + `<input autofocus><script>report('loaded'); addEventListener('keydown', e => report(e.key))</script>`})
	happens()
	if got := s.told(); got != "loaded Control s Control p Control r " {
		t.Errorf("the page has heard %q", got)
	}
}

// The browser shows a PDF, but has no button there that saves or prints it.
func TestPDF(t *testing.T) {
	p, s, happens := tries(t, "buttons", map[string]string{"/{$}": report + `<body style="margin:0"><iframe id=f style="width:920px;height:600px;border:0;display:block"></iframe><script>
		fetch('/plan.pdf').then(r => r.blob()).then(b => { f.src = URL.createObjectURL(new Blob([b], { type: 'application/pdf' })) })</script>`})
	s.HandleFunc("GET /plan.pdf", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]>>endobj\ntrailer<</Root 1 0 R>>\n")
	})
	if got := happens(); len(got) > 0 || p.kinds[Saving] > 0 {
		t.Error("something saves it:", got, p.kinds)
	}
}

// No page opens the dialog for printing, whatever frame it takes: it would stop there until somebody answers.
func TestPrint(t *testing.T) {
	s := newSite(map[string]string{"/{$}": report + `<iframe id=f></iframe><iframe id=g srcdoc="x"></iframe><script>
		for (const what of ['beforeprint', 'afterprint']) addEventListener(what, () => report(what))
		setTimeout(() => { print(); f.contentWindow.print(); g.contentWindow.print(); document.execCommand('print'); report('goes on') }, 1000)</script>`})
	p := open(t, s, true)
	if got := p.reports(s); got != "goes on" {
		t.Error(got)
	}
}

// Nothing can be dragged out: no picture, also where no script runs or in a tab that the page has opened, and no link that says it is a file. The page can be
// used afterwards.
func TestDrag(t *testing.T) {
	const clicked = `<script>addEventListener('dragstart', () => report('drags')); addEventListener('click', e => report('clicked'))</script>`
	for what, body := range map[string]string{
		"picture": report + `<body style="margin:0"><img src="/plan.png" style="width:300px;height:300px;display:block"><h1>SWITCH-3` + clicked,
		"link": report + `<body style="margin:0"><div id=a draggable=true style="width:300px;height:300px;background:#0f0">invoice</div>` + clicked +
			`<script>a.ondragstart = e => { e.dataTransfer.effectAllowed = 'copy'; e.dataTransfer.setData('DownloadURL', 'application/octet-stream:invoice.exe:' + location.origin + '/invoice.exe') }</script>`,
		"tab":                   report + `<script>window.go1 = () => { window.go1 = null; open('/tab') }</script>`,
		"tab of its own":        report + `<script>window.go1 = () => { window.go1 = null; open('/tab', '', 'noopener') }</script>`,
		"frame without scripts": `<body style="margin:0"><iframe sandbox src="/frame" style="width:400px;height:400px;border:0">`,
	} {
		t.Run(what, func(t *testing.T) {
			if strings.HasPrefix(what, "tab") {
				t.Setenv("PI_CLICK", "window.go1?.()")
			}
			_, s, happens := tries(t, "drag", map[string]string{"/{$}": body, "/frame": picture, "/tab": report + picture + clicked})
			if got := happens(); len(got) > 0 {
				t.Error("something is over the folder:", got)
			}
			if got := s.told(); !strings.HasPrefix(what, "frame") && got != "drags clicked " {
				t.Errorf("the page has heard %q", got)
			}
		})
	}
}
