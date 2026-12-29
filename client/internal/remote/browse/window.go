//go:build windows || darwin

package browse

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/screen/tiles"
)

// This file is what the window does on every system. How it is made, and every protection around a page, is in
// window_windows.go and window_darwin.go.

//go:embed bar.html
var barPage string

// script runs in each page before its own scripts. A field that was one for a password stays dots, also if
// the page offers to show it, because everything that the window shows is recorded.
//
//go:embed dots.js
var script string

type window struct {
	Begin
	*pipe
	system          // the window itself, and its bar
	barHeight int32 // in real points
	tabs      []*tab
	front     *tab
	said      string // the sentence below the bar
	saidUntil time.Time
	watched   []string
	files     []saving
	todo      chan func()
	pictures  pictures
}

type tab struct {
	view
	title, address string
	crashed        bool // it shows nothing until somebody loads it again
}

// the is the only window of this process.
var the *window

// Main shows the window until it is closed or the app is gone. The app has started this process with a pipe
// at each end.
func Main() {
	runtime.LockOSThread() // the window and everything of the browser belong to this thread
	p := newPipe(os.Stdin, os.Stdout)
	b, err := hear[Begin](p)
	if err != nil {
		return
	}
	the = &window{Begin: b, pipe: p, todo: make(chan func(), 64)}
	if err := the.run(); err != nil {
		_ = p.say(News{Do: Failed, Detail: err.Error()})
	}
}

// listen takes the orders of the app. Without the app there is no window.
func (w *window) listen() {
	for {
		o, err := hear[Order](w.pipe)
		if err != nil {
			os.Exit(0)
		}
		w.later(func() {
			switch o.Do {
			case Watched:
				w.watched = o.Names
				w.update()
			case Whole:
				w.pictures.whole = true
			case Front:
				w.toTheFront()
			case Told:
				w.told(o.Number)
				w.notice(o.Notice)
			}
		})
	}
}

// tick comes twice a second.
func (w *window) tick() {
	if w.said != "" && time.Now().After(w.saidUntil) {
		w.notice("")
	}
	w.saved(false)
	w.picture()
}

// pressed is what somebody has done in the bar. Pages have no way here: only the bar may send messages.
func (w *window) pressed(what string) {
	word, rest, _ := strings.Cut(what, " ")
	n, _ := strconv.Atoi(rest)
	switch word {
	case "ready":
		w.update()
		if w.front == nil {
			if err := w.begin(); err != nil {
				w.fail(err)
			}
		}
	case "height":
		if w.barHeight = int32(n); n > 0 {
			w.layout()
		}
	case "back":
		w.front.back()
	case "reload":
		w.front.again()
	case "dismiss":
		w.notice("")
	case "end":
		w.end()
	case "tab":
		if n < len(w.tabs) {
			w.toFront(w.tabs[n])
		}
	case "close":
		if n < len(w.tabs) {
			w.closeTab(w.tabs[n])
		}
	}
}

// update tells the bar everything.
func (w *window) update() {
	type shown struct {
		Title string `json:"title"`
		Front bool   `json:"front"`
	}
	state := struct {
		Name    string            `json:"name"`
		Unsafe  string            `json:"unsafe"`
		Light   bool              `json:"light"`
		Words   map[string]string `json:"words"`
		Address string            `json:"address"`
		Back    bool              `json:"back"`
		Watched string            `json:"watched"`
		Notice  string            `json:"notice"`
		Tabs    []shown           `json:"tabs"`
		Ours    bool              `json:"ours"`
	}{w.Name, w.Unsafe, w.Light, w.Words, "", false, "", w.said, []shown{}, w.Ours}
	if w.front != nil {
		state.Address, state.Back = w.front.address, w.front.mayGoBack()
		if w.Ours { // it is only the way to our page
			state.Address = strings.Trim(strings.TrimPrefix(state.Address, "https:"), "/")
		}
	}
	if len(w.watched) > 0 {
		words := w.Words["watched"]
		if len(w.watched) > 1 {
			words = w.Words["watchedMany"]
		}
		state.Watched = strings.NewReplacer("{names}", strings.Join(w.watched, ", "), "{n}", strconv.Itoa(len(w.watched))).Replace(words)
	}
	for _, t := range w.tabs {
		state.Tabs = append(state.Tabs, shown{cmp.Or(t.title, t.address, w.Name), t == w.front})
	}
	b, _ := json.Marshal(state)
	w.showBar(string(b))
}

// notice shows one sentence below the bar for a while, or none.
func (w *window) notice(sentence string) {
	w.said, w.saidUntil = sentence, time.Now().Add(12*time.Second)
	w.update()
}

// begin opens the first tab. The recording begins before anything is asked from the device: with an empty
// picture of the same size.
func (w *window) begin() error {
	if err := w.send(tiles.New(w.area()), true); err != nil {
		return err
	}
	if w.Say {
		w.notice(w.Unsafe)
	}
	return w.newTab(func(t *tab) { t.open(w.Start) })
}

// moved: the tab shows this address now.
func (w *window) moved(t *tab, a string) {
	u, err := url.Parse(a)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	u.Fragment = ""
	if a = u.String(); a != t.address {
		_ = w.say(News{Do: Opened, Address: a[:min(len(a), 4000)]})
	}
	if t.address = a; t == w.front {
		w.update()
	}
}

func (w *window) toFront(t *tab) {
	before := w.front
	w.front = t
	w.layout()
	t.show(true)
	if before != nil && before != t {
		before.show(false)
		w.pictures.asked = 0 // a hidden one may never answer
	}
	w.focus()
	w.update()
}

func (w *window) closeTab(t *tab) {
	if len(w.tabs) == 1 {
		w.end()
		return
	}
	i := slices.Index(w.tabs, t)
	if i < 0 {
		return
	}
	w.tabs = slices.Delete(w.tabs, i, i+1)
	if t == w.front {
		w.toFront(w.tabs[max(i-1, 0)])
	}
	t.shut()
	w.update()
}

// proposed is where the browser would save a file. The page has chosen its name, and if the recording doesn't take
// that (reach.Saved), it is another one.
func proposed(path string) string {
	folder, name := filepath.Split(path)
	if files.CheckName(name) != nil {
		if name = "download" + filepath.Ext(name); files.CheckName(name) != nil {
			name = "download"
		}
	}
	return folder + name
}
