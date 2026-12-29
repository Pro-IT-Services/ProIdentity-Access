// Package browse is the window for the web page of a device without a program of ours. It is a process of
// its own: this program with a hidden word (Word), in a job that ends with the app. It has no keys and no
// sign-in, and everything that its browser wants goes through the proxy of the app, which knows only this
// one device. App and window talk over a pipe, one line of JSON for each message.
package browse

import (
	"bufio"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"proidentity/remote/screen"
)

// Word is the first argument of the process that shows the window.
const Word = "page-window"

// Begin is the first line for the window.
type Begin struct {
	Start string `json:"start"` // the address
	// Own are the places that belong to the device (Place). The proxy lets nothing else through anyway.
	// With this the window can say so when a link leads away.
	Own            []string `json:"own"`
	Proxy          string   `json:"proxy"` // 127.0.0.1 and a port, for this window only
	User, Password string
	Certificate    []byte `json:"certificate"` // of the proxy: the only one that the window accepts
	Folder         string `json:"folder"`      // for the browser. It is deleted with the window

	// Checks: perhaps a scanner has to look at files that somebody saves. The browser writes them into Folder, as PartName, and the app brings them to their place.
	Checks bool `json:"checks"`

	Name   string            `json:"name"`
	Unsafe string            `json:"unsafe"` // one sentence, if the page isn't encrypted, or only in an old way
	Say    bool              `json:"say"`    // that sentence stands below the bar at the beginning
	Ours   bool              `json:"ours"`   // the page is one of ours, so there is nothing to go back to or to load again
	Light  bool              `json:"light"`  // colours around the page
	Words  map[string]string `json:"words"`  // around the page, in the person's language
}

// Order goes to the window, News comes from it.
type Order struct {
	Do     string   `json:"do"`
	Names  []string `json:"names,omitempty"`  // with Watched
	Number int      `json:"number,omitempty"` // with Told: this file is done
	Notice string   `json:"notice,omitempty"` // with Told: one sentence below the bar
}

type News struct {
	Do      string          `json:"do"`
	Picture *screen.Picture `json:"picture,omitempty"`
	Address string          `json:"address,omitempty"` // with Opened, also what was typed into a form. Nobody else gets that
	Detail  string          `json:"detail,omitempty"`  // with Failed, and with a file its name
	Size    uint64          `json:"size,omitempty"`    // of a file: so much has come
	Number  int             `json:"number,omitempty"`  // with Arrived, 1, 2, 3 ...
	Path    string          `json:"path,omitempty"`    // with Arrived: where the person wants it
}

const (
	Watched = "watched" // these people see the page now
	Whole   = "whole"   // the next picture has to be a whole one
	Front   = "front"   // the person looks for the window
	Told    = "told"    // what has become of a file, or that it is being checked

	Picture = "picture"
	Same    = "same"   // it still shows the last picture
	Opened  = "opened" // a page, in one of the tabs
	Closed  = "closed" // the person has closed the window
	Failed  = "failed" // it can't be shown

	// A file of a page that the person saves: it begins, it is there, or it was broken off.
	Saving  = "saving"
	Saved   = "saved"
	Unsaved = "unsaved"
	// Arrived: with Begin.Checks all of it is there, and now the app has it checked. It says itself how that ends (Told).
	Arrived = "arrived"
)

// PartName is where a file lies in the folder of its window until it has been checked.
func PartName(number int) string { return strconv.Itoa(number) + ".part" }

// maxLine is more than a picture needs (tiles.MaxPart, in base64).
const maxLine = 256 << 10

// pipe is one end of the way between the two.
type pipe struct {
	mu  sync.Mutex
	out io.Writer
	in  *bufio.Scanner
}

func newPipe(in io.Reader, out io.Writer) *pipe {
	s := bufio.NewScanner(in)
	s.Buffer(nil, maxLine)
	return &pipe{out: out, in: s}
}

func (p *pipe) say(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err = p.out.Write(append(b, '\n'))
	return err
}

func hear[T any](p *pipe) (v T, err error) {
	if !p.in.Scan() {
		if err = p.in.Err(); err == nil {
			err = io.EOF
		}
		return v, err
	}
	return v, json.Unmarshal(p.in.Bytes(), &v)
}

// Place is where an address leads: how, to whom and to which port.
func Place(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + " " + port
}

// ofDevice says whether something can be saved from there: only from a page of the device, and never from what a page has made up itself.
func (b Begin) ofDevice(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && b.own(address)
}

// own says whether the window may go there. An empty page is one that the device's own page fills.
func (b Begin) own(address string) bool {
	if address == "about:blank" {
		return true
	}
	u, err := url.Parse(strings.TrimPrefix(address, "blob:"))
	return err == nil && slices.Contains(b.Own, Place(u))
}
