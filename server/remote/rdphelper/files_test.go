package rdphelper

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proidentity/remote/files"
	"proidentity/remote/text"
)

// The whole way of a copy is in agent/rdp/files_test.go. Here is what a hacked Windows gets from the app itself, also where
// no agent of ours stands in between: files only after the person has pasted them, and nothing beside them.
func TestHackedWindows(t *testing.T) {
	in, out := io.Pipe()
	c := NewClipboard(New(out, strings.NewReader(""), nil), true, false)
	defer c.Close()
	r := bufio.NewReader(in)
	hears := func(want ...string) {
		t.Helper()
		for _, w := range want {
			if l, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(l, w) {
				t.Errorf("%.80q %v, not %q", l, err, w)
			}
		}
	}
	says := func(e ...Event) {
		t.Helper()
		for _, e := range e {
			if err := c.Handle(e); err != nil {
				t.Error(err)
			}
		}
	}
	says(Event{Is: Want, Number: 1, Size: 10}, Event{Is: Taken}, Event{Is: Large, Number: 2})
	hears("refuse 1", "refuse 2")

	folder := t.TempDir()
	if err := errors.Join(os.WriteFile(filepath.Join(folder, "a.txt"), []byte("hello"), 0o600), os.WriteFile(filepath.Join(folder, "secret.txt"), []byte("secret"), 0o600)); err != nil {
		t.Fatal(err)
	}
	from, err := files.Choose([]string{filepath.Join(folder, "a.txt")})
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	var ready files.Progress
	done := make(chan error, 1)
	go func() {
		_, err := c.Put(t.Context(), files.Copy{Tell: func(p files.Progress) {
			if p.Ready {
				ready = p
			}
		}}, files.Put{}, from)
		done <- err
	}()
	hears("offer ")
	says(Event{Is: Offered}, Event{Is: Want, Number: 3, Size: 10}) // it hasn't read the list
	hears("refuse 3")
	time.Sleep(readyTime + 100*time.Millisecond) // nobody has pasted it yet
	says(Event{Is: Taken}, Event{Is: Want, Number: 4, File: 1, Size: 10}, Event{Is: Want, Number: 5, At: 2, Size: 10}, Event{Is: Large, Number: 6}, Event{Is: Want, Number: 7, Size: 2},
		Event{Is: Want, Number: 8, Size: 2}, Event{Is: Want, Number: 9, At: 2, Size: 1 << 31}, Event{Is: Want, Number: 10, Size: 5}, Event{Is: Over})
	hears("refuse 4", "refuse 5", "bytes 6 BQAAAAAAAAA=", "bytes 7 aGU=", "refuse 8", "bytes 9 bGxv", "refuse 10")
	if err := <-done; err != nil || !ready.Ready || ready.Of != 1 {
		t.Error(err, ready)
	}
	says(Event{Is: Want, Number: 11, Size: 5})
	hears("refuse 11")
	if err := c.Get(t.Context(), files.Copy{}, nil, nil); err == nil {
		t.Error("files from there without the right")
	}
}

// What stands in a list of a hacked Windows is refused, or left out and counted.
func TestList(t *testing.T) {
	list := func(all ...files.Item) []byte {
		b, err := files.List(all)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	folder, file := files.Item{Path: "x", Folder: true}, func(p string) files.Item { return files.Item{Path: p, Size: 3} }
	l, err := files.ReadList(list(folder, file("x/a.txt"), file("x/desktop.ini"), files.Item{Path: "x/CON", Folder: true}, file("x/CON/b.txt"), file("x/c.txt"), file("d.txt"), file("D.TXT"), file("e.lnk")))
	if err != nil || l.Files != 4 || l.Bytes != 9 || l.Left != 5 || !slices.Equal(l.Names, []string{"x", "d.txt"}) || l.Items[5].Path != "x/c.txt" {
		t.Errorf("%+v %v", l, err)
	}
	if _, err := l.File(2); err == nil {
		t.Error("a file that was left out")
	}
	// Written anew it is the same, without the names of these.
	again, err := files.ReadList(list(l.Items...))
	if err != nil || again.Left != l.Left || !slices.Equal(again.Items, l.Items) {
		t.Errorf("%+v %v", again, err)
	}
	unsaid := list(file("a"))
	unsaid[4] &^= 0x40
	var many []files.Item
	for range files.MaxFiles + 1 {
		many = append(many, file("a"))
	}
	for name, b := range map[string][]byte{
		"nothing": {}, "half": list(file("a"))[:300], "more than it says": append(list(file("a")), make([]byte, 592)...), "no files": list(), "out of the folder": list(file("../a")), "from a disk": list(file("C:/a")),
		"another computer": list(file("//srv/a")), "no name": list(file("")), "without its folder": list(file("x/a")), "a file as a folder": list(file("x"), file("x/a")),
		"too many": list(many...), "larger than anything": list(files.Item{Path: "a", Size: 1 << 63}), "without a size": unsaid,
	} {
		if l, err := files.ReadList(b); err == nil {
			t.Errorf("%s: %+v", name, l)
		}
	}
	if _, err := files.List([]files.Item{{Path: strings.Repeat("a", 250) + "/" + strings.Repeat("b", 20)}}); err == nil {
		t.Error("a path that doesn't fit")
	}
}

// A hacked Windows, without an agent of ours in between, gives something else than the app has asked for. Nothing of it
// stays here, and the app never takes more than was announced.
func TestHackedWindowsGives(t *testing.T) {
	list, err := files.List([]files.Item{{Path: "a.txt", Size: 5}, {Path: "b.txt", Size: 5}})
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct {
		gives []Event // to the first question for a piece, and then the second one
		ok    bool
	}{
		"both files":              {[]Event{{Is: Bytes, Number: 1, Data: []byte("hello")}, {Is: Bytes, Number: 2, Data: []byte("world")}}, true},
		"more than it has said":   {[]Event{{Is: Bytes, Number: 1, Data: []byte("hello!")}}, false},
		"a piece under no number": {[]Event{{Is: Bytes, Number: 7, Data: []byte("hello")}}, false},
		"the first piece twice":   {[]Event{{Is: Bytes, Number: 1, Data: []byte("hello")}, {Is: Bytes, Number: 1, Data: []byte("hello")}}, false},
		"nothing at all":          {[]Event{{Is: Bytes, Number: 1}}, false},
		"another list meanwhile":  {[]Event{{Is: List, Data: list}}, false},
		"it asks for a file here": {[]Event{{Is: Want, Number: 9, Size: 5}, {Is: Refuse, Number: 1}}, false},
	} {
		in, out := io.Pipe()
		c := NewClipboard(New(out, strings.NewReader(""), nil), true, true)
		go func() {
			for r := bufio.NewReader(in); ; {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(l, "list") {
					_ = c.Handle(Event{Is: List, Data: list})
				} else if strings.HasPrefix(l, "want") {
					for len(x.gives) > 0 {
						e := x.gives[0]
						x.gives = x.gives[1:]
						if _ = c.Handle(e); e.Is != Want {
							break
						}
					}
				} else if strings.HasPrefix(l, "bytes") {
					t.Errorf("%s: it gets %q", name, l)
				}
			}
		}()
		_ = c.Handle(Event{Is: Files})
		here := t.TempDir()
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		err := c.Get(ctx, files.Copy{}, nil, func(files.Offer, []string) (files.Place, error) { return files.Arrive(here, text.ID{1}) })
		stop()
		if (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
		if there, _ := os.ReadDir(here); (len(there) == 2) != x.ok {
			t.Errorf("%s: here is %v", name, there)
		}
		c.Close()
		in.Close()
	}
}
