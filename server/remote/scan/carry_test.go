package scan_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/scan"
	"proidentity/remote/scan/fakescanner"
	"proidentity/remote/text"
	"proidentity/remote/way/waytest"
)

// carries is an app with one copy, and what comes back to it.
type carries struct {
	scan.Carrier
	mu   sync.Mutex
	copy *scan.Copy
	now  []scan.Now
}

func (c *carries) of(s string) scan.Verdict {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.copy.Of(sum(s), uint64(len(s)))
}

func (c *carries) begin(ctx context.Context) {
	c.copy = aCopy()
	c.Tell = func(n scan.Now) { c.mu.Lock(); defer c.mu.Unlock(); c.now = append(c.now, n) }
	c.Begin(ctx, c.copy.Random, func(b []byte) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		s, err := scan.Unpack(b)
		if err != nil {
			return err
		}
		return c.copy.Take(s)
	}, func(s text.Hash, size uint64) (scan.Verdict, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.copy.Known(s, size)
	})
}

func whole(name, body string) scan.Carried {
	return scan.Carried{Name: name, Size: uint64(len(body)), Whole: true, Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(body))), nil }}
}

func aScanner() *fakescanner.Scanner {
	return &fakescanner.Scanner{MainKey: main, Keys: scanner, Key: vectors.Key("scanner")}
}

func TestCarrier(t *testing.T) {
	s, c := aScanner(), &carries{}
	big := string(bytes.Repeat([]byte("0123456789abcdef"), 1<<19)) // 8 MB, more than may be on its way
	s.Threat, s.Password = map[string]string{"virus": "Eicar-Test-Signature"}, map[string]string{"locked": "open sesame", "nobody knows": "x"}
	c.Link = s.Link(waytest.New(t))
	asked := map[string]int{}
	c.Secret = func(_ context.Context, name string, left uint32) string {
		c.mu.Lock()
		defer c.mu.Unlock()
		if asked[name]++; name == "archive.zip" && left == 1 {
			return "open sesame"
		}
		return map[string]string{"archive.zip": "wrong"}[name]
	}
	c.begin(t.Context())
	closed := 0
	for name, body := range map[string]string{"a": "a", "the same": "a", "empty": "", "big": big, "bad.exe": "virus", "archive.zip": "locked", "other.zip": "nobody knows"} {
		f := whole(name, body)
		f.Close = func() { closed++ }
		c.Add(f)
	}
	if err := c.Wait(); err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]scan.Verdict{"a": yes, "": yes, big: yes, "virus": eicar, "locked": yes, "nobody knows": password} {
		if got := c.of(body); got != want {
			t.Errorf("%.20q: %v, want %v", body, got, want)
		}
	}
	if asked["archive.zip"] != 3 || asked["other.zip"] != 1 || closed != 7 {
		t.Errorf("asked %v, closed %d", asked, closed)
	}
	if last := c.now[len(c.now)-1]; last.Of != uint64(len(big)+1+1+5+6+12) || last.Bytes == 0 {
		t.Errorf("%+v", last)
	}
	// The same content once more in this copy: the result of the first one counts, and the rest of the second one isn't sent.
	s.Bytes, s.Slow = 0, func() { time.Sleep(50 * time.Millisecond) }
	c = &carries{Carrier: scan.Carrier{Link: c.Link}}
	c.begin(t.Context())
	c.Add(whole("big", big))
	c.Add(whole("big again", big))
	if err := c.Wait(); err != nil || c.of(big) != yes || s.Bytes > len(big)+scan.Window {
		t.Errorf("%v, %v, %d bytes", err, c.of(big), s.Bytes)
	}
}

// If a scanner breaks off, another one gets the rest. If there is none, nobody has checked it.
func TestCarrierElsewhere(t *testing.T) {
	first, second, c := aScanner(), aScanner(), &carries{}
	first.Breaks, c.Patience = 2, 10*time.Second
	w := waytest.New(t)
	one, two := first.Link(w), second.Link(w)
	var asked [][]text.ID
	c.Link = func(ctx context.Context, not []text.ID) (*link.Conn, text.ID, error) {
		asked = append(asked, slices.Clone(not))
		if len(not) == 0 {
			l, _, err := one(ctx, not)
			return l, text.ID{1}, err
		}
		return two(ctx, not)
	}
	c.begin(t.Context())
	for _, s := range []string{"a", "b", "c", "d"} {
		c.Add(whole(s, s))
	}
	if err := c.Wait(); err != nil || len(asked) != 2 || !slices.Equal(asked[1], []text.ID{{1}}) {
		t.Fatal(err, asked)
	}
	for _, s := range []string{"a", "b", "c", "d"} {
		if c.of(s) != yes {
			t.Errorf("%s: %v", s, c.of(s))
		}
	}
	c = &carries{Carrier: scan.Carrier{Patience: 100 * time.Millisecond, Link: func(context.Context, []text.ID) (*link.Conn, text.ID, error) {
		return nil, text.ID{}, errors.New("there is none")
	}}}
	c.begin(t.Context())
	c.Add(whole("a", "a"))
	if err := c.Wait(); err != nil || c.of("a") != scan.Not(scan.WhyNoScanner) || !c.now[0].Waits {
		t.Error(err, c.of("a"), c.now)
	}
	// Results of another copy, or of a scanner that nobody has let in, end the link. They count for nothing.
	first.Breaks, first.Key = 0, vectors.Key("server")
	c = &carries{Carrier: scan.Carrier{Patience: 100 * time.Millisecond, Link: func(ctx context.Context, not []text.ID) (*link.Conn, text.ID, error) {
		if len(not) > 0 {
			return nil, text.ID{}, errors.New("no other one")
		}
		return one(ctx, not)
	}}}
	c.begin(t.Context())
	c.Add(whole("a", "a"))
	if err := c.Wait(); err != nil || c.of("a") != scan.Not(scan.WhyNoScanner) {
		t.Error(err, c.of("a"))
	}
}

// A file that still arrives goes over as it comes. When the copy ends, nothing hangs and nothing stays open.
func TestCarrierWhileItArrives(t *testing.T) {
	s, c := aScanner(), &carries{}
	c.Link = s.Link(waytest.New(t))
	ctx, cancel := context.WithCancel(t.Context())
	c.begin(ctx)
	r, w := io.Pipe()
	c.Add(scan.Carried{Name: "a", Size: 6, Open: func() (io.ReadCloser, error) { return r, nil }})
	go func() { w.Write([]byte("abc")); w.Write([]byte("def")) }()
	for until := time.Now().Add(5 * time.Second); c.of("abcdef") != yes && time.Now().Before(until); time.Sleep(time.Millisecond) {
	}
	if got := c.of("abcdef"); got != yes {
		t.Fatal(got)
	}
	closed := make(chan bool, 1)
	never, _ := io.Pipe()
	c.Add(scan.Carried{Size: 6, Open: func() (io.ReadCloser, error) { return never, nil }, Close: func() { never.Close(); closed <- true }})
	cancel()
	<-closed
	if err := c.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
