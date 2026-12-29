package link

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"proidentity/remote/internal/vectors"
)

// wire is a connection whose bytes the test holds in its hands, as a hacked relay would.
type wire struct {
	net.Conn
	sent   bytes.Buffer
	toRead bytes.Buffer
	closed bool
}

func (w *wire) Write(b []byte) (int, error) { return w.sent.Write(b) }
func (w *wire) Read(b []byte) (int, error)  { return w.toRead.Read(b) }
func (w *wire) Close() error                { w.closed = true; return nil }

// fixed makes the channel of one side with keys that both sides of a test know.
func fixed(server bool) (*wire, *Messages, *Datagrams) {
	w := &wire{}
	c := &Conn{plain: w, server: server, end: running() + time.Hour, timer: time.NewTimer(time.Hour)}
	m, d, err := c.channel(func(label string, context []byte, length int) ([]byte, error) {
		k := vectors.Seed(label + " " + string(context))
		return k[:length], nil
	})
	if err != nil {
		panic(err)
	}
	return w, m, d
}

// frames takes the sent messages apart.
func frames(b []byte) (out [][]byte) {
	for len(b) > 0 {
		n := 4 + binary.BigEndian.Uint32(b)
		out, b = append(out, b[:n]), b[n:]
	}
	return out
}

func gcm(key []byte) cipher.AEAD {
	return vectors.Must(cipher.NewGCM(vectors.Must(aes.NewCipher(key))))
}

// The other side opens our messages and datagrams by hand, with the names of the keys as
// the design writes them.
func TestChannelKeysAndBytes(t *testing.T) {
	for _, server := range []bool{true, false} { // the other side
		e := newEvil(ca, agent, server)
		ours, done := make(chan *Conn, 1), make(chan struct{})
		e.send = func(c *tls.Conn, right, _ []byte) {
			c.Write(right)
			if !e.server {
				hearProof(c)
			}
			defer close(done)
			conn := <-ours
			m, d, err := conn.Channel()
			if err != nil {
				t.Error(err)
				return
			}
			s, us, them := c.ConnectionState(), "server to client", "client to server"
			if server {
				us, them = them, us
			}
			key := func(label, direction string) cipher.AEAD {
				return gcm(vectors.Must(s.ExportKeyingMaterial(label, []byte(direction), 32)))
			}
			nonce := make([]byte, 12)
			nonce[11] = 1

			go m.Send(StartDatagram, []byte("text"))
			b := make([]byte, 4+8+2+4+16)
			io.ReadFull(c, b)
			got, err := key("EXPORTER-proidentity-access-messages-v1", us).Open(nil, nonce, b[12:], b[:12])
			if err != nil || string(got) != "\x00\x03text" || !bytes.Equal(b[:12], []byte{0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 1}) {
				t.Errorf("message: %q, %v", got, err)
			}
			b = vectors.Must(d.Seal(Ping, []byte("text")))
			got, err = key("EXPORTER-proidentity-access-datagrams-v1", us).Open(nil, nonce, b[8:], b[:8])
			if err != nil || string(got) != "\x00\x01text" || !bytes.Equal(b[:8], []byte{0, 0, 0, 0, 0, 0, 0, 1}) {
				t.Errorf("datagram: %q, %v", got, err)
			}

			head := []byte{0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 1}
			c.Write(key("EXPORTER-proidentity-access-messages-v1", them).Seal(head, nonce, []byte("\x00\x02back"), head))
			if kind, body, err := m.Receive(); err != nil || kind != Answer || string(body) != "back" {
				t.Errorf("message back: %v %q, %v", kind, body, err)
			}
			if kind, body, err := d.Open(key("EXPORTER-proidentity-access-datagrams-v1", them).Seal(head[4:], nonce, []byte("\x00\x02back"), head[4:])); err != nil || kind != Answer || string(body) != "back" {
				t.Errorf("datagram back: %v %q, %v", kind, body, err)
			}
			conn.Close()
		}
		a, b := pipe(t)
		go e.run(b)
		var c *Conn
		var err error
		if server {
			c, err = Client(context.Background(), a, ca.config(app), agent)
		} else {
			c, err = Server(context.Background(), a, ca.config(app), only(agent))
		}
		if err != nil {
			t.Fatal(err)
		}
		ours <- c
		<-done
	}
}

// A second pair would encrypt other contents with the same keys and numbers.
func TestChannelOnlyOnce(t *testing.T) {
	c, _ := connected(t, ca.config(app), ca.config(agent))
	var good, bad int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			m, d, err := c.Channel()
			mu.Lock()
			defer mu.Unlock()
			if err == nil && m != nil && d != nil {
				good++
			} else if err != nil && m == nil && d == nil {
				bad++
			}
		})
	}
	wg.Wait()
	if good != 1 || bad != 7 {
		t.Errorf("%d times given, %d times refused", good, bad)
	}
}

func TestMessages(t *testing.T) {
	c, s := connected(t, ca.config(app), ca.config(agent))
	from, _, err := c.Channel()
	to, _, err2 := s.Channel()
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	// Several senders at once: every message comes once, whole.
	const senders, each = 4, 50
	for i := range senders {
		go func() {
			for j := range each {
				if err := from.Send(Result, bytes.Repeat([]byte{byte(i)}, 1+j*37)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	next := map[byte]int{}
	for range senders * each {
		kind, b, err := to.Receive()
		if err != nil || kind != Result || len(b) != 1+next[b[0]]*37 {
			t.Fatal(kind, len(b), err)
		}
		next[b[0]]++
	}
	// Both ways, the largest and the smallest.
	big := bytes.Repeat([]byte{7}, 1<<20-2)
	go to.Send(Ping, big)
	if _, b, err := from.Receive(); err != nil || !bytes.Equal(b, big) {
		t.Fatal(len(b), err)
	}
	if err := to.Send(Ping, append(big, 7)); err == nil {
		t.Error("sent more than 1 MB")
	}
	go to.Send(End, nil)
	if kind, b, err := from.Receive(); err != nil || kind != End || len(b) != 0 {
		t.Fatal(kind, b, err)
	}
}

// What a relay, or whoever stands between, can do with messages. Each of these ends the
// connection, and nothing that comes later counts, even if it is right.
func TestMessagesTamperedWith(t *testing.T) {
	w, m, d := fixed(false)
	for _, x := range []string{"one", "two", "three", "four"} {
		if err := m.Send(Ping, []byte(x)); err != nil {
			t.Fatal(err)
		}
	}
	f := frames(w.sent.Bytes())
	back, answers, _ := fixed(true)
	answers.Send(Ping, []byte("one"))
	own := back.sent.Bytes()
	datagram := vectors.Must(d.Seal(Ping, []byte("one")))
	datagram = append(binary.BigEndian.AppendUint32(nil, uint32(len(datagram))), datagram...)
	changed := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }
	number := func(b []byte, n byte) []byte { c := bytes.Clone(b); c[11] = n; return c }
	key := vectors.Seed(messagesLabel + " " + toServer)
	sealed := func(contents []byte) []byte { // genuine, but of a size that Send refuses
		head := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, uint32(24+len(contents))), 1)
		return gcm(key[:]).Seal(head, nonce(1), contents, head)
	}

	for _, x := range []struct {
		name   string
		frames [][]byte
		good   int // messages that arrive before
	}{
		{"nothing wrong", f, 4},
		{"the first one left out", f[1:], 0},
		{"one left out", [][]byte{f[0], f[2], f[3]}, 1},
		{"one repeated", [][]byte{f[0], f[0], f[1], f[2]}, 1},
		{"two exchanged", [][]byte{f[1], f[0], f[2]}, 0},
		{"one left out and the next one with its number", [][]byte{f[0], number(f[2], 2), f[1]}, 1},
		{"one repeated with the next number", [][]byte{f[0], number(f[0], 2), f[1]}, 1},
		{"contents changed", [][]byte{changed(f[0], 13), f[0]}, 0},
		{"seal changed", [][]byte{changed(f[0], len(f[0])-1), f[0]}, 0},
		{"length one more", [][]byte{changed(f[0], 3), f[0], f[0]}, 0},
		{"our own sent back", [][]byte{own, f[0]}, 0},
		{"a datagram as a message", [][]byte{datagram, f[0]}, 0},
		{"length 0", [][]byte{make([]byte, 12), f[0]}, 0},
		{"no room for a type", [][]byte{sealed([]byte{1}), f[0]}, 0},
		{"length of 4 GB", [][]byte{bytes.Repeat([]byte{0xff}, 12), f[0]}, 0},
		{"length of more than 1 MB", [][]byte{sealed(append([]byte{0, 1}, make([]byte, 1<<20-1)...)), f[0]}, 0},
		{"cut off", [][]byte{f[0], f[1][:20]}, 1},
	} {
		t.Run(x.name, func(t *testing.T) {
			w, m, _ := fixed(true)
			w.toRead.Write(slices.Concat(x.frames...))
			for i := range x.good {
				if _, b, err := m.Receive(); err != nil || string(b) != []string{"one", "two", "three", "four"}[i] {
					t.Fatalf("message %d: %q, %v", i+1, b, err)
				}
			}
			for range 3 {
				if _, b, err := m.Receive(); err == nil {
					t.Fatalf("%q still counts", b)
				}
			}
			if !w.closed {
				t.Error("the connection goes on")
			}
		})
	}
}

// A key press that arrives 10 seconds late, while pictures run on, still counts.
func TestLateMessageCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, m, d := fixed(false)
		m.Send(Ping, []byte("key"))
		out, in, pictures := fixed(true)
		for range 300 {
			time.Sleep(time.Second / 30)
			if _, _, err := pictures.Open(vectors.Must(d.Seal(Ping, []byte("picture")))); err != nil {
				t.Fatal(err)
			}
		}
		out.toRead.Write(w.sent.Bytes())
		if _, b, err := in.Receive(); err != nil || string(b) != "key" {
			t.Error(string(b), err)
		}
	})
}

// The other side reads nothing. A message ends after its limit, however many others wait behind it
// and come later.
func TestLimit(t *testing.T) {
	c, _ := connected(t, ca.config(app), ca.config(agent))
	m, _, err := c.Channel()
	if err != nil {
		t.Fatal(err)
	}
	const limit = time.Second
	m.Limit(limit)
	over := make(chan struct{})
	go func() {
		for {
			select {
			case <-over:
				return
			case <-time.After(limit / 10):
				go func() { _ = m.Send(Ping, nil) }()
			}
		}
	}()
	defer close(over)
	for body := make([]byte, maxMessage-typeSize); ; {
		begun := time.Now()
		if m.Send(Ping, body) == nil {
			continue
		}
		if took := time.Since(begun); took > 3*limit {
			t.Error("it ends only after", took)
		}
		return
	}
}

func TestUnknownType(t *testing.T) {
	for _, kind := range []Type{0, End + 1, 0x0100, 0xffff} {
		w, m, d := fixed(false)
		m.Send(kind, []byte("x"))
		to, messages, _ := fixed(true)
		to.toRead.Write(w.sent.Bytes())
		if _, _, err := messages.Receive(); err == nil || !to.closed {
			t.Errorf("message of the type %04x: %v, connection ended: %v", kind, err, to.closed)
		}
		to, _, datagrams := fixed(true)
		if _, _, err := datagrams.Open(vectors.Must(d.Seal(kind, []byte("x")))); err == nil || !to.closed {
			t.Errorf("datagram of the type %04x: %v, connection ended: %v", kind, err, to.closed)
		}
	}
}

func TestDatagrams(t *testing.T) {
	_, m, from := fixed(false)
	w, _, to := fixed(true)
	first, second := vectors.Must(from.Seal(Ping, []byte("one"))), vectors.Must(from.Seal(Ping, []byte("one"))) // the same part sent again
	if bytes.Equal(first[:8], second[:8]) {
		t.Error("the same number twice")
	}
	for _, b := range [][]byte{second, first} { // out of order is fine
		if kind, body, err := to.Open(b); err != nil || kind != Ping || string(body) != "one" {
			t.Fatal(kind, body, err)
		}
	}
	largest, err := from.Seal(Ping, make([]byte, 1141))
	if err != nil || len(largest) != 1143+24 {
		t.Fatal(len(largest), err)
	}
	if _, _, err := to.Open(largest); err != nil {
		t.Error(err)
	}
	if _, err := from.Seal(Ping, make([]byte, 1142)); err == nil {
		t.Error("sealed more than fits through every way")
	}

	k := vectors.Seed(datagramsLabel + " " + toServer)
	by := func(n uint64, contents []byte) []byte {
		head := binary.BigEndian.AppendUint64(nil, n)
		return gcm(k[:]).Seal(head, nonce(n), contents, head)
	}
	next := vectors.Must(from.Seal(Ping, []byte("next")))
	changed := func(i int) []byte { c := bytes.Clone(next); c[i] ^= 1; return c }
	_, _, back := fixed(true)
	message := &wire{}
	m.c.plain = message
	m.Send(Ping, []byte("x"))
	for name, b := range map[string][]byte{
		"the same again": first, "nothing": nil, "too short": next[:10], "number changed": changed(7), "type changed": changed(9), "contents changed": changed(12), "seal changed": changed(len(next) - 1),
		"our own sent back": vectors.Must(back.Seal(Ping, []byte("x"))), "a message as a datagram": message.sent.Bytes()[4:],
		"number 0": by(0, []byte("\x00\x01x")), "no room for a type": by(100, []byte{1}), "longer than allowed": by(101, make([]byte, 1144)),
	} {
		if _, _, err := to.Open(b); err == nil {
			t.Errorf("accepted: %s", name)
		}
		if w.closed {
			t.Fatalf("%s ended the connection", name)
		}
	}
	// None of them has used up the number of the right one.
	if _, body, err := to.Open(next); err != nil || string(body) != "next" {
		t.Error(string(body), err)
	}
}

// The window: 8,192 behind the highest is too late, one less isn't.
func TestWindow(t *testing.T) {
	_, _, d := fixed(true)
	for _, x := range []struct {
		n  uint64
		ok bool
	}{{0, false}, {1, true}, {1, false}, {8192, true}, {2, true}, {8193, true}, {1, false}, {3, true}, {8194, true}, {2, false}, {4, true},
		{1 << 40, true}, {1<<40 - 8192, false}, {1<<40 - 8191, true}, {1<<40 - 8191, false}, {8193, false}, {1<<40 + 1, true}, {1<<40 - 8191, false}, {1<<40 - 8190, true},
		{1<<64 - 1, true}, {1<<64 - 1, false}, {1<<64 - 2, true}} {
		if got := d.first(x.n); got != x.ok {
			t.Errorf("number %d: %v", x.n, got)
		}
	}

	// The same as a simple list of all numbers would say.
	_, _, d = fixed(true)
	seen, highest := map[uint64]bool{}, uint64(0)
	random := rand.New(rand.NewPCG(3, 4))
	for range 200000 {
		n := highest + 200
		n -= min(n, uint64(random.IntN(400)))
		switch random.IntN(100) {
		case 0:
			n = highest + uint64(random.IntN(20000))
		case 1, 2, 3, 4:
			n = highest - min(highest, uint64(random.IntN(9000)))
		}
		want := n > 0 && !seen[n] && n+8192 > highest
		if got := d.first(n); got != want {
			t.Fatalf("number %d, highest %d: %v", n, highest, got)
		}
		if want {
			seen[n], highest = true, max(highest, n)
		}
	}
}

type vector struct {
	Key   string       `json:"key"` // for the direction client to server
	Items []vectorItem `json:"items"`
}

type vectorItem struct {
	Number uint64 `json:"number"`
	Type   uint16 `json:"type"`
	Body   string `json:"body"`
	Bytes  string `json:"bytes"`
}

func TestChannelVectors(t *testing.T) {
	list := []vectorItem{{1, 1, "68656c6c6f", ""}, {2, 5, "", ""}, {3, 4, strings.Repeat("ab", 100), ""}}
	for name, label := range map[string]string{"messages": messagesLabel, "datagrams": datagramsLabel} {
		w, m, d := fixed(false)
		to, messages, datagrams := fixed(true)
		key := vectors.Seed(label + " " + toServer)
		v := vector{hexa(key[:]), slices.Clone(list)}
		for i, x := range v.Items {
			var b []byte
			var err error
			w.sent.Reset()
			if name == "messages" {
				err = m.Send(Type(x.Type), unhexa(x.Body))
				b = w.sent.Bytes()
			} else {
				b, err = d.Seal(Type(x.Type), unhexa(x.Body))
			}
			if err != nil {
				t.Fatal(err)
			}
			v.Items[i].Bytes = hexa(b)
		}
		vectors.Check(t, name, v)

		var file vector
		vectors.Load(t, name, &file)
		for _, x := range file.Items {
			var kind Type
			var body []byte
			var err error
			if name == "messages" {
				to.toRead.Write(unhexa(x.Bytes))
				kind, body, err = messages.Receive()
			} else {
				kind, body, err = datagrams.Open(unhexa(x.Bytes))
			}
			if err != nil || uint16(kind) != x.Type || hexa(body) != x.Body {
				t.Errorf("%s %d: %v %x, %v", name, x.Number, kind, body, err)
			}
		}
	}
}

func FuzzReceive(f *testing.F) {
	w, m, _ := fixed(false)
	m.Send(Ping, []byte("one"))
	m.Send(Ping, []byte("two"))
	f.Add(bytes.Clone(w.sent.Bytes()))
	good := bytes.Clone(w.sent.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		w, m, _ := fixed(true)
		w.toRead.Write(b)
		used := 0
		for {
			_, body, err := m.Receive()
			if err != nil {
				if !w.closed {
					t.Fatal("goes on after an error")
				}
				return
			}
			used += 4 + overhead + typeSize + len(body)
			if used > len(good) || !bytes.Equal(b[:used], good[:used]) {
				t.Fatal("received something that nobody sent")
			}
		}
	})
}

func FuzzDatagram(f *testing.F) {
	_, _, d := fixed(false)
	good := vectors.Must(d.Seal(Ping, []byte("one")))
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		w, _, to := fixed(true)
		if _, _, err := to.Open(b); err == nil && !bytes.Equal(b, good) || w.closed {
			t.Fatal("received something that nobody sent")
		}
	})
}
