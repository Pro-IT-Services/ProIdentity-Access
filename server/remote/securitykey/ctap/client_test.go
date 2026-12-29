package ctap_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proidentity/remote/approval"
	"proidentity/remote/fido"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/ctap"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

var ctx = context.Background()

const pin = "271828"

// good is a normal key of today.
func good(m *softkey.Maker) softkey.Config {
	return softkey.Config{Model: softkey.Model, PIN: pin, Attest: m.Factory(softkey.Model, softkey.Firmware, nil).Prove}
}

func plug(k *softkey.USB) (*ctap.Client, *softkey.HID, error) {
	h := softkey.NewHID(k)
	c, err := ctap.Open(h)
	if err == nil {
		c.AskPIN = func(int) ([]byte, error) { return []byte(pin), nil }
	}
	return c, h, err
}

func random() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func connect(t *testing.T, cfg softkey.Config) (*softkey.USB, *ctap.Client, *softkey.HID) {
	t.Helper()
	k := softkey.NewUSB(cfg)
	c, h, err := plug(k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return k, c, h
}

func registration() text.ApprovalRegisterKey {
	return text.ApprovalRegisterKey{Server: text.ID{1}, Person: "1", Username: "test", OneTimeValue: text.OneTimeValue{Random: text.Random(random())}}
}

// sign has any bytes signed. The checks of the texts are for package approval.
func sign(ctx context.Context, c *ctap.Client, message string, ids [][]byte, salt []byte) (*ctap.Answer, error) {
	return c.Get(ctx, approval.Names[0], []byte(message), ids, salt)
}

func register(t *testing.T, c *ctap.Client) []byte {
	t.Helper()
	obj, err := c.Register(ctx, registration(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return credential(t, obj)
}

func credential(t *testing.T, obj []byte) []byte {
	t.Helper()
	var o struct {
		AuthData []byte `cbor:"authData"`
	}
	if err := fido.Unmarshal(obj, &o); err != nil {
		t.Fatal(err)
	}
	ad, err := fido.ParseAuthData(o.AuthData)
	if err != nil {
		t.Fatal(err)
	}
	return ad.Credential
}

// Four kinds of key: today's, one like firmware 5.2 with the older PIN protocol,
// one with a fingerprint reader, and one that needs hmac-secret at registration.
func kinds(m *softkey.Maker) map[string]softkey.Config {
	a, b, c, d := good(m), good(m), good(m), good(m)
	b.CTAP20 = true
	c.Finger = func() bool { return true }
	d.NoLate = true
	return map[string]softkey.Config{"CTAP 2.1": a, "CTAP 2.0": b, "fingerprint": c, "secret only if asked for": d}
}

func TestWholeWay(t *testing.T) {
	m := softkey.NewMaker("Software root")
	for name, cfg := range kinds(m) {
		t.Run(name, func(t *testing.T) {
			k, c, _ := connect(t, cfg)
			v := registration()
			object, err := c.Register(ctx, v, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := m.Policy().Check(v, object, nil)
			if err != nil {
				t.Fatal(err)
			}
			play := text.ApprovalOpenRecording{MainKey: text.Fingerprint{1}, App: text.Hash{1}, Session: text.ID{1}, Person: "1", Username: "test", Reason: "a test", OneTimeValue: text.OneTimeValue{Random: text.Random(random())}}
			salt, err := approval.Salt(text.Random(random()))
			if err != nil {
				t.Fatal(err)
			}
			keys := []approval.Key{{Person: "2", Credential: random(), Public: res.Public}, res.Key}
			var secrets [][]byte
			for range 2 {
				s, secret, err := c.Sign(ctx, play, keys, &salt)
				if err != nil {
					t.Fatal(err)
				}
				if by, has, err := approval.Check(keys, play, s); err != nil || !has || by.Person != res.Person {
					t.Fatal(by, has, err)
				}
				secrets = append(secrets, secret)
			}
			if !bytes.Equal(secrets[0], secrets[1]) {
				t.Error("two different secrets for the same salt")
			}
			if k.Stored != 0 {
				t.Error("something was stored on the key")
			}
			if slices.Contains(k.Commands, "FORBIDDEN") {
				t.Error("a command that changes the key was sent:", k.Commands)
			}
			if k.Touches != 3 && name != "fingerprint" {
				t.Errorf("%d touches instead of 3", k.Touches)
			}
		})
	}
}

// What decides about the secret: the salt, the credential, and whether a PIN was
// checked. The last one is the trap: without PIN the key gives another secret.
func TestSecretDependsOn(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	k, c, _ := connect(t, cfg)
	a, b := register(t, c), register(t, c)
	get := func(id, salt []byte) string {
		r, err := sign(ctx, c, "x", [][]byte{id}, salt)
		if err != nil {
			t.Fatal(err)
		}
		return string(r.Secret)
	}
	s1, s2 := random(), random()
	base := get(a, s1)
	if get(a, s1) != base {
		t.Error("not stable")
	}
	if get(a, s2) == base || get(b, s1) == base {
		t.Error("salt or credential makes no difference")
	}
	// What webauthn.dll does with a salt unless the flag is set.
	prf := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), s1...))
	if get(a, prf[:]) == base {
		t.Error("the PRF hash makes no difference")
	}
	k.PowerCycle()
	c2, _, err := plug(k)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	r, err := sign(ctx, c2, "another text", [][]byte{a}, s1)
	if err != nil || string(r.Secret) != base {
		t.Error("another secret after the key was taken out:", err)
	}
}

func TestPIN(t *testing.T) {
	m := softkey.NewMaker("Software root")
	k, c, _ := connect(t, good(m))
	id := register(t, c)
	typed, asked := "wrong", []int{}
	c.AskPIN = func(tries int) ([]byte, error) { asked = append(asked, tries); return []byte(typed), nil }
	try := func() error {
		_, err := sign(ctx, c, "x", [][]byte{id}, nil)
		return err
	}
	expect := func(what string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Errorf("%s: %v, expected %v", what, got, want)
		}
	}
	touches := k.Touches
	expect("wrong", try(), securitykey.ErrWrongPIN)
	if len(asked) != 1 {
		t.Error("asked more than once for one operation") // never a second try by itself
	}
	for _, p := range []string{"", "123", strings.Repeat("1", 64), "12\x0034", "\xff\xfe\xfd\xfc"} {
		typed = p
		expect("impossible PIN", try(), securitykey.ErrWrongPIN)
	}
	typed = "wrong"
	expect("second", try(), securitykey.ErrWrongPIN)
	if !slices.Equal(asked, []int{8, 7, 7, 7, 7, 7, 7}) {
		t.Error("impossible PINs cost a try:", asked)
	}
	expect("third", try(), securitykey.ErrReplug)
	typed = pin
	expect("right, but the key waits", try(), securitykey.ErrReplug)
	k.PowerCycle()
	typed = "wrong"
	expect("fourth", try(), securitykey.ErrWrongPIN)
	expect("fifth", try(), securitykey.ErrWrongPIN)
	expect("sixth", try(), securitykey.ErrReplug)
	k.PowerCycle()
	n := len(asked)
	expect("only two tries left", try(), securitykey.ErrFewTries)
	if len(asked) != n {
		t.Error("asked although only two tries were left")
	}
	if k.Touches != touches {
		t.Error("the key blinked without a right PIN")
	}
}

func TestPINNeverLeavesInClear(t *testing.T) {
	m := softkey.NewMaker("Software root")
	k := softkey.NewUSB(good(m))
	spy := &recorder{HID: softkey.NewHID(k)}
	c, err := ctap.Open(spy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	given := []byte(pin)
	c.AskPIN = func(int) ([]byte, error) { return given, nil }
	r, err := sign(ctx, c, "x", [][]byte{random()}, random())
	if !errors.Is(err, securitykey.ErrUnknown) || r != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(pin))
	if bytes.Contains(spy.sent, []byte(pin)) || bytes.Contains(spy.sent, h[:16]) {
		t.Error("the PIN or its hash went over USB")
	}
	if !bytes.Equal(given, make([]byte, len(given))) {
		t.Error("the PIN was not wiped")
	}
}

type recorder struct {
	*softkey.HID
	sent []byte
}

func (r *recorder) Write(p []byte) error {
	r.sent = append(r.sent, p[5:]...)
	return r.HID.Write(p)
}

func TestKeysThatDontFit(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	cfg.PIN = ""
	k, c, _ := connect(t, cfg)
	if _, err := c.Register(ctx, registration(), nil); !errors.Is(err, securitykey.ErrNoPIN) {
		t.Error("key without PIN:", err)
	}
	if k.Touches != 0 || slices.Contains(k.Commands, "FORBIDDEN") {
		t.Error("the program tried to set a PIN")
	}
	cfg = good(m)
	cfg.NoHMAC = true
	_, c, _ = connect(t, cfg)
	if _, err := c.Register(ctx, registration(), nil); !errors.Is(err, securitykey.ErrUnfit) {
		t.Error("key without hmac-secret:", err)
	}
}

func TestExcludeAndUnknown(t *testing.T) {
	m := softkey.NewMaker("Software root")
	k, c, _ := connect(t, good(m))
	id := register(t, c)
	// 60 keys of other people, more than fit into one message.
	var others [][]byte
	for range 60 {
		others = append(others, append(append(random(), random()...), random()...))
	}
	if _, err := c.Register(ctx, registration(), others); err != nil {
		t.Error("not excluded:", err)
	}
	before := k.Touches
	if _, err := c.Register(ctx, registration(), append(others, id)); !errors.Is(err, securitykey.ErrRegistered) {
		t.Error("excluded:", err)
	}
	if k.Touches != before+1 {
		t.Error("refused without a touch, so programs can find out silently")
	}
	before = k.Touches
	if _, err := sign(ctx, c, "x", others, nil); !errors.Is(err, securitykey.ErrUnknown) {
		t.Error("unknown:", err)
	}
	if _, err := sign(ctx, c, "x", nil, nil); err == nil {
		t.Error("signed without a list of keys")
	}
	if k.Touches != before {
		t.Error("blinked for an unknown key")
	}
}

// Level 3 protection: somebody with the key but without the PIN gets nothing.
func TestThiefWithoutPIN(t *testing.T) {
	m := softkey.NewMaker("Software root")
	k, c, _ := connect(t, good(m))
	id := register(t, c)
	h := sha256.Sum256([]byte("x"))
	body := softkey.Encode(map[int]any{1: approval.Names[0], 2: h[:], 3: []any{map[string]any{"id": id, "type": "public-key"}}})
	if r := k.Handle(ctx, append([]byte{softkey.CmdGetAssertion}, body...)); len(r) != 1 || r[0] != 0x2e {
		t.Errorf("%x", r)
	}
}

func TestCancelAndTimeout(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	never := false
	cfg.Touch = func(ctx context.Context) byte {
		if never {
			return softkey.WaitForCancel(ctx)
		}
		return softkey.Touched
	}
	_, c, _ := connect(t, cfg)
	id := register(t, c)
	never = true
	short, stop := context.WithCancel(ctx)
	c.Touch = func(bool) { stop() } // the person clicks "Cancel" when the key blinks
	start := time.Now()
	r, err := sign(short, c, "x", [][]byte{id}, nil)
	if !errors.Is(err, securitykey.ErrCancelled) || r != nil {
		t.Error("cancel:", err)
	}
	limited, stop2 := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop2()
	c.Touch = nil
	if _, err := sign(limited, c, "x", [][]byte{id}, nil); !errors.Is(err, securitykey.ErrCancelled) {
		t.Error("time limit:", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Error("took", d)
	}
	// The key must be usable right after that.
	never = false
	if _, err := sign(ctx, c, "x", [][]byte{id}, nil); err != nil {
		t.Error("after cancelling:", err)
	}
	for status, want := range map[byte]error{softkey.Denied: securitykey.ErrCancelled, softkey.TimedOut: securitykey.ErrCancelled} {
		cfg.Touch = func(context.Context) byte { return status }
		_, c, _ := connect(t, cfg)
		if _, err := c.Register(ctx, registration(), nil); !errors.Is(err, want) {
			t.Errorf("status %#x: %v", status, err)
		}
	}
}

// A touch that comes together with "Cancel" must not give a signature.
func TestTouchAfterCancel(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	first := true
	stop := func() {}
	cfg.Touch = func(context.Context) byte {
		if !first {
			stop()
			time.Sleep(150 * time.Millisecond) // the cancel arrives, the key ignores it
		}
		return softkey.Touched
	}
	_, c, _ := connect(t, cfg)
	id := register(t, c)
	first = false
	var short context.Context
	short, stop = context.WithCancel(ctx)
	defer stop()
	if r, err := sign(short, c, "x", [][]byte{id}, nil); err == nil || r != nil {
		t.Error("signed although cancelled")
	}
}

// A key that says "still busy" for ever doesn't hold up whoever has cancelled.
func TestBusyAfterCancel(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	busy, free := false, make(chan struct{})
	cfg.Touch = func(context.Context) byte {
		if busy {
			<-free
		}
		return softkey.Touched
	}
	_, c, _ := connect(t, cfg)
	id := register(t, c)
	busy = true
	time.AfterFunc(8*time.Second, func() { close(free) }) // so that the test ends without the limit, too
	short, stop := context.WithCancel(ctx)
	c.Touch = func(bool) { stop() }
	start := time.Now()
	if r, err := sign(short, c, "x", [][]byte{id}, nil); !errors.Is(err, securitykey.ErrCancelled) || r != nil {
		t.Error(err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Error("the app has hung for", d)
	}
}

func TestFinger(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	good, tries := true, 0
	cfg.Finger = func() bool { tries++; return good }
	_, c, _ := connect(t, cfg)
	askedPIN := 0
	c.AskPIN = func(int) ([]byte, error) { askedPIN++; return []byte(pin), nil }
	id := register(t, c)
	if askedPIN != 0 || tries != 1 {
		t.Errorf("PIN asked %d times, finger %d times", askedPIN, tries)
	}
	good, tries = false, 0
	if _, err := sign(ctx, c, "x", [][]byte{id}, nil); err != nil {
		t.Error("PIN instead of the finger:", err)
	}
	if askedPIN != 1 || tries != 3 {
		t.Errorf("PIN asked %d times, finger %d times", askedPIN, tries)
	}
}

func TestBadUSB(t *testing.T) {
	m := softkey.NewMaker("Software root")
	k := softkey.NewUSB(good(m))
	for name, f := range map[string]func([]byte) []byte{
		"dropped packet":  func(p []byte) []byte { return map[bool][]byte{true: nil, false: p}[p[4] == 1] },
		"wrong order":     func(p []byte) []byte { p[4] ^= map[bool]byte{true: 1, false: 0}[p[4] == 1]; return p },
		"length too long": func(p []byte) []byte { p[5] |= map[bool]byte{true: 0x7f, false: 0}[p[4] == 0x90]; return p },
		"unknown command": func(p []byte) []byte {
			if p[4] == 0x90 {
				p[4] = 0xc5
			}
			return p
		},
	} {
		h := softkey.NewHID(k)
		h.Mangle = f
		c, err := ctap.Open(h)
		if err == nil {
			c.AskPIN = func(int) ([]byte, error) { return []byte(pin), nil }
			_, err = c.Register(ctx, registration(), nil)
		}
		if err == nil {
			t.Error(name, "was not noticed")
		}
		h.Close()
	}
	// Packets of another program on the same key are skipped.
	h := softkey.NewHID(k)
	c, err := ctap.Open(&noisy{HID: h})
	if err != nil {
		t.Fatal(err)
	}
	c.AskPIN = func(int) ([]byte, error) { return []byte(pin), nil }
	if _, err := c.Register(ctx, registration(), nil); err != nil {
		t.Error("with a second program:", err)
	}
	// Pulled out in the middle.
	h.Close()
	if _, err := c.Register(ctx, registration(), nil); err == nil {
		t.Error("worked without a key")
	}
}

type noisy struct {
	*softkey.HID
	n int
}

func (n *noisy) Read(d time.Duration) ([]byte, error) {
	if n.n++; n.n%2 == 0 {
		p := make([]byte, 64)
		p[0], p[4] = 0xee, 0x90
		return p, nil
	}
	return n.HID.Read(d)
}

// Several keys are plugged in: all blink, and only the one that somebody touches is asked for the PIN and signs.
func TestChoose(t *testing.T) {
	m := softkey.NewMaker("Software root")
	for name, change := range map[string]func(*softkey.Config){"CTAP 2.1": func(*softkey.Config) {}, "CTAP 2.0": func(c *softkey.Config) { c.CTAP20 = true }} {
		t.Run(name, func(t *testing.T) {
			var keys []*softkey.USB
			var all []*ctap.Client
			var blinking sync.WaitGroup
			for i := range 3 {
				cfg, first := good(m), true
				change(&cfg)
				blinking.Add(1)
				cfg.Touch = func(ctx context.Context) byte {
					if first {
						first = false
						blinking.Done()
					}
					if blinking.Wait(); i == 1 {
						return softkey.Touched
					}
					return softkey.WaitForCancel(ctx)
				}
				k, c, _ := connect(t, cfg)
				keys, all = append(keys, k), append(all, c)
			}
			c, err := ctap.Choose(ctx, all)
			if err != nil || c != all[1] {
				t.Fatal("another key:", err)
			}
			if _, err := c.Register(ctx, registration(), nil); err != nil {
				t.Fatal(err)
			}
			for i, k := range keys {
				if asked := slices.Contains(k.Commands, "PIN token"); asked != (i == 1) {
					t.Errorf("key %d: PIN %v, %q", i, asked, k.Commands)
				}
			}
			if _, err := all[0].Register(ctx, registration(), nil); err == nil {
				t.Error("a key that nobody has touched is still open")
			}
		})
	}
	t.Run("nobody touches one", func(t *testing.T) {
		cfg := good(m)
		cfg.Touch = softkey.WaitForCancel
		_, a, _ := connect(t, cfg)
		_, b, _ := connect(t, cfg)
		ctx, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		defer stop()
		if _, err := ctap.Choose(ctx, []*ctap.Client{a, b}); !errors.Is(err, securitykey.ErrCancelled) {
			t.Error(err)
		}
	})
}
