package winkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"proidentity/remote/approval"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/ctap"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

var ctx = context.Background()

const pin = "271828"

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

// message is what the stand-in DLL read from our structures.
type message []struct {
	name string
	data []byte
}

func parse(b []byte) (m message) {
	for len(b) > 0 {
		n := int(b[0])
		name := string(b[1 : 1+n])
		b = b[1+n:]
		l := binary.LittleEndian.Uint32(b)
		m = append(m, struct {
			name string
			data []byte
		}{name, bytes.Clone(b[4 : 4+l])})
		b = b[4+l:]
	}
	return m
}

func (m message) all(name string) (out [][]byte) {
	for _, x := range m {
		if x.name == name {
			out = append(out, x.data)
		}
	}
	return out
}

func (m message) get(name string) []byte {
	if a := m.all(name); len(a) == 1 {
		return a[0]
	}
	return nil
}

func (m message) num(name string) int {
	b := m.get(name)
	if len(b) != 4 {
		return -999
	}
	return int(int32(binary.LittleEndian.Uint32(b)))
}

func (m message) str(name string) string {
	b := m.get(name)
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// fakeWindows does what the comments in webauthn.h promise, with a software key.
type fakeWindows struct {
	t       *testing.T
	mu      sync.Mutex
	version uint32
	key     *ctap.Client
	stop    context.CancelFunc
	seen    message
	stored  bool // claim that something was stored on the key
	cancels int
}

func (w *fakeWindows) want(name string, v int) {
	if got := w.seen.num(name); got != v {
		w.t.Errorf("%s: %s is %d, expected %d", w.seen.str("op"), name, got, v)
	}
}

func hresult(err error) uint32 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, securitykey.ErrRegistered):
		return 0x8009000F
	case errors.Is(err, securitykey.ErrCancelled):
		return 0x800704C7
	case errors.Is(err, securitykey.ErrUnknown):
		return 0x80090011
	}
	return 0x80004005
}

func (w *fakeWindows) handle(in []byte, reply func(name string, data []byte)) uint32 {
	m := parse(in)
	if m.str("op") == "cancel" {
		w.mu.Lock()
		defer w.mu.Unlock()
		if !bytes.Equal(m.get("id"), bytes.Repeat([]byte{0x5a}, 16)) {
			w.t.Error("wrong cancellation ID")
		}
		w.cancels++
		if w.stop != nil {
			w.stop()
		}
		return 0
	}
	c, stop := context.WithCancel(ctx)
	defer stop()
	w.mu.Lock()
	w.seen, w.stop = m, stop
	w.mu.Unlock()

	w.want("attachment", 2)
	w.want("uv", 1)
	w.want("cd.version", 1)
	w.want("oldlist", 0)
	w.want("private", 0)
	if m.str("cd.hash") != "SHA-256" || m.str("rp.id") != approval.Names[0] || m.num("timeout") < 1000 || len(m.get("cancel")) != 16 {
		w.t.Errorf("hash %q, domain %q, timeout %d", m.str("cd.hash"), m.str("rp.id"), m.num("timeout"))
	}
	if w.version >= 8 && m.str("hint") != "security-key" {
		w.t.Errorf("hint %q", m.str("hint"))
	}
	ids := m.all("list.id")
	for _, v := range m.all("list.version") {
		if v[0] != 1 {
			w.t.Error("list version")
		}
	}
	switch m.str("op") {
	case "make":
		for name, v := range map[string]int{"rp.version": 1, "user.version": 1, "alg.version": 1, "alg": -7, "protect": 3,
			"protect.require": 1, "hmac": 1, "resident": 0, "prefer": 0, "attestation": 3, "flags": 0, "enterprise": 0, "blob": 0} {
			w.want(name, v)
		}
		if w.version >= 6 {
			w.want("prf", 1)
		}
		if w.version >= 8 {
			w.want("prfeval", 0)
			w.want("linked", 0)
			w.want("payment", 0)
		}
		if len(m.all("unknown")) != 0 || m.str("alg.type") != "public-key" {
			w.t.Error("unknown extension or type")
		}
		if m.str("rp.name") != securitykey.ShownName {
			w.t.Errorf("our name is %q", m.str("rp.name"))
		}
		obj, err := w.key.Make(c, m.str("rp.id"), m.get("user.id"), m.str("user.name"), m.get("cd.data"), ids)
		if err == nil {
			reply("object", obj)
			if w.stored {
				reply("stored", nil)
			}
		}
		return hresult(err)
	case "get":
		w.want("ext", 0)
		w.want("u2f", 0)
		w.want("blobop", 0)
		salt := m.get("salt1")
		if salt != nil {
			w.want("percred", 0)
			if m.num("flags")&0x00100000 == 0 {
				// "SALT values below by default are converted into RAW Hmac-Secret values
				// as per PRF extension."
				h := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), salt...))
				salt = h[:]
			}
		} else {
			w.want("flags", 0)
		}
		a, err := w.key.Get(c, m.str("rp.id"), m.get("cd.data"), ids, salt)
		if err == nil {
			reply("authdata", a.AuthData)
			reply("signature", a.Signature)
			reply("credential", a.Credential)
			if a.Secret != nil {
				reply("secret", a.Secret)
			}
		}
		return hresult(err)
	}
	return 0x80004001
}

var current *fakeWindows

// There is only a limited number of callbacks per process, so one serves all tests.
var callback = sync.OnceValue(func() uintptr {
	return windows.NewCallback(func(in, inLen, out, outCap, outLen uintptr) uintptr {
		req := bytes.Clone(unsafe.Slice(*(**byte)(unsafe.Pointer(&in)), inLen))
		buf := unsafe.Slice(*(**byte)(unsafe.Pointer(&out)), outCap)
		n := 0
		hr := current.handle(req, func(name string, data []byte) {
			b := append([]byte{byte(len(name))}, name...)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
			n += copy(buf[n:], append(b, data...))
		})
		**(**uintptr)(unsafe.Pointer(&outLen)) = uintptr(n)
		return uintptr(hr)
	})
})

func standin(t *testing.T) *windows.LazyDLL {
	path := os.Getenv("STANDIN_DLL")
	if path == "" {
		t.Skip("STANDIN_DLL is not set: build it with testdata/build-standin.cmd")
	}
	return windows.NewLazyDLL(path)
}

func setup(t *testing.T, version uint32, cfg softkey.Config) (*Key, *fakeWindows, *softkey.USB) {
	t.Helper()
	dll := standin(t)
	soft := softkey.NewUSB(cfg)
	c, _, err := plug(soft)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		if n, _, _ := dll.NewProc("StandinLive").Call(); n != 0 {
			t.Errorf("%d results of Windows were not freed", int32(n))
		}
	})
	w := &fakeWindows{t: t, version: version, key: c}
	current = w
	dll.NewProc("StandinSetup").Call(callback(), uintptr(version))
	k, err := open(dll)
	if err != nil {
		t.Fatal(err)
	}
	return k, w, soft
}

// The header's own sizes and offsets against ours.
func TestLayout(t *testing.T) {
	dll := standin(t)
	var mo makeOptions
	var ao assertOptions
	var at attestation
	var as assertion
	ours := []uintptr{
		unsafe.Sizeof(rpInfo{}), unsafe.Offsetof(rpInfo{}.Icon),
		unsafe.Sizeof(userInfo{}), unsafe.Offsetof(userInfo{}.DisplayName),
		unsafe.Sizeof(clientData{}), unsafe.Offsetof(clientData{}.HashAlg),
		unsafe.Sizeof(coseParam{}), unsafe.Offsetof(coseParam{}.Alg),
		unsafe.Sizeof(credentialEx{}), unsafe.Offsetof(credentialEx{}.Transports),
		unsafe.Sizeof(credentialList{}), unsafe.Sizeof(extension{}), unsafe.Sizeof(extensions{}),
		unsafe.Sizeof(credProtect{}), unsafe.Sizeof(salt{}), unsafe.Sizeof(saltValues{}),
		unsafe.Offsetof(mo.Cancellation), unsafe.Offsetof(mo.Exclude), unsafe.Offsetof(mo.PreferResident),
		unsafe.Offsetof(mo.EnablePRF), unsafe.Offsetof(mo.PRFEval), unsafe.Offsetof(mo.Hints), unsafe.Offsetof(mo.ThirdParty),
		unsafe.Offsetof(ao.Flags), unsafe.Offsetof(ao.Cancellation), unsafe.Offsetof(ao.Allow), unsafe.Offsetof(ao.Salts), unsafe.Offsetof(ao.Hints),
		unsafe.Offsetof(at.Object), unsafe.Offsetof(at.Transport), unsafe.Offsetof(at.StoredOnIt),
		unsafe.Offsetof(as.AuthData), unsafe.Offsetof(as.Signature), unsafe.Offsetof(as.Credential), unsafe.Offsetof(as.Secret), unsafe.Offsetof(as.Transport),
	}
	theirs := make([]uintptr, 100)
	n, _, _ := dll.NewProc("StandinLayout").Call(uintptr(unsafe.Pointer(&theirs[0])), 100)
	if !slices.Equal(ours, theirs[:n]) {
		t.Errorf("ours   %v\nheader %v", ours, theirs[:n])
	}
	t.Logf("%d sizes and offsets equal", n)
}

func registration() text.ApprovalRegisterKey {
	return text.ApprovalRegisterKey{Server: text.ID{1}, Person: "1", Username: "Ján Novák", OneTimeValue: text.OneTimeValue{Random: text.Random(random())}}
}

// The main result: registered on "Windows", used there and "on the Mac" with the same key. The
// same check accepts both, and the secret is the same.
func TestWindowsAndMacAgree(t *testing.T) {
	for _, version := range []uint32{4, 5, 6, 7, 8, 9} {
		m := softkey.NewMaker("Software root")
		k, _, soft := setup(t, version, good(m))
		v := registration()
		object, err := k.Register(ctx, v, [][]byte{random()})
		if err != nil {
			t.Fatal(version, err)
		}
		res, err := m.Policy().Check(v, object, nil)
		if err != nil {
			t.Fatal(version, err)
		}
		keys := []approval.Key{{Person: "2", Credential: random(), Public: res.Public}, res.Key}
		mac, _, err := plug(soft)
		if err != nil {
			t.Fatal(err)
		}
		play := text.ApprovalOpenRecording{MainKey: text.Fingerprint{1}, App: text.Hash{1}, Session: text.ID{1}, Person: "1", Username: "test", Reason: "a test", OneTimeValue: text.OneTimeValue{Random: text.Random(random())}}
		salt, err := approval.Salt(text.Random(random()))
		if err != nil {
			t.Fatal(err)
		}
		var secrets []string
		for name, way := range map[string]securitykey.Token{"Windows": k, "Mac": mac} {
			for range 2 {
				s, secret, err := way.Sign(ctx, play, keys, &salt)
				if err != nil {
					t.Fatal(version, name, err)
				}
				if by, has, err := approval.Check(keys, play, s); err != nil || !has || by.Person != res.Person {
					t.Error(version, name, has, err)
				}
				secrets = append(secrets, string(secret))
			}
		}
		if len(secrets[0]) != 32 || secrets[0] != secrets[1] || secrets[1] != secrets[2] || secrets[2] != secrets[3] {
			t.Errorf("version %d: different secrets", version)
		}
		// The trap: without the flag Windows hashes the salt first.
		k.forgetRawSalt = true
		if _, secret, err := k.Sign(ctx, play, keys, &salt); err != nil || string(secret) == secrets[0] {
			t.Error("the flag makes no difference, so this test proves nothing:", err)
		}
		k.forgetRawSalt = false
		// A plain approval without a secret.
		s, secret, err := k.Sign(ctx, play, keys, nil)
		if err != nil || secret != nil {
			t.Fatal(err)
		}
		if _, has, err := approval.Check(keys, play, s); err != nil || has {
			t.Error(has, err)
		}
		if soft.Stored != 0 {
			t.Error("something was stored")
		}
		mac.Close()
	}
}

func TestErrorsOfWindows(t *testing.T) {
	m := softkey.NewMaker("Software root")
	cfg := good(m)
	never := false
	cfg.Touch = func(c context.Context) byte {
		if never {
			return softkey.WaitForCancel(c)
		}
		return softkey.Touched
	}
	k, w, _ := setup(t, 9, cfg)
	v := registration()
	object, err := k.Register(ctx, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Policy().Check(v, object, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []approval.Key{res.Key}
	if _, err := k.Register(ctx, v, [][]byte{res.Credential}); !errors.Is(err, securitykey.ErrRegistered) {
		t.Error("registered twice:", err)
	}
	if _, _, err := k.Sign(ctx, v, []approval.Key{{Person: "2", Credential: random(), Public: res.Public}}, nil); !errors.Is(err, securitykey.ErrUnknown) {
		t.Error("unknown:", err)
	}
	if _, _, err := k.Sign(ctx, v, nil, nil); err == nil {
		t.Error("signed without a list")
	}
	w.stored = true
	if _, err := k.Register(ctx, v, nil); err == nil {
		t.Error("something was stored on the key and nobody said so")
	}
	w.stored = false

	never = true
	c, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	start := time.Now()
	if _, _, err := k.Sign(c, v, keys, nil); !errors.Is(err, securitykey.ErrCancelled) {
		t.Error("cancel:", err)
	}
	if d := time.Since(start); d > time.Second || w.cancels == 0 {
		t.Error("cancelling took", d)
	}
	if _, _, err := k.Sign(c, v, keys, nil); !errors.Is(err, securitykey.ErrCancelled) {
		t.Error("cancelled before it started:", err)
	}
}

func TestOldWindows(t *testing.T) {
	dll := standin(t)
	dll.NewProc("StandinSetup").Call(callback(), 3)
	if _, err := open(dll); err == nil {
		t.Error("version 3 can't return secrets, but was accepted")
	}
}

// The real webauthn.dll: only its version number is read.
func TestRealVersion(t *testing.T) {
	k, err := Open()
	if err != nil {
		t.Skip(err)
	}
	t.Logf("webauthn.dll has API version %d", k.API)
}
