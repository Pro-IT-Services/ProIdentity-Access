package lock_test

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/lock"
	"proidentity/remote/text"
)

func key(name string) hpke.PrivateKey {
	s := vectors.Seed(name)
	return vectors.Must(lock.ParseKey(s[:]))
}

func to(name string) text.LockFor {
	return text.LockFor{Server: vectors.ID("server"), Recipient: text.Hash(vectors.Seed(name + "'s keys")), Item: "agent 1"}
}

func TestSealAndOpen(t *testing.T) {
	k := vectors.Must(lock.NewKey())
	if stored := vectors.Must(lock.ParseKey(vectors.Must(k.Bytes()))); lock.Public(stored) != lock.Public(k) {
		t.Fatal("the stored key is another one")
	}
	what, data := text.LockTunnelSecret{LockFor: to("agent")}, []byte("32 bytes that nobody else learns")
	locked := vectors.Must(lock.Seal(lock.Public(k), what, data))
	if len(locked) != 1+1120+len(data)+16 || locked[0] != 1 {
		t.Errorf("%d bytes, method %d", len(locked), locked[0])
	}
	if got, err := lock.Open(k, what, locked, sha256.Sum256(locked)); err != nil || !bytes.Equal(got, data) {
		t.Fatal(got, err)
	}
	if again := vectors.Must(lock.Seal(lock.Public(k), what, data)); bytes.Equal(again, locked) {
		t.Error("the same bytes twice")
	}

	refused := func(name string, k hpke.PrivateKey, what text.Lock, locked []byte) {
		t.Helper()
		if _, err := lock.Open(k, what, locked, sha256.Sum256(locked)); err == nil {
			t.Errorf("opened: %s", name)
		}
	}
	other := func(change func(*text.LockFor)) text.Lock {
		w := what
		change(&w.LockFor)
		return w
	}
	refused("with another key", key("other"), what, locked)
	refused("for another purpose", k, text.LockKeyPart{LockFor: what.LockFor}, locked)
	refused("for another server", k, other(func(l *text.LockFor) { l.Server = vectors.ID("other") }), locked)
	refused("for another recipient", k, other(func(l *text.LockFor) { l.Recipient = text.Hash{1} }), locked)
	refused("for another item", k, other(func(l *text.LockFor) { l.Item = "agent 2" }), locked)
	refused("without a server", k, other(func(l *text.LockFor) { l.Server = text.ID{} }), locked)
	refused("nothing", k, what, nil)
	refused("only the method", k, what, locked[:1])
	refused("cut off in the key", k, what, locked[:1000])
	refused("without the end", k, what, locked[:len(locked)-1])
	for _, i := range []int{0, 1, 600, 1120, 1121, len(locked) - 1} {
		b := bytes.Clone(locked)
		b[i] ^= 2
		refused("changed", k, what, b)
	}
	if _, err := lock.Seal(text.HPKEKey(bytes.Repeat([]byte{0xff}, 1216)), what, data); err == nil {
		t.Error("locked for a key that can't be one")
	}
	if _, err := lock.Seal(lock.Public(k), text.LockTunnelSecret{}, data); err == nil {
		t.Error("locked for nobody")
	}
}

// Anybody can lock something for a public key, so what counts is what the sender signed.
func TestOnlySignedBytes(t *testing.T) {
	k, what := key("agent"), text.LockTunnelSecret{LockFor: to("agent")}
	genuine, foreign := vectors.Must(lock.Seal(lock.Public(k), what, []byte("genuine"))), vectors.Must(lock.Seal(lock.Public(k), what, []byte("foreign")))
	if _, err := lock.Open(k, what, foreign, sha256.Sum256(genuine)); err == nil {
		t.Error("opened something else than the sender signed")
	}
}

type vector struct {
	Seed      string `json:"private_key"`
	Public    string `json:"public_key"`
	Item      string `json:"item"`
	Server    string `json:"server"`
	Recipient string `json:"recipient"`
	Data      string `json:"data"`
	Locked    string `json:"locked"`
}

// Go makes other bytes every time, so the file is only opened. If this fails after an
// update of Go, the draft behind HPKE has changed: then a method 2 is needed, and method 1
// must go on opening these bytes.
func TestVector(t *testing.T) {
	b64, seed := base64.RawURLEncoding, vectors.Seed("locked")
	k, what := key("locked"), text.LockTunnelSecret{LockFor: to("agent")}
	public := lock.Public(k)
	if *vectors.Update {
		locked := vectors.Must(lock.Seal(public, what, []byte("a shared secret with 32 bytes ..")))
		vectors.Check(t, "locked", vector{b64.EncodeToString(seed[:]), b64.EncodeToString(public[:]), what.Item, what.Server.String(),
			b64.EncodeToString(what.Recipient[:]), "a shared secret with 32 bytes ..", b64.EncodeToString(locked)})
	}
	var v vector
	vectors.Load(t, "locked", &v)
	if v.Public != b64.EncodeToString(public[:]) || v.Server != what.Server.String() || v.Recipient != b64.EncodeToString(what.Recipient[:]) || v.Item != what.Item {
		t.Error("the file has other keys or fields")
	}
	locked := vectors.Must(b64.DecodeString(v.Locked))
	if got, err := lock.Open(k, what, locked, sha256.Sum256(locked)); err != nil || string(got) != v.Data {
		t.Errorf("%q, %v", got, err)
	}
}

func FuzzOpen(f *testing.F) {
	k, what := key("agent"), text.LockTunnelSecret{LockFor: to("agent")}
	f.Add(vectors.Must(lock.Seal(lock.Public(k), what, []byte("data"))))
	f.Fuzz(func(t *testing.T, b []byte) {
		if data, err := lock.Open(k, what, b, sha256.Sum256(b)); err == nil && string(data) != "data" {
			t.Fatal("opened something that nobody locked")
		}
	})
}
