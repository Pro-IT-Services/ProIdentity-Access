package fido_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"proidentity/remote/fido"
	"proidentity/remote/internal/vectors"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/sign"
)

var public = vectors.Key("security key").Classic.Public().(*ecdsa.PublicKey)

func cose() map[int]any {
	p := vectors.Must(public.Bytes())
	return map[int]any{1: 2, 3: fido.ES256, -1: 1, -2: p[1:33], -3: p[33:]}
}

func data(flags byte, tail ...[]byte) []byte {
	return append(append(bytes.Repeat([]byte{9}, 32), flags, 0, 0, 0, 1), bytes.Join(tail, nil)...)
}

func registration(credential, key []byte) []byte {
	return append(append(binary.BigEndian.AppendUint16([]byte("model number 016"), uint16(len(credential))), credential...), key...)
}

func TestParseAuthData(t *testing.T) {
	key, ext := softkey.Encode(cose()), softkey.Encode(map[string]any{"credProtect": 3})
	id := bytes.Repeat([]byte{1}, 1023)
	a, err := fido.ParseAuthData(data(0xc5, registration(id, key), ext))
	if err != nil || a.Name != [32]byte(bytes.Repeat([]byte{9}, 32)) || a.Flags != 0xc5 || a.Model != [16]byte([]byte("model number 016")) || !bytes.Equal(a.Credential, id) ||
		a.Public != vectors.Must(sign.P256Of(public)) || len(a.Extensions) != 1 {
		t.Fatalf("%+v, %v", a, err)
	}
	for name, b := range map[string][]byte{
		"an approval": data(0x05), "with an extension": data(0x85, ext), "a registration without extensions": data(0x45, registration(id, key)), "a passkey": data(0x1d),
	} {
		if _, err := fido.ParseAuthData(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"empty": nil, "36 bytes": data(0x05)[:36], "a byte behind the end": data(0x05, []byte{0}), "bytes behind an extension": data(0x85, ext, []byte{0}),
		"bytes behind a registration": data(0x45, registration(id, key), ext),
		"reserved flag 1":             data(0x07), "reserved flag 5": data(0x25), "copied, but not copyable": data(0x15),
		"extension announced, but missing": data(0x85), "empty extensions": data(0x85, softkey.Encode(map[string]any{})), "extensions that are none": data(0x85, []byte{0xf6}),
		"registration announced, but missing": data(0x45), "registration of 17 bytes": data(0x45, make([]byte, 17)),
		"no credential ID": data(0x45, registration(nil, key)), "credential ID of 1,024 bytes": data(0x45, registration(append(id, 1), key)),
		"credential ID longer than all": data(0x45, []byte("model number 016\x00\x05abcd")), "no public key": data(0x45, registration(id, nil)),
		"extension twice": data(0x85, append(append([]byte{0xa2}, ext[1:]...), ext[1:]...)),
	} {
		if _, err := fido.ParseAuthData(b); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Log(name+":", err)
		}
	}
}

// Exactly one form of a public key.
func TestPublicKey(t *testing.T) {
	other := vectors.Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	y := vectors.Must(other.PublicKey.Bytes())[33:]
	for name, change := range map[string]func(map[int]any){
		"another kind":   func(m map[int]any) { m[1] = 1 },
		"another method": func(m map[int]any) { m[3] = -35 },
		"another curve":  func(m map[int]any) { m[-1] = 2 },
		"no kind":        func(m map[int]any) { delete(m, 1); m[2] = 2 },
		"a sixth member": func(m map[int]any) { m[4] = 1 },
		"only four":      func(m map[int]any) { delete(m, -3) },
		"x too short":    func(m map[int]any) { m[-2] = m[-2].([]byte)[1:] },
		"y too long":     func(m map[int]any) { m[-3] = append([]byte{0}, m[-3].([]byte)...) },
		"a byte moved from x to y": func(m map[int]any) {
			x, y := m[-2].([]byte), m[-3].([]byte)
			m[-2], m[-3] = x[:31], append([]byte{x[31]}, y...)
		},
		"only a sign of y": func(m map[int]any) { m[-3] = true },
		"not on the curve": func(m map[int]any) { m[-3] = y },
	} {
		m := cose()
		change(m)
		if _, err := fido.ParseAuthData(data(0x45, registration([]byte{1}, softkey.Encode(m)))); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Log(name+":", err)
		}
	}
}

// What no key sends.
func TestUnmarshal(t *testing.T) {
	deep, list, pairs := any(1), make([]int, 257), map[int]int{}
	for range 7 {
		deep = []any{deep}
	}
	for i := range 65 {
		pairs[i] = 1
	}
	for name, b := range map[string][]byte{
		"a member twice":     {0xa2, 0x61, 'a', 1, 0x61, 'a', 2},
		"open length":        {0xbf, 0x61, 'a', 1, 0xff},
		"open byte string":   {0x5f, 0x41, 1, 0xff},
		"a tag":              {0xc1, 1},
		"a byte behind it":   {1, 0},
		"text without UTF-8": {0x61, 0xff},
		"nothing":            {},
		"cut off":            {0x42, 1},
		"7 levels":           softkey.Encode(deep),
		"257 values":         softkey.Encode(list),
		"65 members":         softkey.Encode(pairs),
	} {
		var v any
		if err := fido.Unmarshal(b, &v); err == nil {
			t.Errorf("%s: read as %v", name, v)
		}
	}
	var v struct {
		Format string `cbor:"fmt"`
	}
	for name, want := range map[string]string{"fmt": "x", "FMT": ""} {
		v.Format = ""
		if err := fido.Unmarshal(softkey.Encode(map[string]string{name: "x"}), &v); err != nil || v.Format != want {
			t.Errorf("%s is read as %q, %v", name, v.Format, err)
		}
	}
}

func TestBytes(t *testing.T) {
	key := cose()
	var numbers []uint16 // the right ones, but as a list
	for _, x := range key[-2].([]byte) {
		numbers = append(numbers, uint16(x))
	}
	for name, v := range map[string]any{"a list of numbers": numbers, "nothing": nil, "text": "x", "a number": 1} {
		var b fido.Bytes
		if err := fido.Unmarshal(softkey.Encode(v), &b); err == nil {
			t.Errorf("%s: read as %v", name, b)
		}
		var list []fido.Bytes
		if err := fido.Unmarshal(softkey.Encode([]any{[]byte{1}, v}), &list); err == nil {
			t.Errorf("%s in a list: read as %v", name, list)
		}
	}
	var b fido.Bytes
	if err := fido.Unmarshal([]byte{0x42, 1, 2}, &b); err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Error(b, err)
	}
	key[-2] = numbers
	if _, err := fido.ParseAuthData(data(0x45, registration([]byte{1}, softkey.Encode(key)))); err == nil {
		t.Error("a public key with a list of numbers")
	}
}

func FuzzParseAuthData(f *testing.F) {
	f.Add(data(0x05))
	f.Add(data(0xc5, registration([]byte{1}, softkey.Encode(cose())), softkey.Encode(map[string]any{"credProtect": 3})))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := fido.ParseAuthData(b)
		if err != nil {
			return
		}
		if a.Flags&0xc0 == 0 && len(b) != 37 || a.Has(fido.Registered) == (len(a.Credential) == 0) || a.Has(fido.Extended) == (len(a.Extensions) == 0) {
			t.Fatalf("%s gives %+v", hex.EncodeToString(b), a)
		}
		if a.Has(fido.Registered) {
			if _, err := sign.ParseP256(a.Public); err != nil {
				t.Fatal(err)
			}
		}
	})
}
