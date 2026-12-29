package text_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/text"
)

// take takes a text apart into its label and the values of its fields, join puts it together.
func take(b []byte) (label []byte, values [][]byte) {
	label, rest, _ := bytes.Cut(b, []byte{0})
	n := binary.BigEndian.Uint16(rest)
	rest = rest[2:]
	for range n {
		l := binary.BigEndian.Uint32(rest)
		values, rest = append(values, rest[4:4+l]), rest[4+l:]
	}
	return label, values
}

func join(label []byte, count int, values [][]byte) []byte {
	b := binary.BigEndian.AppendUint16(append(bytes.Clone(label), 0), uint16(count))
	for _, v := range values {
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
	}
	return b
}

// Every field of every text: changed, missing, empty, too long, moved.
func TestEveryField(t *testing.T) {
	for _, e := range examples {
		t.Run(text.Label(e.value), func(t *testing.T) {
			b, err := text.Bytes(e.value)
			if err != nil {
				t.Fatal(err)
			}
			label, values := take(b)
			n := len(values)
			if !bytes.Equal(join(label, n, values), b) {
				t.Fatal("the test itself is wrong")
			}
			refused := func(what string, i int, b []byte) {
				t.Helper()
				if _, err := e.read(b); err == nil {
					t.Errorf("field %d of %d: accepted %s", i+1, n, what)
				}
			}
			with := func(i int, v []byte) [][]byte { c := slices.Clone(values); c[i] = v; return c }
			for i, v := range values {
				// A changed value is refused or read as another one, so it never passes for the first.
				for _, bit := range []int{0, len(v) - 1} {
					c := bytes.Clone(v)
					c[bit] ^= 1
					if got, err := e.read(join(label, n, with(i, c))); err == nil && reflect.DeepEqual(got, normal(e.value)) {
						t.Errorf("field %d of %d: a change isn't noticed", i+1, n)
					}
				}
				refused("a missing one", i, join(label, n-1, slices.Delete(slices.Clone(values), i, i+1)))
				refused("a missing one with the old number", i, join(label, n, slices.Delete(slices.Clone(values), i, i+1)))
				refused("an empty one", i, join(label, n, with(i, nil)))
				refused("one of more than 1 MB", i, join(label, n, with(i, bytes.Repeat([]byte("a"), 1<<20+1))))
				if i+1 < n && !bytes.Equal(v, values[i+1]) {
					c := slices.Clone(values)
					c[i], c[i+1] = c[i+1], c[i]
					if got, err := e.read(join(label, n, c)); err == nil && reflect.DeepEqual(got, normal(e.value)) {
						t.Errorf("fields %d and %d of %d: changing places isn't noticed", i+1, i+2, n)
					}
				}
				refused("the same one twice", i, join(label, n+1, slices.Insert(slices.Clone(values), i, v)))
			}
			refused("one more", n, join(label, n+1, append(slices.Clone(values), []byte("x"))))
			refused("a byte behind the end", n, append(bytes.Clone(b), 0))
			for cut := range min(len(b), 400) {
				if _, err := e.read(b[:len(b)-1-cut]); err == nil {
					t.Errorf("accepted without the last %d bytes", cut+1)
				}
			}
			for _, other := range examples {
				if _, err := other.read(b); err == nil && text.Label(other.value) != text.Label(e.value) {
					t.Errorf("read as %s", text.Label(other.value))
				}
			}
			refused("another version", n, join([]byte(string(label[:len(label)-1])+"2"), n, values))
			refused("a longer label", n, join([]byte(string(label)+"0"), n, values))
		})
	}
}

// stored borrows the label of a text, but has one more field.
type stored struct {
	text.PaperTest
	Extra string
}

// A type of another package that embeds one of ours has its label without defining it.
func TestOnlyTypesOfThisPackage(t *testing.T) {
	ours := text.PaperTest{PaperHead: text.PaperHead{MainKey: vectors.Fingerprint("main key")}, Random: random("test")}
	b := vectors.Must(text.Bytes(ours))
	label, values := take(b)
	longer := join(label, len(values)+1, append(values, []byte("x")))
	for name, v := range map[string]text.Labeled{"embedded": stored{ours, "x"}, "embedded without a name": struct{ text.PaperTest }{ours}, "pointer": &ours} {
		if _, err := text.Bytes(v); err == nil {
			t.Errorf("written: %s", name)
		}
		if _, err := vectors.Key("signer").Sign(v); err == nil {
			t.Errorf("signed: %s", name)
		}
	}
	if _, err := text.Read[stored](longer); err == nil {
		t.Error("read: embedded")
	}
	if _, err := text.Read[struct{ text.PaperTest }](b); err == nil {
		t.Error("read: embedded without a name")
	}
	if _, err := text.Read[*text.PaperTest](b); err == nil {
		t.Error("read: pointer")
	}
}

func TestPairJSON(t *testing.T) {
	want := vectors.Pair("main key")
	b := vectors.Must(json.Marshal(want))
	var got text.Pair
	if err := json.Unmarshal(b, &got); err != nil || got != want {
		t.Fatal("read differently", err)
	}
	pq, classic := base64.RawURLEncoding.EncodeToString(want.PQ[:]), base64.RawURLEncoding.EncodeToString(want.Classic[:])
	for name, halves := range map[string][]string{"nothing": {}, "one half": {pq}, "the other half": {classic}, "changed places": {classic, pq}, "a third one": {pq, classic, classic},
		"too short": {pq[:len(pq)-4], classic}, "the classic one too short": {pq, classic[:len(classic)-4]}, "not base64": {pq, "?" + classic[1:]}} {
		before := got
		if err := json.Unmarshal(vectors.Must(json.Marshal(halves)), &got); err == nil {
			t.Errorf("accepted: %s", name)
		}
		if got != before {
			t.Errorf("%s: something changed", name)
		}
	}
}

func FuzzRead(f *testing.F) {
	read := map[string]example{}
	for _, e := range examples {
		b, err := text.Bytes(e.value)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
		read[text.Label(e.value)] = e
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		e, ok := read[text.LabelOf(b)]
		if !ok {
			return
		}
		v, err := e.read(b)
		if err != nil {
			return
		}
		// Whatever is accepted has exactly one form.
		if again, err := text.Bytes(v); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("read, but written differently: %v", err)
		}
	})
}
