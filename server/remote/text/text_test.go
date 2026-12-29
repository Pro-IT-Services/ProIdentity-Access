package text

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sample has a field of every type.
type sample struct {
	head
	Text   string
	Flag   bool
	Bytes  []byte
	List   []string
	Opt    *ID
	Record inner
	Many   []inner
}

type head struct{ Num uint64 }

type inner struct {
	ID   ID
	Name string
}

func (sample) label() string { return "test/sample/v1" }

func good() sample {
	return sample{head{1}, "Účtovňa", true, []byte{0}, []string{"a", "b"}, &ID{1}, inner{ID{2}, "x"}, []inner{{ID{3}, "y"}}}
}

// The format written out by hand, once.
func TestExactBytes(t *testing.T) {
	b, err := Bytes(good())
	if err != nil {
		t.Fatal(err)
	}
	id := func(first string) string { return first + strings.Repeat("00", 15) }
	hand := strings.Join([]string{
		hex.EncodeToString([]byte("test/sample/v1")), "00", "0008",
		"00000008", "0000000000000001",
		"0000000a", "c39ac48d746f76c58861",
		"00000003", hex.EncodeToString([]byte("yes")),
		"00000001", "00",
		"0000000c", "0002", "00000001", "61", "00000001", "62",
		"00000016", "0001", "00000010", id("01"),
		"0000001b", "0002", "00000010", id("02"), "00000001", "78",
		"00000021", "0001", "0000001b", "0002", "00000010", id("03"), "00000001", "79",
	}, "")
	if got := hex.EncodeToString(b); got != hand {
		t.Errorf("got\n%s\nexpected\n%s", got, hand)
	}
	back, err := Read[sample](b)
	if err != nil || !reflect.DeepEqual(back, good()) {
		t.Errorf("read %+v, %v", back, err)
	}
}

// What can't be written, and the same bytes when somebody else has written them.
func TestRefusedValues(t *testing.T) {
	long := strings.Repeat("a", maxField+1)
	for name, change := range map[string]func(*sample){
		"empty text":                 func(s *sample) { s.Text = "" },
		"empty text in a list":       func(s *sample) { s.List = []string{"a", ""} },
		"not UTF-8":                  func(s *sample) { s.Text = "a\xff" },
		"half a surrogate":           func(s *sample) { s.Text = "\xed\xa0\x80" },
		"not in form NFC":            func(s *sample) { s.Text = "U\u0301" },
		"not in form NFC, in a list": func(s *sample) { s.Many[0].Name = "\u212b" },
		"empty bytes":                func(s *sample) { s.Bytes = nil },
		"forgotten ID":               func(s *sample) { s.Record.ID = ID{} },
		"forgotten ID in an opt":     func(s *sample) { s.Opt = &ID{} },
		"text too long":              func(s *sample) { s.Text = long },
		"bytes too long":             func(s *sample) { s.Bytes = []byte(long) },
		"list too long":              func(s *sample) { s.List = slices.Repeat([]string{long[:1<<18]}, 4) },
		"too many values":            func(s *sample) { s.List = slices.Repeat([]string{"a"}, 1<<16) },
	} {
		s := good()
		change(&s)
		if _, err := Bytes(s); err == nil {
			t.Errorf("%s: written", name)
		} else {
			t.Log(err)
		}
	}
	s := good()
	s.Text = long[:maxField]
	b, err := Bytes(s)
	if err != nil {
		t.Fatal("exactly 1 MB:", err)
	}
	if _, err := Read[sample](b); err != nil {
		t.Fatal("exactly 1 MB:", err)
	}
}

func TestRefusedBytes(t *testing.T) {
	num, id, list := make([]byte, 8), bytes.Repeat([]byte{1}, 16), func(values ...string) []byte {
		b := binary.BigEndian.AppendUint16(nil, uint16(len(values)))
		for _, v := range values {
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
		}
		return b
	}
	parts := func() [][]byte {
		return [][]byte{num, []byte("a"), []byte("yes"), {0}, list("a"), list(string(id)), list(string(id), "x"), list(string(list(string(id), "y")))}
	}
	write := func(p [][]byte) []byte {
		s := make([]string, len(p))
		for i := range p {
			s[i] = string(p[i])
		}
		return append([]byte("test/sample/v1\x00"), list(s...)...)
	}
	if _, err := Read[sample](write(parts())); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name  string
		field int
		value []byte
	}{
		{"num of 7 bytes", 0, num[1:]},
		{"num of 9 bytes", 0, append([]byte{0}, num...)},
		{"text that isn't UTF-8", 1, []byte("a\xff")},
		{"text not in form NFC", 1, []byte("U\u0301")},
		{"flag in capitals", 2, []byte("Yes")},
		{"flag that is something else", 2, []byte("1")},
		{"list with fewer values than it says", 4, list("a", "b")[:7]},
		{"list with bytes behind the end", 4, append(list("a"), 0)},
		{"list cut off in the length", 4, list("a")[:4]},
		{"list of one byte", 4, []byte{0}},
		{"list with an empty text", 4, list("")},
		{"opt with two values", 5, list(string(id), string(id))},
		{"opt with an ID of 15 bytes", 5, list(string(id[1:]))},
		{"opt with an ID of 17 bytes", 5, list(string(id) + "x")},
		{"ID that is only zero", 5, list(string(make([]byte, 16)))},
		{"record with one field less", 6, list(string(id))},
		{"record with one field more", 6, list(string(id), "x", "y")},
		{"record in a list with one field less", 7, list(string(list(string(id))))},
	} {
		p := parts()
		p[x.field] = x.value
		if _, err := Read[sample](write(p)); err == nil {
			t.Errorf("%s: read", x.name)
		} else {
			t.Log(err)
		}
	}
}

// A text of more than 8 MB. No field is too long by itself.
func TestTextTooLong(t *testing.T) {
	one := megabyte{1}
	v := big{one, one, one, one, one, one, one, one}
	b, err := appendList([]byte("test/big/v1\x00"), fields(reflect.ValueOf(v)))
	if err != nil || len(b) <= maxText {
		t.Fatal(len(b), err)
	}
	if _, err := Bytes(v); err == nil {
		t.Error("written")
	}
	if _, err := Read[big](b); err == nil {
		t.Error("read")
	}
}

type big struct{ A, B, C, D, E, F, G, H megabyte }

type megabyte [1 << 20]byte

func (big) label() string { return "test/big/v1" }

func TestID(t *testing.T) {
	const s = "0123456789abcdef0123456789abcdef"
	if id, err := ParseID(s); err != nil || id.String() != s {
		t.Error(id, err)
	}
	for _, s := range []string{"", s[1:], s + "0", s + "00", strings.ToUpper(s), s[:31] + "g", "01234567-89ab-cdef-0123-456789abcdef"} {
		if _, err := ParseID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestCodes(t *testing.T) {
	h := Hash(sha256.Sum256([]byte("abc")))
	short, long := ShortCode(h), ListCode(h)
	if short != "Q9W1-DFWF-077Y-MGA1" || long != "Q9W1-DFWF-077Y-MGA1-83F5-VBH2-4ER0-6RD3" {
		t.Error(short, long)
	}
	for _, c := range []string{short, long} {
		loose := strings.NewReplacer("0", "o", "1", "l", "-", "").Replace(strings.ToLower(c))
		for _, typed := range []string{c, strings.ToLower(c), strings.ReplaceAll(c, "-", ""), strings.ReplaceAll(c, "-", " "), loose, strings.ReplaceAll(c, "1", "I")} {
			if got, err := TypedCode(typed); err != nil || got != c {
				t.Errorf("%q gives %q, %v", typed, got, err)
			}
		}
		for _, typed := range []string{"", c[1:], c + "0", c + "0000", strings.Replace(c, c[:1], "U", 1), c + "\n"} {
			if got, err := TypedCode(typed); err == nil {
				t.Errorf("%q accepted as %q", typed, got)
			}
		}
	}
}

func TestCheckName(t *testing.T) {
	for _, s := range []string{"SRV-DB01", "Účtovňa 1", "Gőz, ß, ľ, č", `a "quoted" \ name`, "名前", "ชื่อ", "עִבְרִית", "Büro 😀", "ភ្នំពេញ", "\u05e9\u05b8\u05bc\u05c1\u05dc\u05d5\u05b9\u05dd", strings.Repeat("a", 80), "a:/b", "http:/x"} {
		if err := CheckName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for name, s := range map[string]string{
		"empty": "", "81 bytes": strings.Repeat("a", 81), "41 letters with 82 bytes": strings.Repeat("č", 41), "not NFC": "Gu\u0308nter", "not UTF-8": "a\xff",
		"space in front": " a", "space behind": "a ", "two spaces": "a  b", "only a space": " ", "address": "https://example.com", "line break": "a\nb", "carriage return": "a\rb", "tab": "a\tb",
		"Unicode line break": "a\u2028b", "zero byte": "a\x00b", "next line": "a\u0085b", "right to left override": "a\u202eb", "isolate": "a\u2066b", "zero width space": "a\u200bb",
		"zero width joiner": "a\u200db", "soft hyphen": "a\u00adb", "byte order mark": "\ufeffa", "tag": "a\U000e0041b", "non-breaking space": "a\u00a0b", "wide space": "a\u3000b",
		"Hangul filler": "a\u3164b", "small Hangul filler": "a\uffa0b", "Hangul choseong filler": "a\u115fb", "blank Braille": "a\u2800b", "blank note": "a\U0001d159b",
		"variation selector": "a\ufe0fb", "variation selector 17": "a\U000e0100b", "grapheme joiner": "a\u034fb", "Mongolian selector": "a\u180bb", "private use": "a\ue000b", "unknown character": "a\u0378b",
		"Tifinagh joiner": "a\u2d7fb", "replaced object": "a\ufffcb", "Brahmi joiner": "a\U0001107fb", "full blank hieroglyph": "a\U00013441b", "half blank hieroglyph": "a\U00013442b",
		"only a blank hieroglyph": "\U00013441", "Khitan filler": "a\U00016fe4b", "Duployan selector": "a\U0001bc9db",
		"accent in front": "\u0301a", "only an accent": "\u0301", "vowel sign in front": "\u0e34a", "enclosing circle in front": "\u20dda",
		"four marks in a row": "S\u0333\u0333\u0333\u0333", "four different marks": "ax\u0323\u0333\u0301\u0489b",
		"marks that black out the field below": strings.Repeat("S"+strings.Repeat("\u0333", 12), 3),
	} {
		if err := CheckName(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Whatever a name looks like, everything from the first quotation mark on is this name.
func TestNameIn(t *testing.T) {
	for _, s := range []string{"nothing", "SSH, RDP", "List of working keys, number 4"} {
		if name, err := NameIn(s); err != nil || name != "" {
			t.Errorf("%s: %q, %v", s, name, err)
		}
	}
	for _, want := range []string{"Büro", "nothing", `the "old" group`, `", 5 devices`, `CORP\ann`, `\`, "Test”, RDP in group “Büro", "IT″, person ″Ann (ann)", "IT＂, person ＂Ann", "אב", "ann⎞ ⎛eve", "a\u200bb"} {
		if name, err := NameIn("SSH in group " + strconv.Quote(want)); err != nil || name != want {
			t.Errorf("%q instead of %q, %v", name, want, err)
		}
	}
	for what, s := range map[string]string{
		"two names": `SSH in group "Test", RDP in group "Büro"`, "our words behind the name": `group "אב", 5 devices`, "a space behind the name": `group "Büro" `,
		"no end": `group "Büro`, "only a quotation mark": `group "`, "nothing in it": `group ""`, "a name that isn't written by Quote": `group "the "old" group"`,
		"a second spelling": `group "B\u00fcro"`, "a line break": "group \"a\nb\"",
	} {
		if name, err := NameIn(s); err == nil || name != "" {
			t.Errorf("%s accepted: %q", what, name)
		}
	}
}

// The digest was made with golang.org/x/text v0.45.0 (norm.NFC.IsNormalString), which has
// the same Unicode version as Go 1.27: once every character alone, then 300,000 strings
// of characters that have something to do with normal forms.
func TestNFC(t *testing.T) {
	const want = "3c0d969c512aa0be9e1aa44a7c49fc7d7b1fd13ea1eb2796ff6eab65a329c06d"
	h := sha256.New()
	normalStrings(func(s string) {
		if isNFC(s) {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	})
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("differs from golang.org/x/text: %s", got)
	}
}

func normalStrings(do func(string)) {
	var special []rune
	for r := rune(0); r <= 0x10ffff; r++ {
		if r < 0xd800 || r > 0xdfff {
			do(string(r))
		}
	}
	special = append(special, []rune(nfcPairs+nfcOthers+nfcClasses)...)
	for r := rune(0x1100); r < 0x1200; r++ {
		special = append(special, r, r-0x1100+0xac00, 'a'+r%26)
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 300000 {
		s := make([]rune, 2+random.IntN(5))
		for i := range s {
			s[i] = special[random.IntN(len(special))]
		}
		do(string(s))
		if n := string(compose(decompose(string(s)))); n != string(s) {
			do(n)
		}
	}
}

func TestSignedJSON(t *testing.T) {
	s := Signed{Text: []byte("text?>"), PQ: [3309]byte{1}, Classic: []byte{0xff, 0xfe}}
	b, err := json.Marshal(map[string]any{"x": s})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"x":{"text":"dGV4dD8-","pq":"AQAA`) || !strings.HasSuffix(string(b), `AAA","classic":"__4"}}`) {
		t.Errorf("%s", b)
	}
	var back map[string]Signed
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back["x"], s) {
		t.Errorf("read %v", err)
	}
	for name, change := range map[string][2]string{
		"no text": {"dGV4dD8-", ""}, "signature too short": {`"AQAA`, `"`}, "no classic signature": {"__4", ""},
		"padding": {"__4", "__4="}, "other alphabet": {"dGV4dD8-", "dGV4dD8+"}, "a member missing": {`"pq":`, `"qp":`}, "not a text": {`"dGV4dD8-"`, "1"},
	} {
		if err := json.Unmarshal([]byte(strings.Replace(string(b), change[0], change[1], 1)), &back); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func FuzzTypedCode(f *testing.F) {
	f.Add("Q9W1-DFWF-07KY-MG80")
	f.Fuzz(func(t *testing.T, s string) {
		if c, err := TypedCode(s); err == nil {
			if again, err := TypedCode(c); err != nil || again != c || len(c) != 19 && len(c) != 39 {
				t.Fatalf("%q gives %q, that gives %q", s, c, again)
			}
		}
	})
}

func FuzzCheckName(f *testing.F) {
	f.Add("Účtovňa 1")
	f.Fuzz(func(t *testing.T, s string) {
		if CheckName(s) == nil && (s == "" || strings.ContainsAny(s, "\r\n\t\x00\u00a0\u202e\u200b") || len(s) > 80 || marks(s) > 3) {
			t.Fatalf("%q", s)
		}
	})
}

func FuzzSignedJSON(f *testing.F) {
	b, _ := json.Marshal(Signed{Text: []byte("text"), PQ: [3309]byte{1}, Classic: []byte{1}})
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		var s Signed
		if json.Unmarshal(b, &s) == nil && (len(s.Text) == 0 || len(s.Classic) == 0) {
			t.Fatal("a part is missing")
		}
	})
}
