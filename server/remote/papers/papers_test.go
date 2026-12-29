package papers_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

var authority = vectors.Must(link.NewAuthority(vectors.ID("server"), vectors.Key("authority"), time.Now()))

var recovery = lock.Public(vectors.Must(lock.NewKey()))

func head(mainKey string, number uint64) text.PaperHead {
	return text.PaperHead{MainKey: vectors.Fingerprint(mainKey), Number: number, Made: 1798286400}
}

func workingKeys(mainKey string, number uint64) text.PaperWorkingKeys {
	return text.PaperWorkingKeys{PaperHead: head(mainKey, number), PQAuthority: authority.PQ, ClassicAuthority: authority.Classic, Tickets: vectors.Pair("tickets"),
		Settings: vectors.Pair("settings"), Rights: vectors.Pair("rights"), Control: vectors.ID("control"), Relay: vectors.ID("relay"), Tunnel: text.WireGuardKey{1}}
}

func address(mainKey string, number uint64) text.PaperAddress {
	return text.PaperAddress{PaperHead: head(mainKey, number), Address: "https://access.example.com"}
}

func successor(mainKey string, number uint64, next string) text.PaperSuccessor {
	return text.PaperSuccessor{PaperHead: head(mainKey, number), Keys: vectors.Pair(next), Parts: []text.PartHolder{{Part: 1, Holder: "paper"}}}
}

func signed(by string, p text.Paper) text.Signed { return vectors.Must(vectors.Key(by).Sign(p)) }

// step is one paper and whether it counts after those before it.
type step struct {
	name string
	by   string
	p    text.Paper
	want string // "" = counts, "old" = ErrNotNewer, "no" = any other error
}

func run(t *testing.T, k papers.Known, steps []step) papers.Known {
	t.Helper()
	for _, s := range steps {
		p, after, err := k.Accept(signed(s.by, s.p))
		got := "no"
		if err == nil {
			got = ""
		} else if errors.Is(err, papers.ErrNotNewer) {
			got = "old"
		}
		if got != s.want {
			t.Fatalf("%s: %q (%v), expected %q", s.name, got, err, s.want)
		}
		if err == nil && !reflect.DeepEqual(p, s.p) {
			t.Errorf("%s: returned as %+v", s.name, p)
		}
		if err != nil && (p != nil || !reflect.DeepEqual(after, k)) {
			t.Errorf("%s: something changed", s.name)
		}
		k = after
	}
	return k
}

func TestNumbers(t *testing.T) {
	run(t, papers.Known{MainKey: vectors.Pair("one")}, []step{
		{"the first one", "one", workingKeys("one", 5), ""},
		{"the same again", "one", workingKeys("one", 5), "old"},
		{"a lower one", "one", workingKeys("one", 4), "old"},
		{"a higher one", "one", workingKeys("one", 6), ""},
		{"the one before again", "one", workingKeys("one", 5), "old"},
		{"every kind counts by itself", "one", address("one", 1), ""},
		{"a recovery key", "one", text.PaperRecoveryKey{PaperHead: head("one", 1), Method: 1, Key: recovery}, ""},
		{"signed by somebody else", "two", workingKeys("one", 7), "no"},
		{"signed by somebody else, who says so", "two", workingKeys("two", 7), "no"},
		{"names another main key", "one", workingKeys("two", 7), "no"},
		{"a test paper is never kept", "one", text.PaperTest{PaperHead: head("one", 1), Random: text.Random{1}}, "no"},
	})
}

// A device that slept through two changes of the main key gets all steps in order.
func TestTwoSuccessors(t *testing.T) {
	one := run(t, papers.Known{MainKey: vectors.Pair("one")}, []step{
		{"list", "one", workingKeys("one", 5), ""},
		{"address", "one", address("one", 2), ""},
		{"the third key before the second", "two", successor("two", 1, "three"), "no"},
	})
	two := run(t, one, []step{
		{"successor", "one", successor("one", 1, "two"), ""},
		{"a new paper of the old main key", "one", workingKeys("one", 9), "no"},
		{"the old main key names another successor", "one", successor("one", 2, "evil"), "no"},
		{"a lower number of the new one", "two", workingKeys("two", 4), "old"},
		{"the same number of the new one", "two", workingKeys("two", 5), ""},
		{"once more", "two", workingKeys("two", 5), "old"},
		{"address with the same number", "two", address("two", 2), ""},
	})
	if two.MainKey != vectors.Pair("two") || one.MainKey != vectors.Pair("one") {
		t.Error("the wrong main key is known")
	}
	three := run(t, two, []step{
		{"second successor with the same number as the first", "two", successor("two", 1, "three"), ""},
		{"the list of the second one", "two", workingKeys("two", 6), "no"},
		{"the list of the first one", "one", workingKeys("one", 5), "no"},
		{"the same number under the third main key", "three", workingKeys("three", 5), ""},
		{"a lower address", "three", address("three", 1), "old"},
		{"a higher address, without the one in between", "three", address("three", 3), ""},
		{"the first main key comes back", "one", successor("one", 9, "one"), "no"},
	})
	if n := three.Newest["working-keys"]; n != (papers.Number{MainKey: vectors.Fingerprint("three"), Number: 5}) {
		t.Errorf("%+v", n)
	}
	// Straight from the first to the third.
	run(t, one, []step{{"1 to 2", "one", successor("one", 1, "two"), ""}, {"2 to 3", "two", successor("two", 1, "three"), ""}, {"list", "three", workingKeys("three", 5), ""}})
}

// Whoever took these over would have thrown away the working ones before them.
func TestUnusableKeys(t *testing.T) {
	broken := vectors.Pair("x")
	broken.Classic[90] ^= 1
	keys := func(change func(*text.PaperWorkingKeys)) text.Paper { p := workingKeys("one", 6); change(&p); return p }
	next := successor("one", 1, "two")
	next.Keys = broken
	at := func(s string) text.Paper { return text.PaperAddress{PaperHead: head("one", 1), Address: s} }
	run(t, papers.Known{MainKey: vectors.Pair("one")}, []step{
		{"good", "one", workingKeys("one", 5), ""},
		{"authorities exchanged", "one", keys(func(p *text.PaperWorkingKeys) { p.PQAuthority, p.ClassicAuthority = p.ClassicAuthority, p.PQAuthority }), "no"},
		{"ticket key", "one", keys(func(p *text.PaperWorkingKeys) { p.Tickets = broken }), "no"},
		{"settings key", "one", keys(func(p *text.PaperWorkingKeys) { p.Settings = broken }), "no"},
		{"rights key", "one", keys(func(p *text.PaperWorkingKeys) { p.Rights = broken }), "no"},
		{"scan service's key", "one", keys(func(p *text.PaperWorkingKeys) { p.Scan = &broken }), "no"},
		{"good, with a scan service", "one", keys(func(p *text.PaperWorkingKeys) { p.Scan = &p.Rights }), ""},
		{"main key", "one", next, "no"},
		{"recovery key for an unknown method", "one", text.PaperRecoveryKey{PaperHead: head("one", 1), Method: 2, Key: recovery}, "no"},
		{"recovery key that isn't one", "one", text.PaperRecoveryKey{PaperHead: head("one", 1), Method: 1, Key: text.HPKEKey(bytes.Repeat([]byte{0xff}, 1216))}, "no"},
		{"address without encryption", "one", at("http://access.example.com"), "no"},
		{"address without a server", "one", at("https://"), "no"},
		{"address with only a port", "one", at("https://:443"), "no"},
		{"address with a space", "one", at("https://access example.com"), "no"},
		{"address with a port", "one", at("https://access.example.com:8443"), ""},
	})
}

// A signed text that isn't a paper, and a paper that was changed.
func TestNotAPaper(t *testing.T) {
	k := papers.Known{MainKey: vectors.Pair("one")}
	state := vectors.Must(vectors.Key("one").Sign(text.SettingsStateNumber{MainKey: vectors.Fingerprint("one"), List: 1, State: 1}))
	changed := signed("one", address("one", 1))
	changed.Text = append([]byte(nil), changed.Text...)
	changed.Text[len(changed.Text)-1] ^= 1
	for name, s := range map[string]text.Signed{"another text": state, "changed": changed, "empty": {}} {
		if _, _, err := k.Accept(s); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func FuzzAccept(f *testing.F) {
	k, genuine := papers.Known{MainKey: vectors.Pair("one")}, map[string]bool{}
	for _, p := range []text.Paper{address("one", 1), successor("one", 1, "two")} { // the same in every process
		s := signed("one", p)
		genuine[string(s.Text)] = true
		f.Add(s.Text, s.PQ[:], s.Classic)
	}
	f.Fuzz(func(t *testing.T, b, pq, classic []byte) {
		s := text.Signed{Text: b, Classic: classic}
		copy(s.PQ[:], pq)
		if _, _, err := k.Accept(s); err == nil && !genuine[string(b)] {
			t.Fatal("accepted something that nobody signed")
		}
	})
}
