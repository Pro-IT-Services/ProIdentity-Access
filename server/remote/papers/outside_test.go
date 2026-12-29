package papers_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Only whoever has an installer or a line hears who the server is.
func TestAsksFor(t *testing.T) {
	main := vectors.Pair("main key")
	c := vectors.Must(papers.LineCode(papers.NewJoinCode(), main, vectors.ID("group")))
	key, ok := strings.CutPrefix(vectors.Must(papers.ServerQuery(c)), "?key=")
	if !ok || !papers.AsksFor(key, main) || !papers.AsksFor(strings.ToLower(key), main) {
		t.Errorf("our own installer: %q", key)
	}
	if strings.Contains(c[:len(key)], key) || strings.ContainsAny(key, "&=#%/ ") {
		t.Errorf("%q isn't only the code of the main key", key)
	}
	for _, k := range []string{"", key[1:], key + "0", vectors.Must(papers.ServerQuery(vectors.Must(papers.LineCode(papers.NewJoinCode(), vectors.Pair("another"), text.ID{}))))[5:]} {
		if papers.AsksFor(k, main) {
			t.Errorf("a stranger with %q", k)
		}
	}
	if _, err := papers.ServerQuery("x"); err == nil {
		t.Error("a code that isn't complete")
	}
	// The same with a question: the server can tell a stranger from a device whose keys it has forgotten.
	other := vectors.Must(vectors.Key("agent").Sign(text.QuestionStatus{AgentVersion: "0.9.0", QuestionHead: text.QuestionHead{MainKey: vectors.Fingerprint("another"), Keys: text.Hash{1}, Random: text.Random{1}, List: 1}}))
	unknown := func(text.Hash) (text.Pair, bool) { return text.Pair{}, false }
	if _, err := papers.OpenQuestion[text.QuestionStatus](vectors.Fingerprint("main key"), other, unknown); !errors.Is(err, papers.ErrOtherServer) {
		t.Error(err)
	}
	if _, err := papers.OpenQuestion[text.QuestionStatus](vectors.Fingerprint("another"), other, unknown); !errors.Is(err, papers.ErrUnknownKeys) {
		t.Error(err)
	}
}

func TestOutside(t *testing.T) {
	for a, want := range map[string]bool{"vpn.example.com:51850": true, "198.51.100.7:443": true, "[2001:db8::1]:51850": true,
		"vpn.example.com": false, "vpn.example.com:0": false, "vpn.example.com:99999": false, "https://vpn.example.com:51850": false, "a b:1": false, ":51850": false, "": false, "x;y:1": false} {
		if err := (papers.SetOutside{On: true, Address: a}).Check(); (err == nil) != want {
			t.Errorf("tunnel at %q: %v", a, err)
		}
	}
	for a, want := range map[string]bool{"https://vpn.example.com": true, "https://vpn.example.com:8443": true, "https://198.51.100.7": true,
		"https://192.168.1.10": false, "https://server": false, "https://localhost": false, "http://vpn.example.com": false} {
		if err := papers.CheckOutside(a); (err == nil) != want {
			t.Errorf("installer for %q: %v", a, err)
		}
	}
	n := papers.NewInstaller{Group: vectors.ID("group"), Computers: 1, Days: 1, Outside: true}
	if err := n.Check(); err != nil {
		t.Error(err)
	}
	if n.Own = true; n.Check() == nil {
		t.Error("people add their own computer from outside")
	}
	// An older agent reads the answer as before.
	var s papers.Server
	b := vectors.Must(json.Marshal(papers.AgentServer{Server: papers.Server{MainKey: vectors.Pair("main key")}}))
	if err := json.Unmarshal(b, &s); err != nil || s.MainKey != vectors.Pair("main key") {
		t.Error("the server isn't in its place:", err)
	}
}
