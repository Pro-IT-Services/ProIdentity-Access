package config

import (
	"errors"
	"strings"
	"testing"
)

// The window shows why a file can't be imported. A key without its "=" must not
// end up there.
func TestParseErrorDoesNotContainTheLine(t *testing.T) {
	_, err := ParseString("[Interface]\nPrivateKey: c2VjcmV0\n")
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("ParseString() error = %v", err)
	}
	if strings.Contains(err.Error(), "c2VjcmV0") {
		t.Errorf("the error contains the key: %v", err)
	}
}

// The sections can stand in any order, among some that this app doesn't know, and with
// comments. A peer that is left out would be missing without a word.
func TestSectionsInAnyOrder(t *testing.T) {
	const (
		iface  = "[Interface]\nPrivateKey = " + aKey + "\nAddress = 10.0.0.2/32\n"
		first  = "[Peer]\nPublicKey = " + aKey + "\nAllowedIPs = 10.0.0.0/24\n"
		second = "[Peer]\nPublicKey = " + aKey + "\nAllowedIPs = 10.1.0.0/24\n"
		other  = "[Notes]\nAuthor = someone\n"
	)
	usual, err := Check(iface + first + second)
	if err != nil {
		t.Fatal(err)
	}
	named := strings.NewReplacer("[Peer]", "[Peer] # name = office", "[Interface]", "[Interface] #1")
	for _, text := range []string{
		first + iface + second,
		first + second + iface,
		iface + first + other + second,
		iface + first + second + other,
		other + first + other + iface + other + second,
		"[Interface]\nAddress = 10.0.0.2/32\n" + first + second + "[Interface]\nPrivateKey = " + aKey + "\n",
		named.Replace(iface + first + second),
	} {
		cfg, err := Check(text)
		if err != nil {
			t.Errorf("%v for\n%s", err, text)
		} else if got := cfg.Format(); got != usual.Format() {
			t.Errorf("read as\n%s\nfrom\n%s", got, text)
		}
	}

	// What isn't quite a section header is refused, with its line.
	for _, header := range []string{"[Peer] ; name = office", "[Peer] name = office", "[Peer = office"} {
		_, err := Check(iface + first + strings.Replace(second, "[Peer]", header, 1))
		var problem *Problem
		if !errors.As(err, &problem) || problem.Line != 7 {
			t.Errorf("%q: %v, want line 7", header, err)
		}
	}
}
