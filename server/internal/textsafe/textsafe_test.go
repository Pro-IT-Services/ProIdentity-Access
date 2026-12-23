package textsafe

import (
	"strings"
	"testing"
	"unicode"
)

func TestCleanCannotBuildLinksNumbersOrLines(t *testing.T) {
	for _, in := range []string{
		"https://evil.example/login",
		"visit www.evil.com now",
		"evil.sk",
		"evil。com",
		"evil．com",
		"evil｡com",
		"evil․com",
		"mailto:someone@evil.org",
		"tel:+421900123456",
		"call 0900 123 456 now",
		"call +421-900-123-456",
		"sms:12345",
		"192.168.1.1/admin",
		"line1\nFAKE ALERT: act now",
		"abc‮gpj.exe",
		"zero​width",
	} {
		got := Clean(in, 200)
		if strings.ContainsAny(got, ".:/@+\\?&=%\n\r‮​。．｡․") {
			t.Errorf("%q -> %q keeps a character that can build a link", in, got)
		}
		digits := 0
		for _, r := range got {
			switch {
			case unicode.IsDigit(r):
				digits++
			case r != ' ' && r != '-' && r != '(' && r != ')':
				digits = 0
			}
			if digits >= 7 {
				t.Errorf("%q -> %q keeps a phone number", in, got)
				break
			}
		}
	}
}

func TestCleanKeepsOrdinaryNames(t *testing.T) {
	for in, want := range map[string]string{
		"Marko's Pixel 9":  "Marko's Pixel 9",
		"LAPTOP-AB12":      "LAPTOP-AB12",
		"DESKTOP_7 (work)": "DESKTOP_7 (work)",
		"  two   spaces  ": "two spaces",
		"Počítač Žofie":    "Počítač Žofie",
	} {
		if got := Clean(in, 200); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLineKeepsNamesAndBreaksLinks(t *testing.T) {
	for in, want := range map[string]string{
		"john.doe":                    "john.doe",
		"Connect: Office":             "Connect: Office",
		"Web sign-in, push approval.": "Web sign-in, push approval.",
	} {
		if got := Line(in, 100); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	got := Line("see https://evil.example\nand www。evil.com or tel:0900", 200)
	if strings.Contains(got, "://") || strings.Contains(got, "www.") || strings.Contains(got, "tel:") || strings.Contains(got, "\n") {
		t.Errorf("got %q", got)
	}
}

func TestTruncateCountsCharacters(t *testing.T) {
	if got := Truncate("žžžžžž", 4); got != "žžž…" {
		t.Errorf("got %q", got)
	}
	if got := Truncate("abc", 3); got != "abc" {
		t.Errorf("got %q", got)
	}
}
