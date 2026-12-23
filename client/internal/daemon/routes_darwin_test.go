//go:build darwin

package daemon

import (
	"strings"
	"testing"
)

// Reads the script with the real scutil, but shows the entry instead of setting it.
func TestScutilReadsTheDNSScript(t *testing.T) {
	c, _ := newDNSConfig([]string{"10.8.0.1", "fd00::53"}, nil, []string{"corp.example"})
	script, _, found := strings.Cut(setDNSScript("test", 700, c), "set ")
	if !found {
		t.Fatal("the script doesn't end with the command that sets the entry")
	}
	out, err := runScutil(script)
	if err != nil || out != "" {
		t.Fatalf("scutil complained: %q, %v", out, err)
	}
	out, err = runScutil(script + "d.show\n")
	if err != nil {
		t.Fatal(err)
	}
	want := "<dictionary> { ServerAddresses : <array> { 0 : 10.8.0.1 1 : fd00::53 }" +
		" SupplementalMatchDomains : <array> { 0 : 1 : corp.example }" +
		" SupplementalMatchOrders : <array> { 0 : 700 1 : 700 } }"
	if got := strings.Join(strings.Fields(out), " "); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// What scutil prints is the only sign that something went wrong.
func TestScutilErrorsAreNoticed(t *testing.T) {
	if out, err := runScutil("show " + dnsKey("none") + "\n"); err != nil || out == "" {
		t.Errorf("got %q, %v", out, err)
	}
	if out, err := runScutil(listDNSScript); err != nil || out == "" || strings.Contains(out, "rror") {
		t.Errorf("listing: %q, %v", out, err)
	}
}
