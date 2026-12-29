package attest_test

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"proidentity/remote/attest"
	"proidentity/remote/internal/vectors"
)

// The list on every page is the one of the program: whoever changes models_yubico.go runs this test with -update.
func TestWorks(t *testing.T) {
	list, err := attest.Default().Works()
	if err != nil {
		t.Fatal(err)
	}
	md := "| Key | Connection | Works from firmware |\n|---|---|---|\n"
	for _, k := range list {
		md += fmt.Sprintf("| %s | %s | %s |\n", k.Name, k.Connection, k.Firmware)
	}
	for file, table := range map[string]string{"../../docs/security-keys.md": md} {
		const begin, end = "<!-- made from remote/attest/models_yubico.go -->\n", "<!-- end -->"
		b, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue // the public source has other pages
		}
		page := strings.ReplaceAll(string(b), "\r\n", "\n")
		head, rest, ok := strings.Cut(page, begin)
		had, tail, ok2 := strings.Cut(rest, end)
		if err != nil || !ok || !ok2 {
			t.Errorf("%s: there is no place for the list: %v", file, err)
			continue
		}
		indent := had[strings.LastIndex(had, "\n")+1:]
		if had == table+indent {
			continue
		}
		if !*vectors.Update {
			t.Errorf("%s shows another list than the program has. Run this test with -update", file)
		} else if err := os.WriteFile(file, []byte(head+begin+table+indent+end+tail), 0o644); err != nil {
			t.Error(err)
		}
	}
	p := attest.Default()
	p.Models = append(p.Models[:len(p.Models):len(p.Models)], attest.Model{Name: "Another Key", Maker: "Yubico"})
	if _, err := p.Works(); err == nil {
		t.Error("a model that no line names isn't noticed")
	}
}
