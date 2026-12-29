package earlierkeys

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"proidentity/relsig"
)

func TestTheListOfThisSourceIsInOrder(t *testing.T) {
	l, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range l {
		if (relsig.Public{Ed25519: k.Ed25519, MLDSA65: k.MLDSA65}).ID() == "" || len(k.Texts) == 0 {
			t.Error("a key isn't complete, or no text belongs to it")
		}
		for _, text := range k.Texts {
			if text.Label == "" || text.Version == "" || len(text.SHA256) != 64 {
				t.Errorf("a text isn't complete: %+v", text)
			}
		}
	}
}

// A server decides with its own keys only. The list would bring withdrawn ones back.
func TestTheServerDoesNotContainTheList(t *testing.T) {
	contains := func(command string) bool {
		cmd := exec.Command("go", "list", "-e", "-deps", command) // -e: the panel may not be built yet
		cmd.Dir, cmd.Env = "../..", append(os.Environ(), "GOOS=linux")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(strings.Fields(string(out)), "proidentity/internal/earlierkeys")
	}
	if !contains("./tools/installers") {
		t.Fatal("this test doesn't find the list where it is")
	}
	if contains("./cmd/server") {
		t.Error("the server contains the list of earlier keys")
	}
}
