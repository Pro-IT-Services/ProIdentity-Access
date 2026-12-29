package api

import (
	"flag"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"proidentity/internal/remotehook"
)

const lastRelease = "../../tools/testrelease/last-release/"

var writeRoutes = flag.Bool("write-routes", false, "write the list of the last release, on the source of that release")

func textLines(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(lastRelease + file)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r", "")), "\n")
}

// K19: a route that comes or goes stands in expected-changes.txt with a reason. So nothing
// gets into a release that nobody has decided.
func TestRoutesAreTheOnesOfTheLastRelease(t *testing.T) {
	var now []string
	err := chi.Walk((&Server{remote: remotehook.Off{}}).buildRouter(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		now = append(now, method+" "+route)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(now)
	if *writeRoutes {
		if err := os.WriteFile(lastRelease+"routes.txt", []byte(strings.Join(now, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	last := textLines(t, "routes.txt")
	expected := map[string]bool{}
	for _, line := range textLines(t, "expected-changes.txt") {
		if change, reason, ok := strings.Cut(line, " # "); ok && strings.TrimSpace(reason) != "" && line[0] != '#' {
			expected[strings.TrimSpace(change)] = true
		}
	}
	for _, r := range now {
		if !slices.Contains(last, r) && !expected["+ "+r] {
			t.Errorf("+ %s", r)
		}
	}
	for _, r := range last {
		if !slices.Contains(now, r) && !expected["- "+r] {
			t.Errorf("- %s", r)
		}
	}
	if len(now) < 100 {
		t.Errorf("only %d routes", len(now))
	}
}
