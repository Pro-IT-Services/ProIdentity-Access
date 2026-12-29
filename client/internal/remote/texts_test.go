package remote

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The page has words for every warning, in both languages. One without them can't be confirmed there.
func TestWarningsHaveWords(t *testing.T) {
	words := string(must(os.ReadFile("../../frontend/src/remote/texts.ts")))
	found := 0
	for file, names := range map[string]string{"../../../server/remote/access/two.go": `\bWarn\w+\s+= "([a-z-]+)"`, "change.go": `\bwarn\w+\s+= "([a-z-]+)"`} {
		for _, m := range regexp.MustCompile(names).FindAllStringSubmatch(string(must(os.ReadFile(file))), -1) {
			if found++; strings.Count(words, "'warn."+m[1]+"':") != 2 {
				t.Errorf("no words for the warning %q", m[1])
			}
		}
	}
	if found < 8 {
		t.Error("only so many warnings were found:", found)
	}
}
