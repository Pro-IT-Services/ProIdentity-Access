package softkey_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Only tests may contain the software key, and builds with the tag softkey, which no release may
// have (remotecheck, K16). waytest, fakescanner and permittest have it too, so only tests may import those. Looks at this
// module, and at server and client if they lie around it.
func TestOnlyInTests(t *testing.T) {
	files := 0
	for _, root := range []string{"../..", "../../..", "../../../../client"} {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "node_modules" {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			files++
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly|parser.ParseComments)
			if err != nil {
				return err
			}
			if len(f.Comments) > 0 && strings.HasPrefix(f.Comments[0].List[0].Text, "//go:build softkey") || slices.Contains([]string{"waytest", "fakescanner", "permittest"}, filepath.Base(filepath.Dir(path))) {
				return nil
			}
			for _, i := range f.Imports {
				switch i.Path.Value {
				case `"proidentity/remote/securitykey/softkey"`, `"proidentity/remote/way/waytest"`, `"proidentity/remote/scan/fakescanner"`, `"proidentity/remote/serverid/permittest"`, `"proidentity/internal/remote/phones/standin"`:
					t.Errorf("%s contains the software key", path)
				case `"proidentity/remote/agent/desk/fakedesk"`:
					t.Errorf("%s contains the made-up screen, on which nobody is asked", path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 20 {
		t.Errorf("the test itself is wrong, it has seen only %d files", files)
	}
}
