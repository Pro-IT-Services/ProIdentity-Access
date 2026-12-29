package background

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPanicStaysInItsPart(t *testing.T) {
	failed := make(chan string, 1)
	g := Group{Failed: func(name, reason string) { failed <- name + ": " + reason }}
	g.Go("ports", func() { panic("on purpose") })
	select {
	case got := <-failed:
		if got != "ports: on purpose" {
			t.Error(got)
		}
	case <-time.After(5 * time.Second):
		t.Error("nobody hears of it")
	}
}

// Every goroutine in internal/remote must be one of a Group.
func TestNoOtherGoroutines(t *testing.T) {
	seen := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files := token.NewFileSet()
		f, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		seen++
		ast.Inspect(f, func(n ast.Node) bool {
			if g, ok := n.(*ast.GoStmt); ok && filepath.Base(path) != "background.go" {
				t.Errorf("%v: a panic here would end the VPN server, use background.Group", files.Position(g.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil || seen < 2 {
		t.Fatal(seen, err)
	}
}
