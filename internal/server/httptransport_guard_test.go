package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every Go test in the repository sends its HTTP requests through a
// transport of its own (testTransport): never http.DefaultClient,
// http.DefaultTransport, http.Get/Head/Post/PostForm, or an http.Client
// without a Transport (which falls back to http.DefaultTransport). Any
// httptest.Server.Close closes the default transport's idle connections, so
// such a request in a parallel test fails at random with "http:
// CloseIdleConnections called" (seen in TestIDPathsNeverSharedCacheable).
func TestTestsUseOwnHTTPTransport(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "web", "tools", ".git", "testdata", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if perr != nil {
			return perr
		}
		found = append(found, defaultHTTPUses(fset, f)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("tests using http.DefaultTransport (use testTransport / testClient):\n%s", strings.Join(found, "\n"))
	}
}

// defaultHTTPUses lists the places in f that end up on http.DefaultTransport.
func defaultHTTPUses(fset *token.FileSet, f *ast.File) []string {
	name := ""
	for _, im := range f.Imports {
		if path, _ := strconv.Unquote(im.Path.Value); path == "net/http" {
			name = "http"
			if im.Name != nil {
				name = im.Name.Name
			}
		}
	}
	if name == "" {
		return nil
	}
	isHTTP := func(e ast.Expr, sel ...string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		id, ok := s.X.(*ast.Ident)
		if !ok || id.Name != name {
			return false
		}
		for _, x := range sel {
			if s.Sel.Name == x {
				return true
			}
		}
		return false
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if isHTTP(n, "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm") {
				out = append(out, fset.Position(n.Pos()).String()+": "+name+"."+n.Sel.Name)
			}
		case *ast.CompositeLit:
			if !isHTTP(n.Type, "Client") {
				return true
			}
			for _, el := range n.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Transport" {
						return true
					}
				}
			}
			out = append(out, fset.Position(n.Pos()).String()+": an http.Client without a Transport")
		}
		return true
	})
	return out
}
