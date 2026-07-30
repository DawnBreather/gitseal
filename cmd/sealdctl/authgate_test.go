package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// The unseal path must never resolve a PAT of its own. Credential selection belongs to
// client.ResolveUnsealAuth, called once from emitUnsealed; anything else re-creates the
// defect where a gate for a credential the run may not use blocks the tokenless SSH
// transport.
//
// This is a REGRESSION GUARD, not a unit test. Reviewing prose did not hold the line
// once already: the comment "Prefer SSH challenge-auth … tokenless" sat directly above
// the gate that made SSH unreachable, in the same function, and shipped anyway. A
// failing build is a stronger reader than a comment.
var noPATResolution = []string{"cmdUnseal", "cmdUnsealV2", "emitUnsealed"}

func TestNoEagerPATOnUnsealPath(t *testing.T) {
	for _, fn := range noPATResolution {
		body := funcBody(t, fn)
		if strings.Contains(body, "ResolvePAT") {
			t.Errorf(`%s calls ResolvePAT.

The unseal path must not resolve a PAT directly. Use client.ResolveUnsealAuth, which
picks the transport FIRST and acquires only that transport's credential — a PAT
resolved before the choice is made blocks SSH, which needs no PAT at all.
See internal/client/unsealauth.go.`, fn)
		}
	}
}

// TestUnsealGoesThroughEmitUnsealed closes the gap the impossibility review named: the
// guard above stops a PAT being resolved, but a second call site could still invoke the
// broker directly and re-derive its own auth. client.Unseal must appear only inside
// emitUnsealed.
func TestUnsealGoesThroughEmitUnsealed(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name == "emitUnsealed" || fd.Body == nil {
			return true
		}
		if strings.Contains(nodeText(t, fset, fd.Body), "client.Unseal(") {
			t.Errorf("%s calls client.Unseal directly; route it through emitUnsealed so "+
				"there is exactly one auth decision", fd.Name.Name)
		}
		return true
	})
}

func funcBody(t *testing.T, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	var found bool
	ast.Inspect(f, func(n ast.Node) bool {
		if fd, ok := n.(*ast.FuncDecl); ok && fd.Name.Name == name && fd.Body != nil {
			found, out = true, nodeText(t, fset, fd.Body)
			return false
		}
		return true
	})
	if !found {
		t.Fatalf("func %s not found in main.go — update noPATResolution if it was renamed", name)
	}
	return out
}

func nodeText(t *testing.T, fset *token.FileSet, n ast.Node) string {
	t.Helper()
	src := readMain(t)
	start := fset.Position(n.Pos()).Offset
	end := fset.Position(n.End()).Offset
	if start < 0 || end > len(src) || start >= end {
		t.Fatalf("bad node offsets %d..%d", start, end)
	}
	return string(src[start:end])
}

var mainSrc []byte

func readMain(t *testing.T) []byte {
	t.Helper()
	if mainSrc == nil {
		b, err := os.ReadFile("main.go")
		if err != nil {
			t.Fatal(err)
		}
		mainSrc = b
	}
	return mainSrc
}
