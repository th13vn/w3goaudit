package report

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestReportExportsOnlyCanonicalRenderers(t *testing.T) {
	removed := map[string]bool{"FormatFindingsAsMarkdown": true, "FormatFindingsAsHTML": true, "FormatSummaryMarkdown": true, "FormatOverviewMarkdown": true, "FormatContractReadme": true, "BuildManifest": true, "LoadFindingBaseline": true, "CountNewFindings": true}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range tree.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && removed[fn.Name.Name] {
				t.Errorf("removed report API still exists: %s", fn.Name.Name)
			}
		}
	}
}
