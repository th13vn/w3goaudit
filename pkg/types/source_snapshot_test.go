package types

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSourceReadsDoNotFallbackToDiskOrContractNames(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Changed.sol")
	if err := os.WriteFile(file, []byte("contract Changed {}"), 0600); err != nil {
		t.Fatal(err)
	}
	db := NewDatabaseWithOptions(DatabaseOptions{})
	db.AddSourceFile(&SourceFile{Path: file, Content: ""})
	if got := db.GetSourceLines(file, 1, 1); got != "" {
		t.Fatalf("live filesystem source returned: %q", got)
	}
	db.SourceFiles[file].Content = "contract Changed {}"
	db.AddContract(&Contract{Name: "Changed", SourceFile: file})
	if got := db.GetFunctionSource(&Function{Name: "run", ContractName: "Changed", StartLine: 1, EndLine: 1}); got != "" {
		t.Fatalf("name-only source resolved: %q", got)
	}
}
