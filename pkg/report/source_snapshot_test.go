package report

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"os"
	"path/filepath"
	"testing"
)

func TestReportEmptySnapshotNeverReadsLiveFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Changed.sol")
	if err := os.WriteFile(file, []byte("contract Changed {}"), 0600); err != nil {
		t.Fatal(err)
	}
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	db.AddSourceFile(&types.SourceFile{Path: file, Content: ""})
	if text, err := reportSourceContent(file, db); err != nil || text != "" {
		t.Fatalf("snapshot = %q/%v", text, err)
	}
	if text, err := reportSourceContent(file, nil); err == nil || text != "" {
		t.Fatalf("missing snapshot read live file = %q/%v", text, err)
	}
}
