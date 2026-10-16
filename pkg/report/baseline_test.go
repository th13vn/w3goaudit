package report

import (
	"github.com/th13vn/w3goaudit/pkg/engine"
	"os"
	"path/filepath"
	"testing"
)

func TestFindingBaselineCountsNewOccurrences(t *testing.T) {
	findings := []*engine.Finding{{FindingID: "group", OccurrenceID: "old"}, {FindingID: "group", OccurrenceID: "new"}}
	if got := CountNewFindings(findings, map[string]bool{"old": true}); got != 1 {
		t.Fatalf("new=%d", got)
	}
}

func TestLoadFindingBaselineReadsFindingsJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(path, []byte(`{"findings":[{"findingId":"g","occurrenceId":"o"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	seen, err := LoadFindingBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if !seen["o"] {
		t.Fatal("occurrence missing")
	}
}
