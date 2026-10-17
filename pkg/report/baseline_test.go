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

func TestBaselineRejectsChangedRulesScopeAndCoverage(t *testing.T) {
	base := &ScanProvenance{IdentityVersion: "2", CoreVersion: "core", ParserVersion: "parser", RulesDigest: "rules", FilterDigest: "filters", ScopeDigest: "scope"}
	old := &BaselineDocument{Provenance: base, Findings: []*engine.Finding{{OccurrenceID: "old"}}}
	for _, kind := range []string{"rules", "scope", "core", "coverage", "legacy"} {
		next := *base
		switch kind {
		case "rules":
			next.RulesDigest = "changed"
		case "scope":
			next.ScopeDigest = "changed"
		case "core":
			next.CoreVersion = "changed"
		case "coverage":
			next.DiagnosticLoss++
		case "legacy":
			next.IdentityVersion = ""
		}
		result := CompareFindingBaseline(nil, &next, old)
		if result.Comparable || len(result.Resolved) > 0 || len(result.Unverified) != 1 {
			t.Fatalf("%s false resolved: %+v", kind, result)
		}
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

func TestBaselineCannotResolveAcrossUnchangedCoverageLoss(t *testing.T) {
	p := &ScanProvenance{IdentityVersion: "2", CoreVersion: "core", ParserVersion: "parser", RulesDigest: "rules", FilterDigest: "filter", ScopeDigest: "scope", DiagnosticLoss: 1}
	old := &BaselineDocument{Provenance: p, Findings: []*engine.Finding{{OccurrenceID: "missing"}}}
	result := CompareFindingBaseline(nil, p, old)
	if result.Comparable || len(result.Resolved) > 0 || len(result.Unverified) != 1 {
		t.Fatalf("incomplete scans claimed resolved: %+v", result)
	}
}
