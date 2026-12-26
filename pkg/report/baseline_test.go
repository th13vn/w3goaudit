package report

import (
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
	"os"
	"path/filepath"
	"testing"
)

func TestBaselineProvenanceCountsRuntimeTruncation(t *testing.T) {
	db, e := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/C.sol", Content: `pragma solidity ^0.8.20; contract C {function run(uint a,uint b,uint c,uint d,uint e,uint f) external pure {if(a>0){} if(b>0){} if(c>0){} if(d>0){} if(e>0){} if(f>0){} }}`}})
	if e != nil {
		t.Fatal(e)
	}
	p := BuildScanProvenance(db, ToolMeta{Version: "test"}, "rules", "filters")
	if p.WorkflowLoss == 0 {
		t.Fatalf("runtime truncation invisible: %+v", p)
	}
}

func TestScanProvenanceReportsCurrentParserVersion(t *testing.T) {
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{
		Path:    "/C.sol",
		Content: "pragma solidity ^0.8.20; contract C {}",
	}})
	if err != nil {
		t.Fatal(err)
	}
	p := BuildScanProvenance(db, ToolMeta{Version: "test"}, "rules", "filters")
	if p.ParserVersion != "solast-go/v0.1.16" {
		t.Fatalf("parser version = %q, want solast-go/v0.1.16", p.ParserVersion)
	}
	db.ParserVersion = "solast-go/v0.1.15"
	if got := BuildScanProvenance(db, ToolMeta{Version: "test"}, "rules", "filters").ParserVersion; got != db.ParserVersion {
		t.Fatalf("recorded producer was overwritten: %q", got)
	}
}

func TestFindingBaselineCountsNewOccurrences(t *testing.T) {
	p := &ScanProvenance{IdentityVersion: "2"}
	f := []*engine.Finding{{OccurrenceID: "old"}, {OccurrenceID: "new"}}
	comparison := CompareFindingBaseline(f, p, &BaselineDocument{Provenance: p, Findings: f[:1]})
	if len(comparison.New) != 1 || comparison.New[0] != "new" {
		t.Fatalf("new = %+v", comparison.New)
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

func TestLoadBaselineDocumentReadsFindingsJSON(t *testing.T) {
	file := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(file, []byte(`{"findings":[{"findingId":"g","occurrenceId":"o"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := LoadBaselineDocument(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].OccurrenceID != "o" {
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
