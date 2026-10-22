package report

import (
	"encoding/json"
	"github.com/th13vn/w3goaudit/pkg/engine"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func numberedWorkflowDB(t *testing.T) *types.Database {
	t.Helper()
	src := "pragma solidity ^0.8.20; contract Vault { uint value; function deposit(uint amount,bool stake) external { if(amount==0) return; if(stake) value=amount; else value=amount/2; } function balance() external view returns(uint) { return value; } }"
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/source.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestWorkflowReportAlwaysWritesNumberedFlowsWithoutFindings(t *testing.T) {
	db := numberedWorkflowDB(t)
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	out := t.TempDir()
	if err := WriteBundle(out, db, summary, nil, ToolMeta{Name: "w3goaudit"}, BundleOptions{Now: func() time.Time { return time.Unix(0, 0) }}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "data/workflows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc WorkflowsJSON
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Available || len(doc.Roots) != 2 {
		t.Fatalf("workflow roots=%+v", doc)
	}
	for _, r := range doc.Roots {
		if len(r.Flows) == 0 {
			t.Fatal("no-finding root has no numbered flow")
		}
	}
	manifest, err := os.ReadFile(filepath.Join(out, "data/manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "data/workflows.json") {
		t.Fatal("manifest missing workflow path")
	}
	for _, forbidden := range []string{"CallGraphMermaid", "graph LR", "graph TD", "graph BT"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("machine workflow includes human diagram")
		}
	}
	reports, err := filepath.Glob(filepath.Join(out, "contracts", "*.md"))
	if err != nil || len(reports) != 1 {
		t.Fatalf("reports=%v err=%v", reports, err)
	}
	md, err := os.ReadFile(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Workflow audit", "Flow 1", "Flow 2", "Flow 3", "Conditions", "Steps", "Result", "State"} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("report missing %s", want)
		}
	}
}

func TestWorkflowReportLegacyCacheIsUnavailable(t *testing.T) {
	doc := BuildWorkflowsJSON(types.NewDatabaseWithOptions(types.DatabaseOptions{}), nil)
	if doc.Available || len(doc.Roots) != 0 || len(doc.Limitations) == 0 {
		t.Fatalf("legacy=%+v", doc)
	}
}

func TestWorkflowReportPreservesHumanCallGraphFieldsSeparately(t *testing.T) {
	db := numberedWorkflowDB(t)
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	if len(summary.MainContracts) == 0 || summary.MainContracts[0].CallGraphMermaid == "" {
		t.Fatal("human call graph missing")
	}
	doc := BuildWorkflowsJSON(db, nil)
	raw, _ := json.Marshal(doc)
	if strings.Contains(string(raw), "graph LR") || strings.Contains(string(raw), "CallGraphMermaid") {
		t.Fatal("machine workflows contain human diagram")
	}
}

func TestWorkflowReportHTMLContainsNumberedFlowDetails(t *testing.T) {
	db := numberedWorkflowDB(t)
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	html := FormatAuditHTML(ToolMeta{Name: "w3goaudit"}, summary, nil, db)
	for _, want := range []string{"Workflow audit", "Flow 1", "Flow 2", "Conditions", "Result", "Steps", "State reads", "State writes"} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing %s", want)
		}
	}
}

func TestWorkflowReportLinksFindingToExactFlow(t *testing.T) {
	db := numberedWorkflowDB(t)
	f := &engine.Finding{FindingID: "finding", OccurrenceID: "occurrence", Location: engine.Location{File: "/source.sol", Contract: "Vault", Function: "deposit", Line: 1}}
	doc := BuildWorkflowsJSON(db, []*engine.Finding{f})
	if len(doc.Roots) == 0 || doc.Roots[0].FlowFindings == nil {
		t.Fatalf("missing flow finding links: %+v", doc)
	}
}

func TestWorkflowReportShowsPerFlowStateEffects(t *testing.T) {
	db := numberedWorkflowDB(t)
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	out := t.TempDir()
	if err := WriteBundle(out, db, summary, nil, ToolMeta{Name: "w3goaudit"}, BundleOptions{Now: func() time.Time { return time.Unix(0, 0) }}); err != nil {
		t.Fatal(err)
	}
	reports, err := filepath.Glob(filepath.Join(out, "contracts", "*.md"))
	if err != nil || len(reports) != 1 {
		t.Fatalf("reports=%v err=%v", reports, err)
	}
	md, err := os.ReadFile(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "State reads:") || !strings.Contains(string(md), "State writes:") {
		t.Fatalf("per-flow state effects missing:\n%s", md)
	}
}

func TestWorkflowSourceTextBoundsAndUnavailable(t *testing.T) {
	db := numberedWorkflowDB(t)
	if got := workflowSourceText(db, types.SemanticSourceRange{File: "/source.sol", StartLine: 1, StartByte: 0, EndByte: 6}); got != "pragma" {
		t.Fatalf("snippet=%s", got)
	}
	if got := workflowSourceText(db, types.SemanticSourceRange{File: "/source.sol", StartLine: 1, StartByte: -1, EndByte: 999999}); got != "source location unavailable" {
		t.Fatal("invalid source range accepted")
	}
}
