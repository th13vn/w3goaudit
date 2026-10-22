package report

import (
	"testing"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/reader"
)

func TestWorkflowBaselineFixtureProducesOverviewWithoutFindings(t *testing.T) {
	sources, err := reader.NewWithOptions(reader.Options{}).Read("../../test-data/core/workflow-audit/WorkflowBaseline.sol")
	if err != nil {
		t.Fatal(err)
	}
	db, err := builder.NewWithOptions(builder.Options{}).Build(sources)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := engine.LoadTemplates("../../templates/official")
	if err != nil {
		t.Fatal(err)
	}
	if findings := engine.NewWithOptions(db, engine.Options{}).ExecuteAll(pack); len(findings) != 0 {
		t.Fatalf("safe fixture findings = %+v, want none", findings)
	}
	summary := NewGeneratorWithOptions(db, GeneratorOptions{}).GenerateSummary()
	if len(summary.MainContracts) != 1 {
		t.Fatalf("main summaries = %d, want 1", len(summary.MainContracts))
	}
	contract := summary.MainContracts[0]
	if len(contract.EntryFunctions) != 1 || len(contract.ViewFunctions) != 1 {
		t.Fatalf("summary roots = %+v", contract)
	}
}
