package report

import "testing"

func TestExplicitIncompleteStatusIsNotOverriddenByEmptyDiagnostics(t *testing.T) {
	if summaryAnalysisComplete(&SummaryReport{AnalysisComplete: false}) {
		t.Fatal("incomplete analysis rewritten as complete")
	}
}
