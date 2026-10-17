package report

import (
	"testing"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

func TestAssignFindingFingerprintsUsesRelocatableIdentity(t *testing.T) {
	findings := []*engine.Finding{{
		TemplateID: "HIGH-CALL", Severity: "HIGH",
		Location: engine.Location{File: "/repo/src/Vault.sol", Contract: "Vault", Function: "withdraw(uint256)", Line: 20, Col: 5},
	}}
	AssignFindingFingerprints(findings, "/repo")
	if findings[0].FindingID == "" || findings[0].OccurrenceID == "" || findings[0].Fingerprint == "" {
		t.Fatalf("fingerprints missing: %+v", findings[0])
	}
	first := *findings[0]
	findings[0].Location.Line = 99
	findings[0].Location.Col = 12
	AssignFindingFingerprints(findings, "/repo")
	if findings[0].FindingID != first.FindingID || findings[0].Fingerprint != first.Fingerprint {
		t.Fatal("line movement changed relocatable fingerprints")
	}
	if findings[0].OccurrenceID != first.OccurrenceID {
		t.Fatal("line movement changed occurrence identity")
	}
	findings[0].Location.File = "/other/src/Vault.sol"
	AssignFindingFingerprints(findings, "/other")
	if findings[0].OccurrenceID != first.OccurrenceID {
		t.Fatal("checkout relocation changed occurrence identity")
	}
}

func TestAssignFindingFingerprintsSeparatesDuplicateOperations(t *testing.T) {
	findings := []*engine.Finding{
		{TemplateID: "RULE", Location: engine.Location{File: "/repo/V.sol", Contract: "V", Function: "run()", Line: 10}},
		{TemplateID: "RULE", Location: engine.Location{File: "/repo/V.sol", Contract: "V", Function: "run()", Line: 20}},
	}
	AssignFindingFingerprints(findings, "/repo")
	if findings[0].OccurrenceID == findings[1].OccurrenceID {
		t.Fatal("duplicate operations share occurrence ID")
	}
	if findings[0].FindingID != findings[1].FindingID {
		t.Fatal("same rule/function should share finding group ID")
	}
}
