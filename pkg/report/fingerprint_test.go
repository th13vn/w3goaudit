package report

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/engine"
)

func TestFindingIdentityChangesWithOperationNotLine(t *testing.T) {
	db := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	db.ProjectRoot = "/repo"
	db.AddSourceFile(&types.SourceFile{Path: "/repo/C.sol", Content: "first(); second();"})
	f := []*engine.Finding{{TemplateID: "RULE", Location: engine.Location{File: "/repo/C.sol", Contract: "C", Function: "run()", StartByte: 0, EndByte: 7}}}
	AssignFindingFingerprintsFromDatabase(f, db)
	first := f[0].OccurrenceID
	f[0].Location.StartByte = 9
	f[0].Location.EndByte = 17
	AssignFindingFingerprintsFromDatabase(f, db)
	if f[0].OccurrenceID == first {
		t.Fatal("different operations share occurrence identity")
	}
}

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
