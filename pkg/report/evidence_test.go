package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/engine"
	"github.com/th13vn/w3goaudit/pkg/types"
)

func evidenceFixtureDB(t *testing.T) *types.Database {
	t.Helper()
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/source.sol", Content: "pragma solidity ^0.8.20; contract Vault { uint value; bool paused; function deposit(uint amount, bool stake) external { require(!paused); if (amount == 0) return; if (stake) value = amount; else value = amount / 2; } function read() external view returns (uint) { return value; } }"}})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestEvidenceTypedFindingStateAndPagination(t *testing.T) {
	db := evidenceFixtureDB(t)
	finding := &engine.Finding{FindingID: "finding", OccurrenceID: "occurrence", Location: engine.Location{File: "/source.sol", Contract: "Vault", Function: "deposit", Line: 1, StartByte: 174, EndByte: 188}}
	for _, kind := range []string{"finding", "occurrence", "state"} {
		target := kind
		if kind == "state" {
			target = "/source.sol#Vault.value"
		}
		p, e := QueryEvidence(db, EvidenceQuery{Target: target, TargetKind: kind, Findings: []*engine.Finding{finding}})
		if e != nil || len(p.Roots) == 0 {
			t.Fatalf("%s: %v %+v", kind, e, p)
		}
	}
	p, e := QueryEvidence(db, EvidenceQuery{Target: "/source.sol#Vault", TargetKind: "contract", MaxFlows: 1})
	if e != nil || p.NextCursor == "" {
		t.Fatalf("first page: %v %+v", e, p)
	}
	next, e := QueryEvidence(db, EvidenceQuery{Target: "/source.sol#Vault", TargetKind: "contract", MaxFlows: 1, Cursor: p.NextCursor})
	if e != nil || next.Roots[0].Flows[0].ID == p.Roots[0].Flows[0].ID {
		t.Fatalf("pagination repeats: %v", e)
	}
	if len(p.Roots[0].Flows) > 1 {
		t.Fatal("global flow limit exceeded")
	}
}

func TestEvidenceUsesBoundConditionsAndExternalFacts(t *testing.T) {
	db, e := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/C.sol", Content: `pragma solidity ^0.8.20; contract C { function run(bool x,address t) external {helper(!x); t.call("");} function helper(bool chosen) internal {require(chosen);} }`}})
	if e != nil {
		t.Fatal(e)
	}
	p, e := QueryEvidence(db, EvidenceQuery{Target: "run"})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), "!x") || !strings.Contains(string(raw), "boundaryId") {
		t.Fatalf("bound conditions/boundary missing: %s", raw)
	}
}

func TestEvidenceByteBudgetKeepsSchemaCitationsAndContinuation(t *testing.T) {
	p, e := QueryEvidence(evidenceFixtureDB(t), EvidenceQuery{Target: "/source.sol#Vault", TargetKind: "contract", MaxBytes: 5000})
	if e != nil {
		t.Fatal(e)
	}
	raw := RenderEvidenceJSON(p)
	var decoded EvidencePacket
	if json.Unmarshal([]byte(raw), &decoded) != nil || decoded.SchemaVersion != SchemaVersion || decoded.Target != p.Target {
		t.Fatalf("budget destroyed packet schema: %s", raw)
	}
	if len(raw) > 5000 || !decoded.Limits.Truncated || decoded.NextCursor == "" {
		t.Fatalf("missing byte limit continuation: %s", raw)
	}
	md := RenderEvidenceMarkdown(p)
	if len(md) > 5000 {
		t.Fatal("Markdown budget exceeded")
	}
}

func TestEvidenceFindingOnlyReturnsRoutesThroughMatchedOperation(t *testing.T) {
	db := evidenceFixtureDB(t)
	source := db.SourceFiles["/source.sol"].Content
	start := strings.Index(source, "value = amount;")
	f := &engine.Finding{FindingID: "matched", OccurrenceID: "site", Location: engine.Location{File: "/source.sol", Contract: "Vault", Function: "deposit", Line: 1, StartByte: start, EndByte: start + len("value = amount")}}
	p, e := QueryEvidence(db, EvidenceQuery{Target: "site", TargetKind: "occurrence", Findings: []*engine.Finding{f}})
	if e != nil || len(p.Roots) != 1 || len(p.Roots[0].Flows) != 1 {
		t.Fatalf("finding includes unrelated routes: %v %+v", e, p)
	}
	if len(p.Findings) != 1 || p.Findings[0].OccurrenceID != "site" {
		t.Fatalf("finding evidence payload missing: %+v", p)
	}
}

func TestEvidenceReviewRejectsInvalidTargetsAndNonProgressBudgets(t *testing.T) {
	db := evidenceFixtureDB(t)
	for _, q := range []EvidenceQuery{{Target: "missing", TargetKind: "state"}, {Target: "deposit", MaxBytes: 30}, {Target: "deposit", MaxNodes: 1}} {
		p, e := QueryEvidence(db, q)
		if e == nil {
			t.Fatalf("non-progress/invalid query accepted: %+v packet=%+v", q, p)
		}
	}
}

func evidenceHelperDB(t *testing.T) *types.Database {
	t.Helper()
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/helper.sol", Content: "pragma solidity ^0.8.20; contract C { uint value; function run() external { _step(); } function _step() internal { value = 1; } }"}})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestEvidenceQueryReturnsNumberedFlowsAndDeduplicatedCitations(t *testing.T) {
	packet, err := QueryEvidence(evidenceFixtureDB(t), EvidenceQuery{Target: "/source.sol#Vault.deposit(uint,bool)"})
	if err != nil {
		t.Fatal(err)
	}
	if !packet.Available || len(packet.Roots) != 1 || len(packet.Roots[0].Flows) != 4 {
		t.Fatalf("packet=%+v", packet)
	}
	if len(packet.Citations) == 0 || packet.Roots[0].Flows[0].Steps[0].CitationID == "" {
		t.Fatalf("citations=%+v flow=%+v", packet.Citations, packet.Roots[0].Flows[0])
	}
	seen := map[string]bool{}
	for _, citation := range packet.Citations {
		if seen[citation.ID] {
			t.Fatalf("duplicate citation %q", citation.ID)
		}
		seen[citation.ID] = true
	}
}

func TestEvidenceQuerySupportsContractTargetAndRejectsAmbiguousNames(t *testing.T) {
	db := evidenceFixtureDB(t)
	packet, err := QueryEvidence(db, EvidenceQuery{Target: "/source.sol#Vault", TargetKind: "contract"})
	if err != nil || len(packet.Roots) != 2 {
		t.Fatalf("contract packet=%+v err=%v", packet, err)
	}
	ambiguous := types.NewDatabaseWithOptions(types.DatabaseOptions{})
	for _, file := range []string{"/a.sol", "/b.sol"} {
		ambiguous.AddContract(&types.Contract{ID: file + "#C", Name: "C", SourceFile: file, Kind: types.ContractKindContract, Functions: []*types.Function{{Name: "run", Selector: "run()", ContractName: "C", SourceFile: file}}})
	}
	if _, err := QueryEvidence(ambiguous, EvidenceQuery{Target: "run"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("err=%v", err)
	}
}

func TestEvidenceQueryLegacyDatabaseIsUnavailable(t *testing.T) {
	packet, err := QueryEvidence(types.NewDatabaseWithOptions(types.DatabaseOptions{}), EvidenceQuery{Target: "C"})
	if err != nil {
		t.Fatal(err)
	}
	if packet.Available || len(packet.Limitations) == 0 {
		t.Fatalf("legacy packet=%+v", packet)
	}
}

func TestEvidenceQueryHonorsDepthAndFinalByteBudget(t *testing.T) {
	packet, err := QueryEvidence(evidenceHelperDB(t), EvidenceQuery{Target: "/helper.sol#C.run()", MaxDepth: 0, MaxBytes: 256})
	if err != nil {
		if strings.Contains(err.Error(), "cannot fit evidence metadata") {
			return
		}
		t.Fatal(err)
	}
	if !packet.Limits.Truncated {
		t.Fatalf("limits=%+v", packet)
	}
	if got := len(RenderEvidenceJSON(packet)); got > packet.Limits.MaxBytes {
		t.Fatalf("encoded JSON bytes=%d > %d", got, packet.Limits.MaxBytes)
	}
}

func TestEvidenceRenderersDoNotContainMermaidOrRepeatedSource(t *testing.T) {
	packet, err := QueryEvidence(evidenceFixtureDB(t), EvidenceQuery{Target: "/source.sol#Vault.deposit(uint,bool)"})
	if err != nil {
		t.Fatal(err)
	}
	markdown, jsonText := RenderEvidenceMarkdown(packet), RenderEvidenceJSON(packet)
	if strings.Contains(markdown, "graph LR") || strings.Contains(jsonText, "mermaid") {
		t.Fatal("machine evidence contains human diagram data")
	}
	if strings.Count(jsonText, "function deposit") > 1 {
		t.Fatalf("source text repeated in packet: %d", strings.Count(jsonText, "function deposit"))
	}
}
