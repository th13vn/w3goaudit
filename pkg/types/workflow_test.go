package types

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func workflowTypeFixture() *WorkflowInventory {
	r := SemanticSourceRange{File: "/src/Vault.sol", StartLine: 2, StartCol: 1, EndLine: 2, EndCol: 9, StartByte: 20, EndByte: 28}
	return &WorkflowInventory{
		Version: WorkflowFactsVersion,
		Graphs: []WorkflowGraph{{
			ID:      "/src/Vault.sol#Vault.deposit(uint256)",
			EntryID: "start", Status: "limited",
			Nodes: []WorkflowNode{
				{ID: "end", Kind: "return", Range: r},
				{ID: "start", Kind: "condition", Range: r},
			},
			Edges:      []WorkflowEdge{{ID: "edge", From: "start", To: "end", Kind: "true", ConditionID: "check", Outcome: "true"}},
			Conditions: []WorkflowCondition{{ID: "check", NodeID: "start", Range: r}},
			Accesses:   []WorkflowAccess{{NodeID: "start", RefID: "balance", Kind: "read", Range: r}},
			Omissions:  []WorkflowOmission{{Code: "workflow.external_unknown", NodeID: "end", Range: r}},
		}},
		Roots: []WorkflowRoot{{
			ID: "runtime:deposit", RuntimeContractID: "/src/Vault.sol#Vault", FunctionID: "/src/Vault.sol#Vault.deposit(uint256)",
			GraphID: "/src/Vault.sol#Vault.deposit(uint256)", Category: "write", Status: "limited",
			Flows: []WorkflowFlow{{ID: "flow:1", Number: 1, Result: "return", Status: "limited", Steps: []string{"start", "end"},
				Conditions: []WorkflowDecision{{ConditionID: "check", Outcome: "true"}}}},
			Count: WorkflowCount{Kind: "exact", Value: 1},
		}},
	}
}

func TestWorkflowLegacyCapabilityUnavailable(t *testing.T) {
	var db Database
	if err := json.Unmarshal([]byte("{}"), &db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WorkflowSnapshot(); !errors.Is(err, ErrWorkflowFactsUnavailable) {
		t.Fatalf("legacy workflow error = %v", err)
	}
	if _, err := (*Database)(nil).WorkflowSnapshot(); !errors.Is(err, ErrWorkflowFactsUnavailable) {
		t.Fatalf("nil workflow error = %v", err)
	}
}

func TestWorkflowSnapshotRoundTripAndOwnership(t *testing.T) {
	db := NewDatabaseWithOptions(DatabaseOptions{})
	db.Workflows = workflowTypeFixture()
	first, err := db.WorkflowSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Database
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	second, err := loaded.WorkflowSnapshot()
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("round-trip changed workflow: %v\n%+v\n%+v", err, first, second)
	}
	first.Roots[0].Flows[0].Steps[0] = "changed"
	first.Roots[0].Flows[0].Conditions[0].Outcome = "changed"
	first.Graphs[0].Nodes[0].Kind = "changed"
	first.Graphs[0].Conditions[0].Range.StartLine = 999
	first.Graphs[0].Omissions[0].Code = "changed"
	third, err := db.WorkflowSnapshot()
	if err != nil || !reflect.DeepEqual(second, third) {
		t.Fatalf("snapshot aliases database: %v", err)
	}
}

func TestWorkflowReferencesMustResolve(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*WorkflowInventory)
	}{
		{"edge endpoint", func(w *WorkflowInventory) { w.Graphs[0].Edges[0].To = "missing" }},
		{"condition", func(w *WorkflowInventory) { w.Graphs[0].Edges[0].ConditionID = "missing" }},
		{"root graph", func(w *WorkflowInventory) { w.Roots[0].GraphID = "missing" }},
		{"flow step", func(w *WorkflowInventory) { w.Roots[0].Flows[0].Steps[0] = "missing" }},
		{"flow condition", func(w *WorkflowInventory) { w.Roots[0].Flows[0].Conditions[0].ConditionID = "missing" }},
		{"duplicate node", func(w *WorkflowInventory) { w.Graphs[0].Nodes[1].ID = "end" }},
		{"empty id", func(w *WorkflowInventory) { w.Graphs[0].Nodes[0].ID = "" }},
		{"missing entry", func(w *WorkflowInventory) { w.Graphs[0].EntryID = "" }},
		{"duplicate edge", func(w *WorkflowInventory) { w.Graphs[0].Edges = append(w.Graphs[0].Edges, w.Graphs[0].Edges[0]) }},
		{"flow count", func(w *WorkflowInventory) { w.Roots[0].Count.Value = 99 }},
		{"flow numbering", func(w *WorkflowInventory) { w.Roots[0].Flows[0].Number = 0 }},
		{"unknown result", func(w *WorkflowInventory) { w.Roots[0].Flows[0].Result = "safe" }},
		{"unknown status", func(w *WorkflowInventory) { w.Roots[0].Status = "safe" }},
		{"dangling omission", func(w *WorkflowInventory) { w.Graphs[0].Omissions[0].NodeID = "missing" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := workflowTypeFixture()
			tc.mutate(w)
			if err := ValidateWorkflowInventory(w); err == nil {
				t.Fatal("invalid graph accepted")
			}
		})
	}
	if err := ValidateWorkflowInventory(workflowTypeFixture()); err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowGraphReferencesAreLocal(t *testing.T) {
	w := workflowTypeFixture()
	w.Graphs = append(w.Graphs, WorkflowGraph{ID: "other", EntryID: "other:node", Status: "complete", Nodes: []WorkflowNode{{ID: "other:node"}}})
	w.Graphs[0].Edges[0].To = "other:node"
	if err := ValidateWorkflowInventory(w); err == nil {
		t.Fatal("body graph edge cross-wired into another graph")
	}
}

func TestWorkflowNormalizationPreservesPathOrder(t *testing.T) {
	w := workflowTypeFixture()
	w.Graphs[0].Nodes[0], w.Graphs[0].Nodes[1] = w.Graphs[0].Nodes[1], w.Graphs[0].Nodes[0]
	n := NormalizeWorkflowInventory(w)
	if n.Graphs[0].Nodes[0].ID != "end" {
		t.Fatal("nodes not sorted by exact ID")
	}
	if !reflect.DeepEqual(n.Roots[0].Flows[0].Steps, []string{"start", "end"}) {
		t.Fatal("normalization changed code step order")
	}
	if w.Roots[0].Flows[0].Steps[0] != "start" {
		t.Fatal("normalization mutated input")
	}
}

func TestWorkflowNormalizationOrdersOmissionsAndAccesses(t *testing.T) {
	w := workflowTypeFixture()
	w.Graphs[0].Accesses = append(w.Graphs[0].Accesses, WorkflowAccess{NodeID: "end", RefID: "balance", Kind: "write"})
	w.Graphs[0].Omissions = append(w.Graphs[0].Omissions, WorkflowOmission{Code: "workflow.assembly", NodeID: "end"})
	n := NormalizeWorkflowInventory(w)
	if n.Graphs[0].Accesses[0].NodeID != "end" || n.Graphs[0].Omissions[0].Code != "workflow.assembly" {
		t.Fatal("access/omission output depends on input ordering")
	}
	if w.Graphs[0].Accesses[0].NodeID != "start" || w.Graphs[0].Omissions[0].Code != "workflow.external_unknown" {
		t.Fatal("normalization mutated caller slices")
	}
}

func TestWorkflowFlowIDCannotRepeatAcrossRoots(t *testing.T) {
	w := workflowTypeFixture()
	other := w.Roots[0]
	other.ID = "different-runtime"
	w.Roots = append(w.Roots, other)
	if err := ValidateWorkflowInventory(w); err == nil {
		t.Fatal("ambiguous global flowId accepted")
	}
}
