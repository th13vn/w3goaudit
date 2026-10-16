package builder

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func workflowGraph(t *testing.T, db *types.Database, name string) types.WorkflowGraph {
	t.Helper()
	w, err := db.WorkflowSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	fn := findWorkflowFunction(db, name)
	if fn == nil {
		t.Fatalf("function %s missing", name)
	}
	id := types.MakeFunctionID(fn.SourceFile, fn.ContractName, fn.Selector)
	for _, g := range w.Graphs {
		if g.ID == id {
			return g
		}
	}
	t.Fatalf("graph %s missing", id)
	return types.WorkflowGraph{}
}

func TestWorkflowGraphKeepsDistinctGuardAndBranchEdges(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20;
contract Routes {
    bool paused;
    uint balance;
    function deposit(uint amount, bool stake) external {
        if (paused) revert();
        if (amount == 0) return;
        if (stake) balance += amount;
        else balance += amount / 2;
    }
}`)
	g := workflowGraph(t, db, "deposit")
	if len(g.Conditions) != 3 {
		t.Fatalf("conditions=%d, want3", len(g.Conditions))
	}
	var yes, no int
	for _, edge := range g.Edges {
		if edge.Kind == "true" {
			yes++
		}
		if edge.Kind == "false" {
			no++
		}
	}
	if yes != 3 || no != 3 {
		t.Fatalf("true/false=%d/%d", yes, no)
	}
	var writes int
	for _, access := range g.Accesses {
		if access.Kind == "write" {
			writes++
		}
	}
	if writes != 2 {
		t.Fatalf("writes=%d want2", writes)
	}
	for _, c := range g.Conditions {
		if c.Range.StartLine == 0 || c.Range.EndByte <= c.Range.StartByte {
			var explained bool
			for _, omission := range g.Omissions {
				if omission.Code == "workflow.condition_location_missing" && omission.NodeID == c.NodeID {
					explained = true
				}
			}
			if !explained {
				t.Fatalf("condition span missing without omission: %+v", c)
			}
		}
	}
}

func TestWorkflowGraphRequireHasExplicitFailureExit(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20;
contract C {
    function run(uint x) external pure {
        require(x > 0);
    }
}`)
	g := workflowGraph(t, db, "run")
	if len(g.Conditions) != 1 {
		t.Fatalf("conditions=%+v", g.Conditions)
	}
	var failure bool
	for _, edge := range g.Edges {
		if edge.Kind == "false" {
			for _, n := range g.Nodes {
				if n.ID == edge.To && n.Kind == "revert" {
					failure = true
				}
			}
		}
	}
	if !failure {
		t.Fatal("require failure does not terminate at revert")
	}
}

func TestWorkflowGraphLoopAndUnknownAreNotSilent(t *testing.T) {
	db := buildWorkflowFixture(t, "WorkflowBranches.sol")
	g := workflowGraph(t, db, "deposit")
	if g.Status == "complete" || len(g.Omissions) == 0 {
		t.Fatalf("loop graph lacks limitation: %+v", g)
	}
	var back bool
	for _, edge := range g.Edges {
		if edge.Kind == "loop_back" {
			back = true
		}
	}
	if !back {
		t.Fatal("loop backedge missing")
	}
}

func TestWorkflowGraphSourceCacheMatches(t *testing.T) {
	db := buildWorkflowFixture(t, "WorkflowBaseline.sol")
	first, err := db.WorkflowSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	var loaded types.Database
	if err = json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	second, err := loaded.WorkflowSnapshot()
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("workflow cache mismatch: %v", err)
	}
}

func TestWorkflowGraphRecordsImplicitFailuresAndOperandOrder(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function read(uint x) external view returns (uint) { return value / x; } function side() internal returns(uint) { return value++; } function run() external returns(uint) { return side() + side(); } }")
	g := workflowGraph(t, db, "read")
	var failure bool
	for _, o := range g.Omissions {
		if o.Code == "workflow.implicit_failures_unmodeled" {
			failure = true
		}
	}
	if !failure {
		t.Fatal("division return has no failure limitation")
	}
	g = workflowGraph(t, db, "run")
	var order bool
	for _, o := range g.Omissions {
		if o.Code == "workflow.evaluation_order_unspecified" {
			order = true
		}
	}
	if !order {
		t.Fatal("sibling side effects must not claim a fixed evaluation order")
	}
}

func TestWorkflowGraphBoundsRecursiveExpressions(t *testing.T) {
	root := types.NewASTNode(types.KindStmtBlock)
	parent := root
	for i := 0; i < 300; i++ {
		child := types.NewASTNode(types.KindExprBinaryOp)
		parent.AddChild(child)
		parent = child
	}
	g := newWorkflowBuilder("scope", "/source.sol", root).build(root)
	if g.Status != "limited" {
		t.Fatal("deep expression lacks a limit")
	}
	if err := types.ValidateWorkflowInventory(&types.WorkflowInventory{Version: types.WorkflowFactsVersion, Graphs: []types.WorkflowGraph{g}}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowGraphModifierPlaceholderAndTryArms(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; interface I { function ping() external; } contract C { modifier guard() { require(true); _; } function run(I t) external guard { try t.ping() {} catch { revert(); } } }")
	w, err := db.WorkflowSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var continuation bool
	for _, g := range w.Graphs {
		for _, n := range g.Nodes {
			if n.Kind == "continuation" {
				continuation = true
			}
		}
	}
	if !continuation {
		t.Fatal("modifier placeholder not represented")
	}
	g := workflowGraph(t, db, "run")
	var success, catch bool
	for _, e := range g.Edges {
		if e.Outcome == "success" {
			success = true
		}
		if e.Outcome == "catch:0" {
			catch = true
		}
	}
	if !success || !catch {
		t.Fatal("try success and catch arms not distinct")
	}
}
