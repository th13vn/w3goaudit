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

func TestWorkflowConditionExpressionPreservesOperatorsAndMembers(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { bool paused; mapping(address => uint) balances; function run(uint amount) external view { if (!paused && (msg.sender == address(this) || balances[msg.sender] < amount)) return; } }")
	g := workflowGraph(t, db, "run")
	if len(g.Conditions) != 3 {
		t.Fatalf("conditions=%d, want3", len(g.Conditions))
	}
	got := make([]string, 0, len(g.Conditions))
	for _, c := range g.Conditions {
		got = append(got, c.Expression)
	}
	want := map[string]bool{
		"!paused":                       true,
		"msg.sender == address(this)":   true,
		"balances[msg.sender] < amount": true,
	}
	for _, expression := range got {
		if !want[expression] {
			t.Fatalf("condition expression %q lost structure; all=%v", expression, got)
		}
	}
}

func TestWorkflowExpressionFallbackKeepsPrecedence(t *testing.T) {
	identifier := func(name string) *types.ASTNode {
		n := types.NewASTNode(types.KindExprIdentifier)
		n.Name = name
		return n
	}
	inner := types.NewASTNode(types.KindExprBinaryOp)
	inner.SetAttribute("operator", "||")
	inner.AddChild(identifier("a"))
	inner.AddChild(identifier("b"))
	not := types.NewASTNode(types.KindExprUnaryOp)
	not.SetAttribute("operator", "!")
	not.SetAttribute("is_prefix", true)
	not.AddChild(inner)
	if got := workflowExpression(not); got != "!(a || b)" {
		t.Fatalf("fallback=%q, want !(a || b)", got)
	}
}

func TestWorkflowExpressionFallbackPreservesLiteralsAndPostfix(t *testing.T) {
	for _, tt := range []struct {
		name, kind, value, subtype, unit, operator, want string
		prefix                                           bool
	}{
		{name: "string", kind: types.KindExprLiteral, value: "owner", subtype: "string", want: "\"owner\""},
		{name: "unit", kind: types.KindExprLiteral, value: "1", subtype: "number", unit: "ether", want: "1 ether"},
		{name: "postfix", kind: types.KindExprUnaryOp, operator: "++", want: "value++"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := types.NewASTNode(tt.kind)
			n.Value = tt.value
			n.SetAttribute("subtype", tt.subtype)
			n.SetAttribute("subdenomination", tt.unit)
			n.SetAttribute("operator", tt.operator)
			n.SetAttribute("is_prefix", tt.prefix)
			if tt.kind == types.KindExprUnaryOp {
				child := types.NewASTNode(types.KindExprIdentifier)
				child.Name = "value"
				n.AddChild(child)
			}
			if got := workflowExpression(n); got != tt.want {
				t.Fatalf("fallback=%q, want %q", got, tt.want)
			}
		})
	}
}

func TestWorkflowConditionExpressionUsesExactSourceFormatting(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { function run(uint a,uint b,uint c) external pure { require((a + b) * c > 0); } }")
	g := workflowGraph(t, db, "run")
	if len(g.Conditions) != 1 || g.Conditions[0].Expression != "(a + b) * c > 0" {
		t.Fatalf("source predicate=%+v", g.Conditions)
	}
}

func TestWorkflowExpressionFallbackKeepsBitwiseAndPowerGrouping(t *testing.T) {
	leaf := func(name string) *types.ASTNode {
		n := types.NewASTNode(types.KindExprIdentifier)
		n.Name = name
		return n
	}
	binary := func(op string, a, b *types.ASTNode) *types.ASTNode {
		n := types.NewASTNode(types.KindExprBinaryOp)
		n.SetAttribute("operator", op)
		n.AddChildren(a, b)
		return n
	}
	for _, tt := range []struct {
		node *types.ASTNode
		want string
	}{
		{binary("==", binary("&", leaf("a"), leaf("b")), leaf("c")), "(a & b) == c"},
		{binary("**", binary("**", leaf("a"), leaf("b")), leaf("c")), "(a ** b) ** c"},
	} {
		if got := workflowExpression(tt.node); got != tt.want {
			t.Fatalf("fallback=%q, want %q", got, tt.want)
		}
	}
}

func TestWorkflowExpressionFallbackRetainsBitwiseGrouping(t *testing.T) {
	leaf := func(name string) *types.ASTNode {
		n := types.NewASTNode(types.KindExprIdentifier)
		n.Name = name
		return n
	}
	inner := types.NewASTNode(types.KindExprBinaryOp)
	inner.SetAttribute("operator", "^")
	inner.AddChildren(leaf("b"), leaf("c"))
	outer := types.NewASTNode(types.KindExprBinaryOp)
	outer.SetAttribute("operator", "&")
	outer.AddChildren(leaf("a"), inner)
	if got := workflowExpression(outer); got != "a & (b ^ c)" {
		t.Fatalf("fallback=%q", got)
	}
}

func TestWorkflowStateAccessesReadModifyWrite(t *testing.T) {
	for _, operation := range []string{"value += amount", "value++", "delete value"} {
		t.Run(operation, func(t *testing.T) {
			db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function run(uint amount) external { "+operation+"; } }")
			g := workflowGraph(t, db, "run")
			var read, write bool
			for _, a := range g.Accesses {
				if a.RefID == "/tmp/T.sol#C.value" {
					read = read || a.Kind == "read"
					write = write || a.Kind == "write"
				}
			}
			if !write || (operation != "delete value" && !read) {
				t.Fatalf("%s accesses=%+v", operation, g.Accesses)
			}
		})
	}
}

func TestWorkflowReadOnlyFlowReportsStateReadWithoutWrite(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function read() external view returns(uint) { return value; } }")
	r := workflowRoot(t, db, "read")
	if len(r.Flows) != 1 || len(r.Flows[0].StateReads) != 1 || len(r.Flows[0].StateWrites) != 0 {
		t.Fatalf("read flow state=%+v", r.Flows)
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

func TestWorkflowGraphLoopBreakContinueAreExplicit(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function run(uint n) external { for (uint i = 0; i < n; i++) { if (i == 1) continue; if (i == 3) break; value += i; } } }")
	g := workflowGraph(t, db, "run")
	var exit, back bool
	for _, o := range g.Omissions {
		exit = exit || o.Code == "workflow.loop_exit_unresolved"
		back = back || o.Code == "workflow.loop_back_unresolved"
	}
	if !exit || !back {
		t.Fatalf("loop omissions=%+v", g.Omissions)
	}
}

func TestWorkflowAssemblyControlAndTerminalAreNotSilent(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { function run() external { assembly { if eq(1, 1) { leave } sstore(0, 1) } } }")
	g := workflowGraph(t, db, "run")
	var explicit bool
	for _, o := range g.Omissions {
		if o.Code == "workflow.control_unsupported" || o.Code == "workflow.assembly_terminal_unknown" {
			explicit = true
		}
	}
	if !explicit {
		t.Fatalf("assembly omissions=%+v", g.Omissions)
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
