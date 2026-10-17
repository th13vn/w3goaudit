package builder

import (
	"fmt"
	"sort"

	"github.com/th13vn/w3goaudit/pkg/types"
)

const maxWorkflowNodes = 4096

type workflowBuilder struct {
	graph        types.WorkflowGraph
	file         string
	source       string
	sequence     int
	limited      bool
	depth        int
	asts         map[string]*types.ASTNode
	breakTo      string
	continueTo   string
	yulFunctions map[string]*types.ASTNode
	yulReturns   []string
}

// buildWorkflowFacts adds shared source-body graphs only. Runtime flow pages
// are composed separately so a base body is not copied for each deployment.
func (b *Builder) buildWorkflowFacts() {
	w := &types.WorkflowInventory{Version: types.WorkflowFactsVersion}
	asts := map[string]*types.ASTNode{}
	b.bindWorkflowFreeCalls()
	ids := make([]string, 0, len(b.db.Contracts))
	for id := range b.db.Contracts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := b.db.Contracts[id]
		for _, fn := range c.Functions {
			if fn == nil || fn.AST == nil {
				continue
			}
			selector := fn.Selector
			if fn.IsConstructor {
				selector = "constructor"
			}
			source := ""
			if sf := b.db.SourceFiles[c.SourceFile]; sf != nil {
				source = sf.Content
			}
			g := newWorkflowBuilder(types.MakeFunctionID(c.SourceFile, c.Name, selector), c.SourceFile, fn.AST, source)
			g.asts = asts
			w.Graphs = append(w.Graphs, g.build(fn.AST))
		}
		for _, mod := range c.Modifiers {
			if mod == nil || mod.AST == nil {
				continue
			}
			source := ""
			if sf := b.db.SourceFiles[c.SourceFile]; sf != nil {
				source = sf.Content
			}
			g := newWorkflowBuilder(c.ID+"."+mod.Name, c.SourceFile, mod.AST, source)
			g.asts = asts
			w.Graphs = append(w.Graphs, g.build(mod.AST))
		}
		if len(c.Initializers) > 0 {
			root := types.NewASTNode(types.KindStmtBlock)
			root.Children = c.Initializers
			g := newWorkflowBuilder(c.ID+"@initializers", c.SourceFile, root, b.db.SourceFiles[c.SourceFile].Content)
			g.asts = asts
			w.Graphs = append(w.Graphs, g.build(root))
		}
	}
	for _, fn := range b.db.FreeFunctions {
		if fn.AST == nil {
			continue
		}
		source := ""
		if sf := b.db.SourceFiles[fn.SourceFile]; sf != nil {
			source = sf.Content
		}
		g := newWorkflowBuilder(types.MakeFunctionID(fn.SourceFile, "$file", fn.Selector), fn.SourceFile, fn.AST, source)
		g.asts = asts
		w.Graphs = append(w.Graphs, g.build(fn.AST))
	}
	b.db.Workflows = types.NormalizeWorkflowInventory(w)
	b.composeWorkflowRoots(asts)
	for _, fn := range b.db.FreeFunctions {
		fid := types.MakeFunctionID(fn.SourceFile, "$file", fn.Selector)
		walk := newWorkflowWalk(b.db, types.WorkflowRoot{ID: fid + "@root", FunctionID: fid, GraphID: fid, Category: "free-function", Status: "limited"})
		walk.asts = asts
		graph, ok := walk.graphs[fid]
		if !ok {
			continue
		}
		walk.root.Range = graph.Range
		walk.visit(graph.EntryID, -1, nil, types.WorkflowFlow{}, map[string]int{}, 0)
		walk.root.Flows = walk.flows
		kind := "exact"
		if walk.truncated {
			kind = "bounded"
		}
		for _, f := range walk.flows {
			if f.Result == "unknown" && kind != "bounded" {
				kind = "unknown"
			}
		}
		walk.root.Count = types.WorkflowCount{Kind: kind, Value: len(walk.flows)}
		b.db.Workflows.Roots = append(b.db.Workflows.Roots, walk.root)
	}
	b.db.Workflows = types.NormalizeWorkflowInventory(b.db.Workflows)
}

func newWorkflowBuilder(id, file string, root *types.ASTNode, source ...string) *workflowBuilder {
	src := ""
	if len(source) > 0 {
		src = source[0]
	}
	b := &workflowBuilder{file: file, source: src, graph: types.WorkflowGraph{ID: id, Status: "complete"}}
	b.graph.Range = b.span(root)
	return b
}

func (b *workflowBuilder) recordGraphOmission(code, message string, n *types.ASTNode) {
	b.graph.Status = "limited"
	b.graph.Omissions = append(b.graph.Omissions, types.WorkflowOmission{Code: code, Range: b.span(n), Message: message})
}

func (b *workflowBuilder) build(root *types.ASTNode) types.WorkflowGraph {
	entry := b.addNode("entry", root)
	b.graph.EntryID = entry
	exit := b.addNode("exit", root)
	start := b.statement(root, exit)
	b.edge(entry, start, "next", "", "")
	b.expressionLimits(root, 0)
	return b.graph
}

// Unknown implicit exits and unspecified sibling evaluation order must not be
// mistaken for proven execution paths. This pass records their precise scope.
func (b *workflowBuilder) expressionLimits(n *types.ASTNode, depth int) {
	if n == nil {
		return
	}
	if depth >= 128 {
		b.recordGraphOmission("workflow.depth_limit", "expression depth limit reached", n)
		return
	}
	operator := n.GetAttributeString("operator")
	if n.Kind == types.KindExprIndexAccess || (n.Kind == types.KindExprBinaryOp && (operator == "+" || operator == "-" || operator == "*" || operator == "/" || operator == "%" || operator == "**" || operator == "<<" || operator == ">>")) {
		b.recordGraphOmission("workflow.implicit_failures_unmodeled", "arithmetic, overflow, division and bounds exits are not fully modeled", n)
	}
	if len(n.Children) > 1 && n.Kind != types.KindStmtBlock && n.Kind != types.KindDeclFunction && n.Kind != types.KindDeclModifier && n.Kind != types.KindStmtUnchecked && n.Kind != types.KindStmtIf && n.Kind != types.KindStmtLoop && n.Kind != types.KindStmtTryCatch {
		calls := 0
		for _, c := range n.Children {
			if workflowHasCall(c, 0) {
				calls++
			}
		}
		if calls > 1 {
			b.recordGraphOmission("workflow.evaluation_order_unspecified", "independent operand effects have no proven relative order", n)
		}
	}
	for _, c := range n.Children {
		b.expressionLimits(c, depth+1)
	}
}

func workflowHasCall(n *types.ASTNode, depth int) bool {
	if n == nil || depth >= 128 {
		return false
	}
	if types.IsAnyCall(n.Kind) {
		return true
	}
	for _, c := range n.Children {
		if workflowHasCall(c, depth+1) {
			return true
		}
	}
	return false
}

func (b *workflowBuilder) span(n *types.ASTNode) types.SemanticSourceRange {
	r := types.SemanticSourceRange{File: b.file}
	if n != nil {
		r.StartLine = n.StartLine
		r.EndLine = n.EndLine
		r.StartCol = n.StartCol
		r.EndCol = n.EndCol
		r.StartByte = n.StartByte
		r.EndByte = n.EndByte
	}
	return r
}

func (b *workflowBuilder) addNode(kind string, n *types.ASTNode) string {
	if b.limited {
		return b.graph.ID + "@flow:limit"
	}
	if len(b.graph.Nodes) >= maxWorkflowNodes {
		b.limited = true
		id := b.graph.ID + "@flow:limit"
		b.graph.Nodes = append(b.graph.Nodes, types.WorkflowNode{ID: id, Kind: "unknown", Range: b.span(n)})
		b.omit("workflow.node_limit", id, n, "body graph exceeded its node limit")
		return id
	}
	b.sequence++
	id := fmt.Sprintf("%s@flow:%06d", b.graph.ID, b.sequence)
	node := types.WorkflowNode{ID: id, Kind: kind, Range: b.span(n)}
	if n != nil {
		node.ASTKind = n.Kind
		node.TargetID = n.RefID
		node.CallType = types.CallType(n.GetAttributeString("call_type"))
	}
	b.graph.Nodes = append(b.graph.Nodes, node)
	if b.asts != nil {
		b.asts[id] = n
	}
	return id
}

func (b *workflowBuilder) edge(from, to, kind, condition, outcome string) {
	if from == "" || to == "" || from == b.graph.ID+"@flow:limit" {
		return
	}
	b.graph.Edges = append(b.graph.Edges, types.WorkflowEdge{ID: fmt.Sprintf("%s@edge:%06d", b.graph.ID, len(b.graph.Edges)+1), From: from, To: to, Kind: kind, ConditionID: condition, Outcome: outcome})
}

func (b *workflowBuilder) omit(code, id string, n *types.ASTNode, message string) {
	b.graph.Status = "limited"
	b.graph.Omissions = append(b.graph.Omissions, types.WorkflowOmission{Code: code, NodeID: id, Range: b.span(n), Message: message})
}

func (b *workflowBuilder) statements(nodes []*types.ASTNode, next string) string {
	for i := len(nodes) - 1; i >= 0; i-- {
		next = b.statement(nodes[i], next)
	}
	return next
}

func (b *workflowBuilder) statement(n *types.ASTNode, next string) string {
	if n == nil {
		return next
	}
	if b.limited {
		return b.graph.ID + "@flow:limit"
	}
	b.depth++
	defer func() { b.depth-- }()
	if b.depth >= 128 {
		id := b.addNode("unknown", n)
		b.omit("workflow.depth_limit", id, n, "control depth limit reached")
		return id
	}
	switch n.Kind {
	case types.KindDeclFunction, types.KindDeclModifier, types.KindStmtBlock, types.KindStmtUnchecked, types.KindAsmBlock:
		if b.yulFunctions == nil {
			b.yulFunctions = map[string]*types.ASTNode{}
		}
		for _, child := range n.Children {
			if child != nil && child.Kind == "decl.yul_function" {
				b.yulFunctions[child.Name] = child
			}
		}
		return b.statements(n.Children, next)
	case "decl.yul_function":
		return next
	case "stmt.leave":
		if len(b.yulReturns) > 0 {
			id := b.addNode("leave", n)
			b.edge(id, b.yulReturns[len(b.yulReturns)-1], "return", "", "")
			return id
		}
		return b.operation(n, next)
	case types.KindStmtIf:
		if n.GetAttributeBool("assembly") {
			return b.assemblyBranch(n, next)
		}
		return b.branch(n, next)
	case types.KindCheckRequire, types.KindCheckAssert:
		failure := b.addNode("revert", n)
		if len(n.Children) == 0 {
			b.omit("workflow.condition_missing", failure, n, "guard predicate unavailable")
			return failure
		}
		return b.predicate(n.Children[0], next, failure)
	case types.KindStmtLoop:
		return b.loop(n, next)
	case "stmt.break":
		id := b.addNode("break", n)
		if b.breakTo != "" {
			b.edge(id, b.breakTo, "break", "", "")
			return id
		}
		b.omit("workflow.loop_exit_unresolved", id, n, "break target is represented as an opaque loop exit")
		return id
	case "stmt.continue":
		id := b.addNode("continue", n)
		if b.continueTo != "" {
			b.edge(id, b.continueTo, "continue", "", "")
			return id
		}
		b.omit("workflow.loop_back_unresolved", id, n, "continue target is represented as an opaque loop backedge")
		return id
	case types.KindCallInternal, types.KindCallExternal, types.KindCallLowlevelCall, types.KindCallLowlevelDelegate, types.KindCallLowlevelStatic, types.KindCallCreate, types.KindCallBuiltinTransfer, types.KindCallBuiltinSend, types.KindAsmCall, types.KindAsmDelegatecall, types.KindAsmStaticcall, types.KindAsmCreate, types.KindAsmCreate2:
		return b.operation(n, next)
	case types.KindStmtReturn, types.KindCheckRevert, types.KindAsmReturn, types.KindAsmRevert:
		kind := "return"
		if n.Kind == types.KindCheckRevert || n.Kind == types.KindAsmRevert {
			kind = "revert"
		}
		id := b.addNode(kind, n)
		b.accesses(n, id, false)
		return b.inputs(n.Children, id)
	case types.KindStmtTryCatch:
		return b.tryCatch(n, next)
	case "statement":
		id := b.addNode("unknown", n)
		b.omit("workflow.statement_unsupported", id, n, "statement control role unavailable")
		return id
	default:
		return b.operation(n, next)
	}
}

func (b *workflowBuilder) operation(n *types.ASTNode, next string) string {
	if fn := b.yulFunctions[n.Name]; n.Kind == types.KindAsmOperation && fn != nil {
		if len(b.yulReturns) >= 12 {
			id := b.addNode("unknown", n)
			b.omit("workflow.yul_call_depth", id, n, "Yul call expansion limit")
			return id
		}
		id := b.addNode("yul-call", n)
		b.yulReturns = append(b.yulReturns, next)
		body := next
		parameters := []string{}
		for _, child := range fn.Children {
			if child.Kind == types.KindDeclParameter {
				parameters = append(parameters, child.Name)
			}
		}
		bindings := map[string]*types.ASTNode{}
		if len(parameters) == len(n.Children) {
			for i, name := range parameters {
				bindings[name] = n.Children[i]
			}
		}
		for _, child := range fn.Children {
			if child.Kind != types.KindDeclParameter {
				body = b.statement(workflowBindYulAST(child, bindings), body)
			}
		}
		b.yulReturns = b.yulReturns[:len(b.yulReturns)-1]
		b.edge(id, body, "call", "", "")
		return b.inputs(n.Children, id)
	}
	if n.Kind == types.KindAsmSelfdestruct || n.Kind == types.KindCallBuiltinSelfdestruct || n.Name == "stop" && n.Kind == types.KindAsmOperation {
		return b.addNode("halt", n)
	}
	if n.Kind == "stmt.leave" || n.Kind == types.KindAsmOperation && n.Name == "leave" {
		id := b.addNode("unknown", n)
		b.omit("workflow.yul_function_context_unknown", id, n, "leave requires the enclosing Yul function call frame")
		return id
	}
	if n.Kind == "assembly_operation" {
		id := b.addNode("unknown", n)
		b.omit("workflow.control_unsupported", id, n, "assembly operation control is not modeled")
		return id
	}
	kind := "statement"
	if n.Kind == types.KindExprIdentifier && n.Name == "_" {
		kind = "continuation"
	}
	if types.IsAnyCall(n.Kind) {
		kind = "call"
	}
	id := b.addNode(kind, n)
	b.accesses(n, id, false)
	if types.IsOutgoingCall(n.Kind) || n.Kind == types.KindCallCreate {
		b.omit("workflow.external_effects_unknown", id, n, "external target behavior and callbacks are not proven")
	}
	if n.Kind == types.KindCallInternal && n.RefID == "" && !workflowLanguageCall(n) {
		b.omit("workflow.call_unresolved", id, n, "call target is not resolved")
		return id
	}
	if n.Kind == types.KindStmtAssign || n.Kind == types.KindStmtStateMutation || n.Kind == types.KindExprUnaryOp {
		b.omit("workflow.implicit_failures_unmodeled", id, n, "arithmetic, alias and bounds failures are not fully modeled")
	}
	b.edge(id, next, "next", "", "")
	return b.inputs(n.Children, id)
}

func workflowLanguageCall(n *types.ASTNode) bool {
	if n.GetAttributeString("type_source") == "type_cast" || isPrimitiveTypeName(n.Name) {
		return true
	}
	switch n.Name {
	case "keccak256", "sha256", "ripemd160", "ecrecover", "addmod", "mulmod", "gasleft", "blockhash", "blobhash", "type", "assert":
		return true
	}
	return false
}

// inputs expands only control/call-bearing expression children. Ordinary value
// expressions retain source ranges and accesses on their hosting operation.
func (b *workflowBuilder) inputs(children []*types.ASTNode, next string) string {
	b.depth++
	defer func() { b.depth-- }()
	if b.depth >= 128 {
		id := b.addNode("unknown", nil)
		b.omit("workflow.depth_limit", id, nil, "input expression depth limit reached")
		return id
	}
	for i := len(children) - 1; i >= 0; i-- {
		n := children[i]
		if n == nil {
			continue
		}
		if n.Kind == types.KindExprConditional {
			next = b.conditional(n, next)
		} else if types.IsAnyCall(n.Kind) || types.IsCheck(n.Kind) || n.Kind == types.KindAsmOperation && b.yulFunctions[n.Name] != nil {
			next = b.statement(n, next)
		} else if n.Kind == types.KindExprBinaryOp && (n.GetAttributeString("operator") == "&&" || n.GetAttributeString("operator") == "||") {
			next = b.predicate(n, next, next)
		} else {
			next = b.inputs(n.Children, next)
		}
	}
	return next
}

func (b *workflowBuilder) accesses(n *types.ASTNode, id string, write bool) {
	if n == nil {
		return
	}
	if (n.Kind == types.KindAsmSload || n.Kind == types.KindAsmSstore) && len(n.Children) > 0 {
		kind := "read"
		if n.Kind == types.KindAsmSstore {
			kind = "write"
		}
		b.graph.Accesses = append(b.graph.Accesses, types.WorkflowAccess{NodeID: id, RefID: "storage-slot:" + workflowExpression(n.Children[0]), Kind: kind, Range: b.span(n)})
	}
	b.depth++
	defer func() { b.depth-- }()
	if b.depth >= 128 {
		b.omit("workflow.depth_limit", id, n, "access expression depth limit reached")
		return
	}
	if n.RefKind == "state_var" && n.RefID != "" {
		kind := "read"
		if write {
			kind = "write"
		}
		b.graph.Accesses = append(b.graph.Accesses, types.WorkflowAccess{NodeID: id, RefID: n.RefID, Kind: kind, Range: b.span(n)})
	}
	if n.Kind == types.KindStmtAssign || n.Kind == types.KindStmtStateMutation {
		operator := n.GetAttributeString("operator")
		for i, child := range n.Children {
			if child == nil {
				continue
			}
			if i == 0 {
				// Compound assignments read the old lvalue before writing it.
				if operator != "=" {
					b.accesses(child, id, false)
				}
				b.accesses(child, id, true)
			} else {
				b.accesses(child, id, false)
			}
		}
		return
	}
	if n.Kind == types.KindExprUnaryOp && len(n.Children) > 0 {
		op := n.GetAttributeString("operator")
		switch op {
		case "++", "--":
			b.accesses(n.Children[0], id, false)
			b.accesses(n.Children[0], id, true)
			return
		case "delete":
			b.accesses(n.Children[0], id, true)
			return
		}
	}
	for i, child := range n.Children {
		b.accesses(child, id, write && i == 0)
	}
}
