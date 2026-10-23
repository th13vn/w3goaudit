package types

import "testing"

func malformedMutexAnalysis() *mutexAnalysis {
	return &mutexAnalysis{db: NewDatabaseWithOptions(DatabaseOptions{}), runtime: &Contract{ID: "/C.sol#C"}, opts: mutexOptions(ReentrancyAnalysisOptions{}), reasons: map[string]bool{}}
}

func TestReentrancyMalformedInputsNeverProve(t *testing.T) {
	a := malformedMutexAnalysis()
	s := newMutexState()
	host := &Function{SourceFile: "/C.sol", ContractName: "C"}
	for _, n := range []*ASTNode{nil, {Kind: KindExprIdentifier, Name: "_"}, {Kind: KindStmtAssign}, {Kind: KindCheckRequire}, {Kind: KindStmtIf}, {Kind: KindExprConditional}, {Kind: KindExprBinaryOp, Attributes: map[string]interface{}{"operator": "&&"}}, {Kind: KindAsmSstore, Name: "sstore"}, {Kind: KindAsmSstore, Name: "sstore", Children: []*ASTNode{{Kind: KindExprIdentifier, Name: "dynamic"}, {Kind: KindExprLiteral, Value: "1"}}}, {Kind: KindCallLowlevelDelegate}, {Kind: "call.unknown"}} {
		a.runNode(n, s, host, 0, nil)
	}
	if len(a.reasons) < 8 {
		t.Fatalf("missing loss reasons: %+v", a.reasons)
	}
	a.runFunction(nil, s, 0)
	a.bind(s, []*Parameter{nil}, nil)
	a.invalidateWrite(&ASTNode{}, &s)
	if !a.ambiguousWrite(&ASTNode{}) {
		t.Fatal("missing lhs")
	}
	if !a.ambiguousWrite(&ASTNode{Children: []*ASTNode{{Kind: KindExprTuple}}}) {
		t.Fatal("tuple")
	}
	a.mutate(&ASTNode{Children: []*ASTNode{{Kind: KindExprTuple}}}, s)
	a.runNode(&ASTNode{Kind: KindStmtStateMutation, Children: []*ASTNode{{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}}}, s, host, 0, nil)
	if a.lockKey(nil, s) != "" || a.value(nil, s) != (mutexValue{}) || len(a.guardKeys(nil, s)) != 0 || mutexRange(nil, "") != (SemanticSourceRange{}) {
		t.Fatal("nil operands")
	}
	var f *Function
	if f.AnalyzeReentrancyGuard(nil, nil, ReentrancyAnalysisOptions{}).Status != "unknown" {
		t.Fatal("nil entry")
	}
	db := NewDatabaseWithOptions(DatabaseOptions{})
	c := &Contract{ID: "/C.sol#C", Name: "C", SourceFile: "/C.sol"}
	db.Contracts[c.ID] = c
	f = &Function{SourceFile: "/Missing.sol", ContractName: "Missing", AST: &ASTNode{Kind: KindDeclFunction}}
	if f.AnalyzeReentrancyGuard(db, c, ReentrancyAnalysisOptions{}).Status != "unknown" {
		t.Fatal("missing owner")
	}
	if a.contractCast(&ASTNode{}, nil) {
		t.Fatal("nil host")
	}
	if a.contractCast(&ASTNode{Children: []*ASTNode{{}}}, host) {
		t.Fatal("unregistered owner")
	}
}

func TestReentrancySharedCallbackState(t *testing.T) {
	x := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}
	f := &Function{AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{x}}}
	g := &Function{AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{x, {Kind: KindExprLiteral, Value: "0"}}}}}}
	if !mutexEntrySharesCallbackState(f, g) || mutexEntrySharesCallbackState(nil, g) {
		t.Fatal("shared exact state")
	}
}

func TestReentrancyRemainingLossBranches(t *testing.T) {
	a := malformedMutexAnalysis()
	s := newMutexState()
	host := &Function{SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Kind: KindDeclFunction}}
	a.runFunction(&Function{AST: host.AST, Calls: []*FunctionCall{{CallType: CallTypeModifier}}}, s, 0)
	callNode := &ASTNode{Kind: KindCallInternal, Name: "missing"}
	host.AST.Children = []*ASTNode{callNode}
	a.runCall(callNode, s, host, 0)
	duplicate := &FunctionCall{Target: "missing"}
	host.Calls = []*FunctionCall{duplicate, duplicate}
	a.runCall(callNode, s, host, 0)
	a.db.Contracts[a.runtime.ID] = a.runtime
	host.Calls = nil
	a.contractCast(&ASTNode{Kind: KindCallInternal, Name: "Missing", Children: []*ASTNode{{}}}, host)
	a.db.Contracts["/I.sol#I"] = &Contract{ID: "/I.sol#I", Name: "I", SourceFile: "/I.sol"}
	a.contractCast(&ASTNode{Name: "I", Children: []*ASTNode{{}}}, host)
	lhs := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}
	a.assign(&ASTNode{Kind: KindStmtAssign, Children: []*ASTNode{lhs, {Kind: KindExprLiteral, Value: "1"}}, Attributes: map[string]interface{}{"operator": "+="}}, s, host, 0, nil)
	a.value(&ASTNode{Kind: KindCallInternal, Name: "int8", Children: []*ASTNode{{Kind: KindExprLiteral, Value: "1"}}}, s)
	// Replay can be cut short without an admission predicate; never vacuous proof.
	a.entry = &Function{AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{{Kind: KindCheckRevert}}}}
	a.callback(&ASTNode{Kind: KindCallExternal}, s, host)
	a.entry = &Function{AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{{Kind: KindStmtLoop}}}}
	a.callback(&ASTNode{Kind: KindCallExternal}, s, host)
	for _, o := range a.obligations {
		if o.Status == "proven" {
			t.Fatal("loss branch proved guard")
		}
	}
}

func TestReentrancyCrossEntryDecisionBranches(t *testing.T) {
	x := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}
	assign := func(v string) *ASTNode {
		return &ASTNode{Kind: KindStmtAssign, Children: []*ASTNode{x, {Kind: KindExprLiteral, Value: v}}}
	}
	for _, tc := range []struct {
		name           string
		entry, sibling []*ASTNode
		want           string
	}{
		{"shared-callback", []*ASTNode{x, {Kind: KindCallExternal}}, []*ASTNode{{Kind: KindCallExternal}, assign("0")}, "unproven"},
		{"reset", []*ASTNode{{Kind: KindCallExternal}}, []*ASTNode{assign("0")}, "unproven"},
		{"reset-probe-unknown", []*ASTNode{{Kind: KindStmtLoop}}, []*ASTNode{assign("0")}, "unknown"},
		{"sibling-unknown", []*ASTNode{{Kind: KindCallExternal}}, []*ASTNode{{Kind: KindStmtLoop}}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := malformedMutexAnalysis()
			a.entry = &Function{Name: "entry", Selector: "entry()", SourceFile: "/C.sol", ContractName: "C", Visibility: VisibilityExternal, AST: &ASTNode{Kind: KindDeclFunction, Children: tc.entry}}
			sibling := &Function{Name: "sibling", Selector: "sibling()", SourceFile: "/C.sol", ContractName: "C", Visibility: VisibilityExternal, AST: &ASTNode{Kind: KindDeclFunction, Children: tc.sibling}}
			a.runtime.Functions = []*Function{a.entry, sibling}
			a.db.Contracts[a.runtime.ID] = a.runtime
			s := newMutexState()
			s.store["state:/C.sol#C.x"] = mutexScalar("1")
			if got := a.crossEntry(s, "state:/C.sol#C.x"); got != tc.want {
				t.Fatalf("got=%s want=%s", got, tc.want)
			}
		})
	}
	entry := &Function{AST: &ASTNode{Children: []*ASTNode{x}}}
	member := &ASTNode{Kind: KindExprMemberAccess, Children: []*ASTNode{x}}
	sibling := &Function{AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{member, {}}}}}}
	if !mutexEntrySharesCallbackState(entry, sibling) {
		t.Fatal("member write lost")
	}
}

func TestReentrancyReviewBranchCoverage(t *testing.T) {
	a := malformedMutexAnalysis()
	a.runtime.SourceFile = "/C.sol"
	a.runtime.Name = "C"
	a.db.Contracts[a.runtime.ID] = a.runtime
	x := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}
	entry := &Function{Name: "entry", Selector: "entry()", SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{x}}}
	helper := &Function{Name: "helper", Selector: "helper()", SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{{Kind: KindExprMemberAccess, Children: []*ASTNode{x}}, {Kind: KindExprLiteral, Value: "0"}}}}}}
	sibling := &Function{Name: "sibling", Selector: "sibling()", SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Kind: KindDeclFunction}, Calls: []*FunctionCall{{CallType: CallTypeInternal, Resolved: true, ResolvedContractID: a.runtime.ID, ResolvedFunction: "helper()"}}}
	a.runtime.Functions = []*Function{entry, helper, sibling}
	if !a.expandedSharedState(entry, sibling) {
		t.Fatal("expanded effects lost")
	}
	if a.expandedSharedState(&Function{AST: &ASTNode{}}, sibling) {
		t.Fatal("unrelated effects")
	}
	a.expandedBodies(nil, map[string]bool{}, 0)
	seen := map[string]bool{functionIdentityKey(helper): true}
	a.expandedBodies(helper, seen, 0)
	a.expandedBodies(helper, map[string]bool{}, a.opts.MaxDepth)
	a.mutate(&ASTNode{Kind: KindStmtStateMutation, Children: []*ASTNode{{Kind: KindExprIndexAccess, Children: []*ASTNode{x, {Kind: KindCallInternal, Name: "release"}}}}}, newMutexState())
	a.runIf(&ASTNode{Kind: KindStmtIf, Attributes: map[string]interface{}{"switch": true}}, newMutexState(), entry, 0, nil)
	for _, unit := range []string{"minutes", "unsupported"} {
		a.value(&ASTNode{Kind: KindExprLiteral, Value: "1", Attributes: map[string]interface{}{"subdenomination": unit}}, newMutexState())
	}
	for _, op := range []string{"and", "or"} {
		a.value(&ASTNode{Kind: KindAsmOperation, Name: op, Children: []*ASTNode{{Kind: KindExprLiteral, Value: "1"}, {Kind: KindExprLiteral, Value: "2"}}}, newMutexState())
	}
	if mutexHasExecutableEffect(nil) {
		t.Fatal("nil effects")
	}
	if v, k := mutexCompare("&&", mutexScalar("0"), mutexValue{}).truth(); !k || v {
		t.Fatal("false short circuit")
	}
	helper.AST.Children = []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{x, {Kind: KindExprLiteral, Value: "0"}}}}
	if !a.expandedSharedState(entry, sibling) {
		t.Fatal("direct helper write")
	}
	mod := &Modifier{Name: "guard", AST: &ASTNode{Kind: KindDeclModifier}}
	a.runtime.Modifiers = []*Modifier{mod}
	invocation := &Function{AST: &ASTNode{Kind: KindDeclFunction}, Calls: []*FunctionCall{{CallType: CallTypeModifier, Resolved: true, ResolvedContractID: a.runtime.ID, ResolvedFunction: "guard", Arguments: []*ASTNode{{Kind: KindCallInternal, Name: "release"}}}}}
	a.runFunction(invocation, newMutexState(), 0)
	if !a.reasons["modifier argument effects unsupported"] {
		t.Fatal("modifier call argument lost")
	}
}

func TestReentrancyBudgetFailureBranches(t *testing.T) {
	a := malformedMutexAnalysis()
	a.opts.MaxSteps = 1
	a.steps = 2
	a.work = new(int)
	a.runNode(&ASTNode{Kind: KindExprLiteral, Value: "1"}, newMutexState(), &Function{}, 0, nil)
	if !a.reasons["step budget exhausted"] {
		t.Fatal("traversal budget")
	}
	*a.work = 2
	a.expandedBodies(&Function{AST: &ASTNode{}}, map[string]bool{}, 0)
	if !a.reasons["global replay step budget exhausted"] {
		t.Fatal("expansion budget")
	}
}
