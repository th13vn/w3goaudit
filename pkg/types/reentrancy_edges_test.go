package types

import "testing"

func TestReentrancyDecisionEdges(t *testing.T) {
	a := malformedMutexAnalysis()
	a.runtime.SourceFile = "/C.sol"
	a.runtime.Name = "C"
	a.db.Contracts[a.runtime.ID] = a.runtime
	host := &Function{SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Kind: KindDeclFunction}}
	lit := func(v string) *ASTNode { return &ASTNode{Kind: KindExprLiteral, Value: v} }
	state := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.x"}
	local := &ASTNode{Kind: KindExprIdentifier, RefID: "local:y", Name: "y"}
	s := newMutexState()
	s.store["transient:"+a.runtime.ID+":0"] = mutexScalar("1")
	assign := &ASTNode{Kind: KindStmtAssign, Children: []*ASTNode{{Kind: KindAsmOperation, Name: "tload", Children: []*ASTNode{lit("0")}}, lit("0")}}
	if out := a.assign(assign, s, host, 0, nil); len(out) != 1 {
		t.Fatal("transient exact write")
	}
	a.mutate(&ASTNode{}, s)
	empty := newMutexState()
	a.invalidateWrite(&ASTNode{Children: []*ASTNode{state}, Attributes: map[string]interface{}{"assignment_lhs_count": "2"}}, &empty)
	a.invalidateWrite(&ASTNode{Children: []*ASTNode{local}}, &empty)
	a.invalidateWrite(&ASTNode{Children: []*ASTNode{state}}, &empty)
	for _, v := range []string{"0", "1"} {
		cond := &ASTNode{Kind: KindExprConditional, Children: []*ASTNode{lit(v), lit("1"), lit("0")}}
		if len(a.conditional(cond, newMutexState(), host, 0, nil)) != 1 {
			t.Fatal("constant conditional")
		}
		for _, op := range []string{"&&", "||"} {
			n := &ASTNode{Kind: KindExprBinaryOp, Attributes: map[string]interface{}{"operator": op}, Children: []*ASTNode{lit(v), lit("1")}}
			if len(a.shortCircuit(n, newMutexState(), host, 0, nil)) != 1 {
				t.Fatal("constant short circuit")
			}
		}
	}
	stopped := &ASTNode{Kind: KindCheckRevert}
	a.conditional(&ASTNode{Kind: KindExprConditional, Children: []*ASTNode{stopped, lit("1"), lit("0")}}, newMutexState(), host, 0, nil)
	a.shortCircuit(&ASTNode{Kind: KindExprBinaryOp, Children: []*ASTNode{stopped, lit("1")}}, newMutexState(), host, 0, nil)
	a.runIf(&ASTNode{Kind: KindStmtIf, Children: []*ASTNode{stopped}}, newMutexState(), host, 0, nil)
	a.runIf(&ASTNode{Kind: KindStmtIf, Children: []*ASTNode{lit("0")}}, newMutexState(), host, 0, nil)
	a.check(&ASTNode{Kind: KindCheckRequire, Children: []*ASTNode{stopped}}, newMutexState(), host, 0, nil)
	a.returnStates(&ASTNode{Kind: KindStmtReturn, Children: []*ASTNode{stopped}}, newMutexState(), host, 0, nil)
	a.emit(&ASTNode{Kind: KindStmtEmit}, newMutexState(), host, 0, nil)
	a.runInternal(&ASTNode{Kind: KindCallInternal}, nil, host, 0)
	a.runNode(&ASTNode{Kind: KindAsmOperation, Name: "sstore", Children: []*ASTNode{stopped, lit("0")}}, newMutexState(), host, 0, nil)
	s = newMutexState()
	s.store["other"] = mutexScalar("1")
	a.invalidateWrite(&ASTNode{Children: []*ASTNode{state}}, &s)
	a.lockKey(&ASTNode{Kind: KindExprMemberAccess, Children: []*ASTNode{local}}, s)
	a.lockKey(&ASTNode{Kind: KindExprIndexAccess, Children: []*ASTNode{state, local}}, s)
	if _, known := mutexCompare("||", mutexValue{}, mutexValue{}).truth(); known {
		t.Fatal("unknown OR became exact")
	}
	// SDK-created empty runtime inventories must not panic or invent shared state.
	if a.crossEntry(newMutexState(), "") != "proven" {
		t.Fatal("empty sibling inventory")
	}
	if a.expandedSharedState(nil, nil) {
		t.Fatal("nil bodies share state")
	}
	sibling := &Function{AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign}}}}
	if a.expandedSharedState(host, sibling) {
		t.Fatal("empty mutation shares state")
	}
	a.runtime.StateVariables = []*StateVariable{{Name: "X", IsConstant: true}}
	if a.constant(&ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: a.runtime.ID + ".X"}, s).scalar != "" {
		t.Fatal("missing initializer exact")
	}
	a.runtime.Initializers = []*ASTNode{{Children: []*ASTNode{local, lit("1")}}}
	if a.constant(&ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: a.runtime.ID + ".X"}, s).scalar != "" {
		t.Fatal("unmatched initializer exact")
	}
	// Degenerate SDK trees have no positive evidence, including absent owners.
	a.lockKey(&ASTNode{Kind: KindExprMemberAccess}, s)
	a.lockKey(&ASTNode{Kind: KindExprIndexAccess}, s)
	a.bind(s, []*Parameter{{Name: "missing"}}, nil)
	a.db = NewDatabaseWithOptions(DatabaseOptions{})
	if a.constant(state, s).scalar != "" {
		t.Fatal("constant without runtime declaration")
	}
	a.runtime = &Contract{ID: "/C.sol#C", Name: "C", SourceFile: "/C.sol"}
	a.db.Contracts[a.runtime.ID] = a.runtime
	a.storageWrite(&ASTNode{Kind: KindAsmOperation, Name: "sstore", Children: []*ASTNode{lit("0"), lit("0")}}, newMutexState())
	a.runNode(&ASTNode{Kind: KindCallExternal, Children: []*ASTNode{stopped}}, newMutexState(), host, 0, nil)
	// Mixed exact roots must not turn unrelated state into a shared suffix.
	unrelated := &ASTNode{Kind: KindExprIdentifier, RefKind: "state_var", RefID: "/C.sol#C.y"}
	read := &Function{SourceFile: "/C.sol", ContractName: "C", Selector: "read()", AST: &ASTNode{Children: []*ASTNode{state, unrelated, local}}}
	write := &Function{SourceFile: "/C.sol", ContractName: "C", Selector: "write()", AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtStateMutation, Children: []*ASTNode{{Kind: KindExprTuple, Children: []*ASTNode{local}}}}}}, Calls: []*FunctionCall{nil, {CallType: CallTypeInternal}}}
	if a.expandedSharedState(read, write) {
		t.Fatal("unrelated local mutation")
	}
	if mutexEntrySharesCallbackState(read, &Function{AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{local, lit("0")}}}}}) {
		t.Fatal("local assignment shares storage")
	}
	// Fresh entry rejected after sibling writes is not a callback bypass.
	a.entry = &Function{Selector: "entry()", Visibility: VisibilityExternal, SourceFile: "/C.sol", ContractName: "C", AST: &ASTNode{Children: []*ASTNode{stopped}}}
	a.runtime.Functions = []*Function{a.entry, {Selector: "set()", Visibility: VisibilityExternal, AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{state, lit("1")}}}}}}
	if a.crossEntry(newMutexState(), "") != "proven" {
		t.Fatal("rejected fresh entry should not bypass")
	}
	a.runtime.Functions[1].AST = &ASTNode{Children: []*ASTNode{stopped}}
	if a.crossEntry(newMutexState(), "") != "proven" {
		t.Fatal("reverting sibling has no final state")
	}
	root := &ASTNode{Kind: KindExprMemberAccess, Children: []*ASTNode{state}}
	lhs := &ASTNode{Kind: KindExprTuple, Children: []*ASTNode{root, local}}
	s = newMutexState()
	a.invalidateWrite(&ASTNode{Children: []*ASTNode{lhs}}, &s)
	unrelatedMember := &ASTNode{Kind: KindExprMemberAccess, Children: []*ASTNode{local}}
	if mutexEntrySharesCallbackState(read, &Function{AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{unrelatedMember, lit("0")}}}}}) {
		t.Fatal("unrelated member write shares storage")
	}
	transient := &ASTNode{Kind: KindAsmOperation, Name: "tload", Children: []*ASTNode{lit("0")}}
	if len(a.mutate(&ASTNode{Kind: KindStmtStateMutation, Children: []*ASTNode{transient}}, newMutexState())) != 1 {
		t.Fatal("nonpersistent mutation traversal")
	}
	s = newMutexState()
	a.storageWrite(&ASTNode{Kind: KindAsmOperation, Name: "tstore", Children: []*ASTNode{lit("0"), lit("1")}}, s)
	a.storageWrite(&ASTNode{Kind: KindAsmOperation, Name: "sstore", Children: []*ASTNode{lit("0"), lit("1")}}, s)
	a.runtime = nil
	if a.constant(state, s).scalar != "" || a.crossEntry(s, "") != "proven" {
		t.Fatal("absent runtime must not fabricate effects")
	}
	if a.predicateEffects(nil) || !a.predicateEffects(&ASTNode{Kind: KindStmtAssign}) {
		t.Fatal("predicate effect classification")
	}
	if v := mutexAddress(mutexValue{}); v != (mutexValue{}) {
		t.Fatal("unknown address")
	}
	for _, name := range []string{"uint", "payable"} {
		if a.value(&ASTNode{Kind: KindCallInternal, Name: name, Children: []*ASTNode{lit("1")}}, s).scalar != "1" {
			t.Fatal("identity cast")
		}
	}
	a.runtime = &Contract{ID: "/C.sol#C", Name: "C", SourceFile: "/C.sol"}
	a.db.Contracts[a.runtime.ID] = a.runtime
	if a.reachableSharedWrites(nil, nil) {
		t.Fatal("missing entry cannot share writes")
	}
	if a.reachableSharedWrites(host, []mutexState{newMutexState()}) {
		t.Fatal("empty writes")
	}
	s = newMutexState()
	s.writes["other"] = state
	if a.reachableSharedWrites(host, []mutexState{s}) {
		t.Fatal("empty roots")
	}
	read.AST.Children = []*ASTNode{state}
	if a.reachableSharedWrites(read, []mutexState{s}) {
		t.Fatal("unrelated root")
	}
	if !a.expandedSharedState(read, &Function{AST: &ASTNode{Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{state, lit("0")}}}}}) {
		t.Fatal("legacy helper exact shared write")
	}
	a.assign(&ASTNode{Kind: KindStmtAssign, Children: []*ASTNode{local, lit("1")}}, newMutexState(), host, 0, nil)
	// A newly discovered sibling storage state must honor MaxPaths.
	a.entry = &Function{Name: "entry", Selector: "entry()", SourceFile: "/C.sol", ContractName: "C", Visibility: VisibilityExternal, AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{stopped}}}
	a.runtime.Functions = []*Function{a.entry, {Selector: "write()", Visibility: VisibilityExternal, AST: &ASTNode{Kind: KindDeclFunction, Children: []*ASTNode{{Kind: KindStmtAssign, Children: []*ASTNode{state, lit("1")}}}}}}
	a.opts.MaxPaths = 1
	if a.crossEntry(newMutexState(), "") != "unknown" || !a.reasons["cross-entry state budget exhausted"] {
		t.Fatal("state budget not enforced")
	}
	localTuple := &ASTNode{Kind: KindExprTuple, Children: []*ASTNode{local, lit("0")}}
	a.assign(&ASTNode{Kind: KindStmtAssign, Children: []*ASTNode{localTuple, lit("1")}}, newMutexState(), host, 0, nil)
}
