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
