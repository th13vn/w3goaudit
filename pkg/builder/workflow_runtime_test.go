package builder

import (
	"strings"
	"testing"

	"github.com/th13vn/w3goaudit/pkg/types"
)

func workflowRoot(t *testing.T, db *types.Database, name string) types.WorkflowRoot {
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
	for _, r := range w.Roots {
		if r.FunctionID == id {
			return r
		}
	}
	t.Fatalf("workflow root %s missing", id)
	return types.WorkflowRoot{}
}

func TestWorkflowScalarCallsiteAndReturnBinding(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C { uint value; function run(bool x) external { bool ok = helper(!x); if(ok) value=1; } function helper(bool chosen) internal pure returns(bool) { if(chosen) return true; return false; } }`)
	r := workflowRoot(t, db, "run")
	var bound, returned bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			bound = bound || strings.Contains(d.Expression, "!x")
			returned = returned || d.Expression == "true" || d.Expression == "false"
		}
	}
	if !bound || !returned {
		t.Fatalf("missing callsite/return bindings: %+v", r.Flows)
	}
}

func TestWorkflowLoopRoutesIncludeBodyPostBreakContinue(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C { uint value; function run(uint n,bool stop,bool skip) external {for(uint i=0;i<n;i++){if(stop) break; if(skip) continue; value++;} value=9;} }`)
	r := workflowRoot(t, db, "run")
	var zero, body, back bool
	for _, f := range r.Flows {
		zero = zero || len(f.Conditions) == 1 && f.Conditions[0].Outcome == "false"
		body = body || len(f.Conditions) > 1
		for _, o := range f.Omissions {
			back = back || o.Code == "workflow.loop_bound"
		}
	}
	if !zero || !body || !back {
		t.Fatalf("missing bounded loop routes: %+v", r)
	}
}

func TestWorkflowYulBranchesSlotsAndTerminal(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {if x {sstore(0,1)} switch x case 1 {sstore(1,sload(0))} default {revert(0,0)} return(0,0)}}}`)
	r := workflowRoot(t, db, "run")
	var reads, writes, reverted bool
	for _, f := range r.Flows {
		reads = reads || len(f.StateReads) > 0
		writes = writes || len(f.StateWrites) > 0
		reverted = reverted || f.Result == "revert"
	}
	if len(r.Flows) < 3 || !reads || !writes || !reverted {
		t.Fatalf("Yul routes unavailable: %+v", r)
	}
}

func TestWorkflowFreeFunctionsHaveOwnInventoryAndCallRoutes(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; function choose(bool x) pure returns(bool){if(x) return true;return false;} contract C {uint value;function run(bool x) external {if(choose(x))value=1;}}`)
	r := workflowRoot(t, db, "run")
	var free bool
	for _, root := range db.Workflows.Roots {
		free = free || root.Category == "free-function"
	}
	if !free || len(r.Flows) != 2 || len(db.Contracts) != 1 {
		t.Fatalf("free function missing or fake contract: roots=%+v", db.Workflows.Roots)
	}
}

func TestWorkflowYulFunctionLeaveAndEmptySwitchCase(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C { function run(uint x) external {assembly {function work(v) {if v {leave} sstore(0,1)} work(x) switch x case 0 {} default {sstore(1,2)} }}}`)
	r := workflowRoot(t, db, "run")
	if len(r.Flows) < 4 {
		t.Fatalf("missing Yul function/empty case routes: %+v", r)
	}
	for _, f := range r.Flows {
		for _, o := range f.Omissions {
			if o.Code == "workflow.yul_function_context_unknown" || o.Code == "workflow.control_unsupported" {
				t.Fatalf("Yul function unresolved: %+v", f)
			}
		}
	}
}

func TestWorkflowBindingKeepsGroupingAndLoopUpdates(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value;function run(uint x) external {helper(x+1);for(uint i=0;i<x;i++){value=i;}} function helper(uint y) internal {require(y*2>3);} }`)
	r := workflowRoot(t, db, "run")
	var grouped, updated bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			grouped = grouped || strings.Contains(d.Expression, "(x + 1) * 2")
			updated = updated || strings.Contains(d.Expression, "0 + 1")
		}
	}
	if !grouped || !updated {
		t.Fatalf("grouping/update lost: %+v", r.Flows)
	}
}

func TestWorkflowVirtualCallUsesRuntimeOverride(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract Base {function run(bool x) external {step(x);} function step(bool y) internal virtual {require(y);}} contract Derived is Base {function step(bool y) internal override {require(!y);}}`)
	r := workflowRoot(t, db, "run")
	found := false
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			found = found || strings.Contains(d.Expression, "!x") || strings.Contains(d.Expression, "!(x)")
		}
	}
	if !found {
		t.Fatalf("runtime override missing: %+v", r)
	}
}

func TestWorkflowNamedReturnBinding(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value;function run(bool x) external {bool ok=helper(x);if(ok)value=1;} function helper(bool x) internal returns(bool answer){answer=x;} }`)
	r := workflowRoot(t, db, "run")
	var named bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			named = named || d.Expression == "x"
		}
	}
	if !named {
		t.Fatalf("named return missing: %+v", r)
	}
}

func TestWorkflowHelperModifierBindingAndPost(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value; modifier check(bool allowed){require(allowed);_;value=9;} function run(bool x) external {helper(x);} function helper(bool x) internal check(x) {value=1;} }`)
	r := workflowRoot(t, db, "run")
	var guard, bound bool
	for _, f := range r.Flows {
		guard = guard || f.Result == "revert"
		for _, d := range f.Conditions {
			bound = bound || d.Expression == "x"
		}
	}
	if !guard || !bound || len(r.Flows) != 2 {
		t.Fatalf("helper modifier missing: %+v", r)
	}
}

func TestWorkflowImportedFreeFunctionAlias(t *testing.T) {
	db, e := NewWithOptions(Options{}).Build([]*types.SourceFile{
		{Path: "/repo/Math.sol", Content: `pragma solidity ^0.8.20; function choose(bool x) pure returns(bool){return x;}`},
		{Path: "/repo/C.sol", Content: `pragma solidity ^0.8.20; import {choose as picked} from "./Math.sol"; contract C {uint value;function run(bool x) external {if(picked(x))value=1;}}`, ResolvedImports: []string{"/repo/Math.sol"}, ImportBindings: []types.ImportBinding{{ImportPath: "./Math.sol", ResolvedFile: "/repo/Math.sol", Symbols: []types.ImportSymbolBinding{{Symbol: "choose", Alias: "picked"}}}}},
	})
	if e != nil {
		t.Fatal(e)
	}
	r := workflowRoot(t, db, "run")
	var bound bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			bound = bound || d.Expression == "x"
		}
	}
	if !bound {
		t.Fatalf("imported free call unresolved: %+v", r)
	}
}

func TestWorkflowScalarBindingDoesNotReuseOldCallResult(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value; function run(bool x) external {bool a=helper(x); x=!x; bool b=helper(x); if(b)value=1;} function helper(bool chosen) internal pure returns(bool){return chosen;} }`)
	r := workflowRoot(t, db, "run")
	var updated bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			updated = updated || strings.Contains(d.Expression, "!x")
		}
	}
	if !updated {
		t.Fatalf("second helper reused stale result: %+v", r)
	}
}

func TestWorkflowRootModifierUsesItsCallsiteArgument(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {modifier check(bool allowed){require(allowed);_;} function run(bool x) external check(!x) {}}`)
	r := workflowRoot(t, db, "run")
	for _, f := range r.Flows {
		if len(f.Conditions) != 1 || !strings.Contains(f.Conditions[0].Expression, "!x") {
			t.Fatalf("root modifier argument unbound: %+v", r)
		}
	}
}

func TestWorkflowYulFunctionParametersAndLexicalScope(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {function work(v) {if v {sstore(0,1)}} work(x)}}}`)
	r := workflowRoot(t, db, "run")
	var bound bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			bound = bound || d.Expression == "x"
		}
	}
	if !bound {
		t.Fatalf("Yul argument unbound: %+v", r)
	}
}

func TestWorkflowTupleReturnBindsEachCallerSlot(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value;function run(bool x) external {(bool a,bool b)=helper(x);if(a)value=1;if(b)value=2;}function helper(bool chosen) internal pure returns(bool,bool){return(chosen,!chosen);}}`)
	r := workflowRoot(t, db, "run")
	var first, second bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			first = first || d.Expression == "x"
			second = second || strings.Contains(d.Expression, "!x")
		}
	}
	if !first || !second {
		t.Fatalf("tuple binding lost: %+v", r)
	}
}

func TestWorkflowYulParameterMutationDoesNotRewriteCaller(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {function work(v){v:=0 if v {sstore(0,1)}} work(x)}}}`)
	r := workflowRoot(t, db, "run")
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			if d.Expression == "x" {
				t.Fatalf("mutated Yul parameter still bound to caller: %+v", r)
			}
		}
	}
}

func TestWorkflowYulLocalShadowDoesNotReplaceCallerInput(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {function work(v){ {let v:=0 if v {sstore(0,1)}} if v {sstore(1,2)}} work(x)}}}`)
	r := workflowRoot(t, db, "run")
	var inner, outer bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			inner = inner || d.Expression == "0"
			outer = outer || d.Expression == "x"
		}
	}
	if !inner || !outer {
		t.Fatalf("Yul lexical binding lost: %+v", r)
	}
}

func TestWorkflowNamespaceFreeFunctionImport(t *testing.T) {
	db, e := NewWithOptions(Options{}).Build([]*types.SourceFile{
		{Path: "/repo/Math.sol", Content: `pragma solidity ^0.8.20; function choose(bool x) pure returns(bool){return x;}`},
		{Path: "/repo/C.sol", Content: `pragma solidity ^0.8.20; import * as M from "./Math.sol"; contract C {uint value;function run(bool x) external {if(M.choose(x))value=1;}}`, ResolvedImports: []string{"/repo/Math.sol"}, ImportBindings: []types.ImportBinding{{ImportPath: "./Math.sol", ResolvedFile: "/repo/Math.sol", UnitAlias: "M"}}},
	})
	if e != nil {
		t.Fatal(e)
	}
	r := workflowRoot(t, db, "run")
	var bound bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			bound = bound || d.Expression == "x"
		}
	}
	if !bound {
		t.Fatalf("namespace import unresolved: %+v", r)
	}
}

func TestWorkflowFreeFunctionOverloadUsesKnownArgumentType(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; function choose(bool x) pure returns(bool){return x;} function choose(uint x) pure returns(bool){return x>0;} contract C {uint value;function run(bool x) external {if(choose(x))value=1;}}`)
	r := workflowRoot(t, db, "run")
	var bound bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			bound = bound || d.Expression == "x"
		}
	}
	if !bound {
		t.Fatalf("typed overload unresolved: %+v", r)
	}
}

func TestWorkflowVirtualDispatchDoesNotTreatArgumentMemberAsReceiver(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract B {function run() external {step(msg.sender);} function step(address who) internal virtual {require(who!=address(0));}} contract D is B {function step(address who) internal override {require(who==msg.sender);}}`)
	r := workflowRoot(t, db, "run")
	var override bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			override = override || strings.Contains(d.Expression, "==")
		}
	}
	if !override {
		t.Fatalf("member argument blocked runtime dispatch: %+v", r)
	}
}

func TestWorkflowYulFunctionDefinitionsDoNotLeakSiblingScope(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {{function work(v){if v {sstore(0,1)}} work(x)} {function work(v){if iszero(v) {sstore(1,2)}} work(x)}}}}`)
	r := workflowRoot(t, db, "run")
	var first, second bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			first = first || d.Expression == "x"
			second = second || strings.Contains(d.Expression, "iszero(x)")
		}
	}
	if !first || !second {
		t.Fatalf("Yul function scope crossed siblings: %+v", r)
	}
}

func TestWorkflowCastsAndBuiltinsDoNotStopFlow(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {uint value;function run(address who,bytes calldata data) external {require(who!=address(0));bytes32 hash=keccak256(data);value=uint256(hash);}}`)
	r := workflowRoot(t, db, "run")
	var completed bool
	for _, f := range r.Flows {
		completed = completed || f.Result == "success"
		for _, o := range f.Omissions {
			if o.Code == "workflow.call_unresolved" {
				t.Fatalf("builtin became unresolved helper: %+v", r)
			}
		}
	}
	if !completed {
		t.Fatalf("builtin stopped flow: %+v", r)
	}
}

func TestWorkflowYulFunctionNameRestoredAfterNestedBlock(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {function work(v){if v {sstore(0,1)}} {function work(v){if iszero(v){sstore(1,2)}} work(x)} work(x)}}}`)
	r := workflowRoot(t, db, "run")
	var outer, inner bool
	for _, f := range r.Flows {
		for _, d := range f.Conditions {
			outer = outer || d.Expression == "x"
			inner = inner || strings.Contains(d.Expression, "iszero(x)")
		}
	}
	if !outer || !inner {
		t.Fatalf("function scopes overwritten: %+v", r)
	}
}

func TestWorkflowStorageScalarAliasStaysBoundToCallValue(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {bool flag;uint value;function run() external {bool old=flag;flag=false;if(old)value=1;} }`)
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 2 {
		t.Fatalf("snapshot alias lost routes: %+v", r)
	}
	for _, f := range r.Flows {
		if len(f.Conditions) != 1 {
			t.Fatalf("condition missing: %+v", r)
		}
	}
}

func TestWorkflowReviewNamedReturnForms(t *testing.T) {
	for _, src := range []string{
		`pragma solidity ^0.8.20; contract C {uint v;function run(bool x) external {if(choose(x))v=1;} function choose(bool x) internal pure returns(bool result){result=x;return;}}`,
		`pragma solidity ^0.8.20; function choose(bool x) pure returns(bool result){result=x;} contract C {uint v;function run(bool x) external {if(choose(x))v=1;}}`,
		`pragma solidity ^0.8.20; contract C {uint v;function run() external {if(choose())v=1;} function choose() internal pure returns(bool result){}}`,
		`pragma solidity ^0.8.20; contract C {uint v;function run(bool x) external {(bool a,bool b)=choose(x);if(a)v=1;if(b)v=2;} function choose(bool x) internal pure returns(bool a,bool b){a=x;b=!x;}}`,
	} {
		db := buildFromSource(t, src)
		r := workflowRoot(t, db, "run")
		var bound bool
		for _, f := range r.Flows {
			for _, d := range f.Conditions {
				bound = bound || d.Expression == "x" || d.Expression == "false"
			}
		}
		if !bound {
			t.Fatalf("named return lost: %s %+v", src, r)
		}
	}
}

func TestWorkflowReviewYulValueCallKeepsEffects(t *testing.T) {
	db := buildFromSource(t, `pragma solidity ^0.8.20; contract C {function run(uint x) external {assembly {function f(v) -> r {sstore(1,v) r:=v} if f(x) {sstore(0,1)}}}}`)
	r := workflowRoot(t, db, "run")
	for _, f := range r.Flows {
		found := false
		for _, id := range f.StateWrites {
			found = found || id == "storage-slot:1"
		}
		if !found {
			t.Fatalf("Yul callee effects dropped: %+v", r)
		}
	}
}

func TestWorkflowReviewDeploymentEffects(t *testing.T) {
	for _, src := range []string{
		`pragma solidity ^0.8.20; contract B {uint v;constructor(){v=1;}} contract D is B {constructor(){}}`,
		`pragma solidity ^0.8.20; contract B {uint v;constructor(uint x){v=x;}} contract D is B {constructor() B(1){}}`,
		`pragma solidity ^0.8.20; contract C {uint v=1;constructor(){}}`,
	} {
		db := buildFromSource(t, src)
		found := false
		for _, r := range db.Workflows.Roots {
			if r.Category == "constructor" {
				for _, f := range r.Flows {
					found = found || len(f.StateWrites) > 0
				}
			}
		}
		if !found {
			t.Fatalf("deployment write missing: %s %+v", src, db.Workflows.Roots)
		}
	}
}

func TestWorkflowRuntimeNumbersDistinctAccumulatedRoutes(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract Routes { bool paused; uint balance; function deposit(uint amount, bool stake) external { if (paused) revert(); if (amount == 0) return; if (stake) balance += amount; else balance += amount / 2; } }")
	r := workflowRoot(t, db, "deposit")
	if len(r.Flows) != 4 {
		t.Fatalf("flows=%d want4: %+v", len(r.Flows), r.Flows)
	}
	want := [][]string{{"true"}, {"false", "true"}, {"false", "false", "true"}, {"false", "false", "false"}}
	for i, f := range r.Flows {
		if f.Number != i+1 || len(f.Conditions) != len(want[i]) {
			t.Fatalf("flow %d=%+v", i, f)
		}
		for j, d := range f.Conditions {
			if d.Outcome != want[i][j] {
				t.Fatalf("flow %d decision %d=%+v", i, j, d)
			}
		}
	}
	if r.Flows[0].Result != "revert" || r.Flows[1].Result != "return" {
		t.Fatalf("early exits=%+v", r.Flows)
	}
}

func TestWorkflowRuntimeExpandsModifierAndHelperBranches(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract Routes { bool paused; uint value; modifier guard() { require(!paused); _; value=9; } function run(bool choose) external guard { _step(choose); } function _step(bool choose) internal { if (choose) value=1; else value=2; } }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 3 {
		t.Fatalf("flows=%d want3: %+v", len(r.Flows), r)
	}
	if r.Flows[0].Result != "revert" && r.Flows[2].Result != "revert" {
		t.Fatal("modifier reject route missing")
	}
	var expanded bool
	for _, f := range r.Flows {
		if len(f.Conditions) == 2 {
			expanded = true
		}
	}
	if !expanded {
		t.Fatal("helper condition missing from entry flows")
	}
}

func TestWorkflowRuntimeIncludesNoFindingViewAndConstructor(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; constructor(){value=1;} function read() external view returns(uint){return value;} function write(uint x) external {value=x;} }")
	w, err := db.WorkflowSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var view, write, constructor bool
	for _, r := range w.Roots {
		switch r.Category {
		case "view":
			view = true
		case "write":
			write = true
		case "constructor":
			constructor = true
		}
	}
	if !view || !write || !constructor {
		t.Fatalf("root categories=%+v", w.Roots)
	}
}

func TestWorkflowRuntimeLimitDoesNotClaimExactTotal(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function run(bool a,bool b,bool c,bool d,bool e,bool f) external {if(a)value=1;if(b)value=2;if(c)value=3;if(d)value=4;if(e)value=5;if(f)value=6;} }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) > 16 || r.Count.Kind != "bounded" {
		t.Fatalf("bounded flows=%+v", r.Count)
	}
	if len(r.Omissions) == 0 {
		t.Fatal("flow limit lacks omission")
	}
}

func TestWorkflowRuntimeSequentialHelperCallsDoNotLookRecursive(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C {uint value; function run() external {_step(); _step();} function _step() internal {value=1;} }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 1 || r.Flows[0].Result != "success" {
		t.Fatalf("sequential helper calls=%+v", r.Flows)
	}
}

func TestWorkflowRuntimeRecordsCallDepth(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function run() external { _one(); } function _one() internal { _two(); } function _two() internal { value = 1; } }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 1 || r.Flows[0].CallDepth < 2 {
		t.Fatalf("call depth=%+v", r.Flows)
	}
}

func TestWorkflowRuntimeHelperArgumentsAreNotPresentedAsUnboundProof(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C {uint value;function run(bool x) external {_step(x);_step(!x);} function _step(bool chosen) internal {if(chosen)value=1;} }")
	r := workflowRoot(t, db, "run")
	var explicit bool
	for _, f := range r.Flows {
		for _, o := range f.Omissions {
			if o.Code == "workflow.argument_binding_unavailable" {
				explicit = true
			}
		}
	}
	if explicit || len(r.Flows) != 4 {
		t.Fatalf("helper argument binding remains conservative: explicit=%v flows=%+v", explicit, r.Flows)
	}
}

func TestWorkflowRuntimeCallDepthCountsActiveCallsNotTransitions(t *testing.T) {
	for _, tc := range []struct {
		body, helpers string
		want          int
	}{
		{"_one(); _one();", "function _one() internal {}", 1},
		{"_one();", "function _one() internal {_two();} function _two() internal {}", 2},
	} {
		db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { function run() external {"+tc.body+"} "+tc.helpers+"}")
		r := workflowRoot(t, db, "run")
		if len(r.Flows) != 1 || r.Flows[0].CallDepth < tc.want {
			t.Fatalf("depth want %d: %+v", tc.want, r.Flows)
		}
	}
}

func TestWorkflowRuntimeExternalFailuresAreNotClaimedAsSuccess(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; interface I {function ping() external;} contract C {function run(I target) external {target.ping();}}")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 1 || r.Flows[0].Result != "unknown" {
		t.Fatalf("external unknown continuation=%+v", r.Flows)
	}
}

func TestWorkflowRuntimeTryCatchKeepsSuccessAndCatchRoutes(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; interface I { function ping() external; } contract C { function run(I target) external { try target.ping() { } catch { revert(); } } }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 2 {
		t.Fatalf("try/catch flows=%+v", r.Flows)
	}
	var unknown, revert bool
	for _, flow := range r.Flows {
		switch flow.Result {
		case "unknown":
			unknown = true
		case "revert":
			revert = true
		}
	}
	if !unknown || !revert {
		t.Fatalf("try/catch results=%+v", r.Flows)
	}
}

func TestWorkflowRuntimeFlowCarriesStateReadsAndWrites(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C { uint value; function run(uint x) external { if (value > 0) value += x; else value = x; } }")
	r := workflowRoot(t, db, "run")
	if len(r.Flows) != 2 {
		t.Fatalf("flows=%d want2", len(r.Flows))
	}
	for i, flow := range r.Flows {
		if len(flow.StateReads) == 0 || len(flow.StateWrites) == 0 {
			t.Fatalf("flow %d lacks state summary: %+v", i+1, flow)
		}
	}
}

func TestWorkflowRuntimeUnresolvedModifierDoesNotBecomeSuccessfulBody(t *testing.T) {
	db := buildFromSource(t, "pragma solidity ^0.8.20; contract C {function run() external missing {}}")
	r := workflowRoot(t, db, "run")
	for _, f := range r.Flows {
		if f.Result != "unknown" {
			t.Fatalf("unresolved modifier allowed result %s", f.Result)
		}
	}
}
