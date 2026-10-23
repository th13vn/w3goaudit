package types_test

import (
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"
)

func TestReentrancyPathComposition(t *testing.T) {
	for _, tc := range []struct {
		name, decl string
		safe       bool
	}{
		{"same-value", `modifier guard(){require(!entered);entered=false;_;}`, false},
		{"conditional", `modifier guard(){require(!entered);if(false){entered=true;}_;entered=false;}`, false},
		{"early-release", `modifier guard(){require(!entered);entered=true;entered=false;_;}`, false},
		{"fake-if", `modifier guard(){if(entered){}entered=true;_;entered=false;}`, false},
		{"if-revert", `modifier guard(){if(entered){revert();}entered=true;_;entered=false;}`, true},
		{"helpers", `function acquire() internal {require(!entered);entered=true;} function release() internal{entered=false;} modifier guard(){acquire();_;release();}`, true},
		{"body-reset", `function release() internal{entered=false;} modifier guard(){require(!entered);entered=true;release();_;}`, false},
		{"two-placeholders-safe", `modifier guard(){require(!entered);entered=true;_;_;entered=false;}`, true},
		{"two-placeholders-unsafe", `modifier guard(){require(!entered);entered=true;_;entered=false;_;}`, false},
		{"branch-both-acquire", `modifier guard(){require(!entered);if(status>1){entered=true;}else{entered=true;}_;entered=false;}`, true},
		{"branch-one-acquire", `modifier guard(){require(!entered);if(status>1){entered=true;}_;entered=false;}`, false},
		{"delete-release", `modifier guard(){require(!entered);entered=true;delete entered;_;}`, false},
		{"mutating-helper-name", `function uintRelease(uint x) internal returns(uint){entered=false;return x;}modifier guard(){require(!entered);entered=true;uintRelease(1);_;}`, false},
		{"early-helper-return", `function acquire() internal {if(status>0){return;}require(!entered);entered=true;}modifier guard(){acquire();_;}`, false},
		{"dynamic-alias-reset", `modifier guard(){require(!locks[0]);locks[0]=true;locks[status]=false;_;}`, false},
		{"tuple-reset", `modifier guard(){require(!entered);entered=true;(status,entered)=(1,false);_;}`, false},
		{"assembly-alias-reset", `modifier guard(){require(!entered);entered=true;assembly{sstore(0,0)}_;}`, false},
		{"solidity-alias-reset", `modifier guard(){assembly {if sload(0){revert(0,0)} sstore(0,1)}entered=false;_;}`, false},
		{"local-storage-alias", `struct S{bool locked;}S cell;modifier guard(){require(!cell.locked);cell.locked=true;S storage aliasCell=cell;aliasCell.locked=false;_;}`, false},
		{"ternary-acquire", `function acquire() internal returns(bool){entered=true;return true;}modifier guard(){require(!entered);bool chosen=status>0?acquire():false;_;}`, false},
		{"short-circuit-acquire", `function acquire() internal returns(bool){entered=true;return true;}modifier guard(){require(!entered);bool chosen=status>0&&acquire();_;}`, false},
		{"constant-status", `uint constant LOCKED=2;modifier guard(){require(status!=LOCKED);status=LOCKED;_;status=1;}`, true},
		{"event-under-lock", `event Seen(bool b);modifier guard(){require(!entered);entered=true;emit Seen(entered);_;entered=false;}`, true},
		{"interface-cast-callback", `modifier guard(){require(!entered);entered=true;_;entered=false;}`, true},
		{"asm-callback-in-acquire", `modifier guard(){assembly {if sload(0){revert(0,0)}sstore(0,call(gas(),caller(),0,0,0,0,0))}_;}`, false},
		{"asm-callback-before-acquire", `modifier guard(){assembly{sstore(5,call(gas(),caller(),0,0,0,0,0))}require(!entered);entered=true;_;}`, false},
		{"transient-hidden-callback", `modifier guard(){assembly{tstore(5,call(gas(),caller(),0,0,0,0,0))if tload(0){revert(0,0)}tstore(0,1)}_;assembly{tstore(0,0)}}`, false},
		{"modifier-return-epilogue", `function early() internal {return;}modifier guard(){require(!entered);entered=true;_;entered=false;(bool ok,)=msg.sender.call("");require(ok);}`, false},
		{"review-target-effects", `mapping(uint=>uint) scratch;function release() internal returns(uint){entered=false;return 0;}modifier guard(){require(!entered);entered=true;scratch[release()]=0;_;}`, false},
		{"review-switch", `modifier guard(){require(!entered);entered=true;assembly{switch 0 case 0{sstore(0,0)}}_;}`, false},
		{"review-bitwise", `modifier guard(){assembly{if and(sload(0),2){revert(0,0)}sstore(0,1)}_;}`, false},
		{"review-delete-aggregate", `struct S{bool locked;}S cell;modifier guard(){require(!cell.locked);cell.locked=true;delete cell;_;}`, false},
		{"aggregate-assignment-reset", `struct S{bool locked;}S cell;modifier guard(){require(!cell.locked);cell.locked=true;cell=S(false);_;}`, false},
		{"aggregate-copy-reset", `struct S{bool locked;}S cell;S other;modifier guard(){require(!cell.locked);cell.locked=true;cell=other;_;}`, false},
		{"effectful-condition-reset", `function flip() internal returns(bool){status=1;return true;}modifier guard(){require(!entered);entered=true;if(status==0&&flip()){entered=false;}_;entered=false;}`, false},
		{"address-width-reset", `modifier guard(){require(holder==address(0));holder=address(uint256(1461501637330902918203684832716283019655932542976));_;}`, false},
		{"assembly-delete-reset", `modifier guard(){assembly{if sload(0){revert(0,0)}sstore(0,1)}delete entered;_;}`, false},
		{"assembly-increment-reset", `modifier guard(){assembly{if eq(sload(1),1){revert(0,0)}sstore(1,1)}status++;_;}`, false},
		{"review-denomination", `modifier guard(){require(status!=1 minutes);status=1 seconds;_;}`, false},
		{"narrow-cast-lock", `modifier guard(){require(status==0);status=uint8(256);_;}`, false},
		{"asm-switch-acquire", `modifier guard(){assembly{if sload(0){revert(0,0)}switch caller() case 0{sstore(0,1)} default{}}_;}`, false},
		{"callback-in-return", `function reset() internal returns(bool){entered=false;(bool ok,)=msg.sender.call("");return ok;}modifier guard(){require(!entered);entered=true;reset();_;}`, false},
		{"modifier-parameter", `modifier other(bool v){require(!entered);entered=v;_;entered=false;}modifier guard(){_;}function nested() external other(true){(bool ok,)=msg.sender.call("");require(ok);}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, f, c := mutexDB(t, tc.decl)
			a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if (a.Status == "proven") != tc.safe {
				t.Fatalf("analysis=%+v want safe=%v", a, tc.safe)
			}
			if f.HasReentrancyGuard(db) != tc.safe {
				t.Fatal("boolean API differs from proof")
			}
		})
	}
	db, f, c := mutexDB(t, `function other() external {}modifier guard(){require(!entered);entered=true;_;entered=false;}`)
	a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{MaxEntries: 1})
	if a.Status != "unknown" {
		t.Fatalf("entry budget=%+v", a)
	}
}

func TestReentrancyUnknownBudgets(t *testing.T) {
	db, f, c := mutexDB(t, `modifier guard(){require(!entered);entered=true;_;entered=false;}`)
	for _, o := range []types.ReentrancyAnalysisOptions{{MaxSteps: 1}, {MaxDepth: 1}, {MaxPaths: 1}} {
		if o.MaxPaths == 1 {
			db, f, c = mutexDB(t, `modifier guard(){require(!entered);if(status>0){entered=true;}else{entered=true;}_;}`)
		}
		a := f.AnalyzeReentrancyGuard(db, c, o)
		if a.Status != "unknown" || len(a.Reasons) == 0 {
			t.Fatalf("budget=%+v got=%+v", o, a)
		}
	}
	db, f, c = mutexDB(t, `function again() internal {again();}modifier guard(){require(!entered);entered=true;again();_;}`)
	a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status != "unknown" {
		t.Fatalf("recursive=%+v", a)
	}
	db, f, c = mutexDB(t, `modifier guard(){require(!entered);entered=true;for(uint i=0;i<status;i++){}_;}`)
	a = f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status != "unknown" {
		t.Fatalf("loop=%+v", a)
	}
}
