package engine

import (
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"
)

func TestReentrancyEntryContext(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract C {bool entered;mapping(address=>uint) balances;modifier guard(){require(!entered);entered=true;_;entered=false;}function safe() external guard {helper();}function unsafe() external {helper();}function helper() internal {(bool ok,)=msg.sender.call("");require(ok);balances[msg.sender]=0;}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Context.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := LoadTemplate(repoRoot(t) + "/templates/official/high/reentrancy-pattern.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e := NewWithOptions(db, Options{})
	got := e.Execute(rule)
	if len(got) != 1 {
		t.Fatalf("want shared helper finding, got %+v", got)
	}
	// Both routes are unsafe because callbacks can switch to the unguarded
	// sibling. Exact helper-site deduplication may retain either entry label.
	for _, f := range cFunctions(db, "/Context.sol#C") {
		if f.Name == "safe" || f.Name == "unsafe" {
			if f.AnalyzeReentrancyGuard(db, db.GetContractByID("/Context.sol#C"), types.ReentrancyAnalysisOptions{}).Status == "proven" {
				t.Fatal("shared unguarded route suppressed")
			}
		}
	}
	c := db.GetContractByID("/Context.sol#C")
	for i, j := 0, len(c.Functions)-1; i < j; i, j = i+1, j-1 {
		c.Functions[i], c.Functions[j] = c.Functions[j], c.Functions[i]
	}
	got = e.Execute(rule)
	if len(got) != 1 {
		t.Fatalf("cached context leak: %+v", got)
	}
}
func cFunctions(db *types.Database, id string) []*types.Function {
	return db.GetContractByID(id).Functions
}

func TestReentrancyCrossEntry(t *testing.T) {
	for _, tc := range []struct {
		name, sibling string
		safe          bool
	}{
		{"reset", `function reset() external {entered=false;}`, false},
		{"review-reset-return", `function reset() external {entered=false;return;}`, false},
		{"reset-then-callback", `function reset() external {entered=false;(bool ok,)=msg.sender.call("");require(ok);}`, false},
		{"callback-then-reset", `function reset() external {(bool ok,)=msg.sender.call("");require(ok);entered=false;}`, false},
		{"unguarded-suffix", `function otherWithdraw() external {(bool ok,)=msg.sender.call("");require(ok);balances[msg.sender]=0;}`, false},
		{"readonly", `function viewLock() external view returns(bool){return entered;}`, true},
		{"unrelated", `uint unrelated;function set() external {unrelated=1;}`, true},
		{"guarded-reset", `function reset() external guard {entered=false;}`, true},
		{"dead-sibling-write", `function other() external {if(false){balances[msg.sender]=0;}(bool ok,)=msg.sender.call("");require(ok);}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `pragma solidity ^0.8.28;contract C {bool entered;mapping(address=>uint) balances;modifier guard(){require(!entered);entered=true;_;entered=false;}function withdraw() external guard {(bool ok,)=msg.sender.call("");require(ok);balances[msg.sender]=0;}` + tc.sibling + `}`
			db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Cross.sol", Content: src}})
			if err != nil {
				t.Fatal(err)
			}
			c := db.GetContractByID("/Cross.sol#C")
			for _, f := range c.Functions {
				if f.Name == "withdraw" {
					a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
					if (a.Status == "proven") != tc.safe {
						t.Fatalf("got %+v safe=%v", a, tc.safe)
					}
				}
			}
		})
	}
}

func TestReentrancyEntryProofCacheAndUnknown(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract C{bool entered;modifier guard(){require(!entered);entered=true;_;entered=false;}function run() external guard {for(uint i=0;i<2;i++){}(bool ok,)=msg.sender.call("");require(ok);entered=false;}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Unknown.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Unknown.sol#C")
	f := c.Functions[0]
	e := NewWithOptions(db, Options{})
	if checkReentrancyGuarded(f, c, e) {
		t.Fatal("unsupported guard proved")
	}
	if len(db.Diagnostics) == 0 {
		t.Fatal("unknown guard analysis was not persisted")
	}
	n := len(db.Diagnostics)
	checkReentrancyGuarded(f, c, e)
	if len(db.Diagnostics) != n {
		t.Fatal("duplicate diagnostics")
	}
}

func TestReentrancyResetNonFirstCheckedKey(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract C{bool entered;uint status;modifier guard(){require(status<3);status=2;require(!entered);entered=true;_;entered=false;status=1;}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);}function reset() external{entered=false;}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Two.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Two.sol#C")
	a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status == "proven" {
		t.Fatalf("selected wrong mutex key: %+v", a)
	}
}

func TestReentrancyReviewExpandedSibling(t *testing.T) {
	src := `pragma solidity ^0.8.28;contract C{bool entered;mapping(address=>uint) balances;modifier guard(){require(!entered);entered=true;_;entered=false;}function safe() external guard{pay();}function unsafe() external{pay();}function pay() internal{(bool ok,)=msg.sender.call("");require(ok);balances[msg.sender]=0;}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Expanded.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Expanded.sol#C")
	for _, f := range c.Functions {
		if f.Name == "safe" {
			a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
			if a.Status == "proven" {
				t.Fatalf("expanded sibling bypass=%+v", a)
			}
		}
	}
}
