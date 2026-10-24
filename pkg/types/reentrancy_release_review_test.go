package types_test

import (
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"
)

func TestReentrancyReleaseReview(t *testing.T) {
	for _, tc := range []struct{ name, source, runtime string }{
		{"sequential-resets", `contract C{bool a;bool b;uint balance;modifier guard(){require(!a&&!b);a=true;b=true;_;a=false;b=false;}function clearA() external{a=false;}function clearB() external{b=false;}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);balance=0;}}`, "C"},
		{"virtual-modifier", `contract Base{bool entered;uint balance;modifier guard() virtual{require(!entered);entered=true;_;entered=false;}function withdraw() external guard{(bool ok,)=msg.sender.call("");require(ok);balance=0;}}contract Broken is Base{modifier guard() override{_;}}`, "Broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Review.sol", Content: "pragma solidity ^0.8.28;" + tc.source}})
			if err != nil {
				t.Fatal(err)
			}
			runtime := db.GetContractByID("/Review.sol#" + tc.runtime)
			found := false
			for _, c := range db.LinearizedContracts(runtime) {
				for _, f := range c.Functions {
					if f.Name == "withdraw" {
						found = true
						a := f.AnalyzeReentrancyGuard(db, runtime, types.ReentrancyAnalysisOptions{})
						if a.Status != "unproven" {
							t.Fatalf("unsafe proof %+v", a)
						}
					}
				}
			}
			if !found {
				t.Fatal("missing withdraw")
			}
		})
	}
}

func TestReentrancyEffectfulPredicateIsUnknown(t *testing.T) {
	db, f, c := mutexDB(t, `function flip() internal returns(bool){status=1;return true;}modifier guard(){require(!entered);entered=true;if(status==0&&flip()){entered=false;}_;entered=false;}`)
	a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status != "unknown" {
		t.Fatalf("effectful expression cannot be re-evaluated: %+v", a)
	}
}

func TestReentrancyEffectfulChecksAreUnknown(t *testing.T) {
	for _, expr := range []string{`bool selected=(status==0&&flip())?true:false;`} {
		db, f, c := mutexDB(t, `function flip() internal returns(bool){status=1;return true;}modifier guard(){require(!entered);entered=true;`+expr+`_;entered=false;}`)
		a := f.AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
		if a.Status != "unknown" {
			t.Fatalf("effectful check cannot be re-evaluated: %+v", a)
		}
	}
}

func TestReentrancyReadOnlyPredicateKeepsMutex(t *testing.T) {
	src := `pragma solidity ^0.8.28;interface I{function balanceOf(address who) external view returns(uint);}contract C{I token;bool locked;modifier guard(){require(!locked);locked=true;_;locked=false;}function run() external guard{uint beforeBalance=token.balanceOf(address(this));(bool ok,)=msg.sender.call("");require(ok);require(token.balanceOf(address(this))>=beforeBalance);}}`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Readonly.sol", Content: src}})
	if err != nil {
		t.Fatal(err)
	}
	c := db.GetContractByID("/Readonly.sol#C")
	a := c.Functions[0].AnalyzeReentrancyGuard(db, c, types.ReentrancyAnalysisOptions{})
	if a.Status != "proven" {
		t.Fatalf("%+v", a)
	}
}
