package engine

import (
	"github.com/th13vn/w3goaudit/pkg/builder"
	"github.com/th13vn/w3goaudit/pkg/types"
	"testing"
)

func TestReleaseMutexNamesNeverSubstituteForEnforcement(t *testing.T) {
	source := `pragma solidity ^0.8.20;
 contract Fake { mapping(address=>uint) balances; modifier nonReentrant(){_;} function withdraw(uint n) external nonReentrant {(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]-=n;} }
 contract Safe { mapping(address=>uint) balances; bool entered; modifier arbitraryName(){require(!entered);entered=true;_;entered=false;} function withdraw(uint n) external arbitraryName {(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]-=n;} }`
	db, err := builder.NewWithOptions(builder.Options{}).Build([]*types.SourceFile{{Path: "/Mutex.sol", Content: source}})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := LoadTemplate(repoRoot(t) + "/templates/official/high/reentrancy-pattern.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := NewWithOptions(db, Options{}).Execute(rule)
	if len(got) != 1 || got[0].Location.Contract != "Fake" {
		t.Fatalf("findings=%+v, want only Fake.withdraw", got)
	}
	for _, c := range db.Contracts {
		for _, f := range c.Functions {
			if f.Name == "withdraw" && f.HasReentrancyGuard(db) != (c.Name == "Safe") {
				t.Errorf("wrong mutex proof in %s", c.Name)
			}
		}
	}
	unknown := &types.Function{Modifiers: []string{"nonReentrant"}, Calls: []*types.FunctionCall{{CallType: types.CallTypeModifier, ResolvedFunction: "nonReentrant"}}}
	if unknown.HasReentrancyGuard(types.NewDatabaseWithOptions(types.DatabaseOptions{})) {
		t.Fatal("unknown modifier body proved guard")
	}
}
